// Copyright 2026, Retrocomp Networks Foundation, Inc.
//
// This file is part of RCN endpoint, a user-facing program to make
// management of an RCN endpoint easy.
//
// librcn-api is free software: you can redistribute it and/or
// modify it under the terms of the GNU General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

package syncer_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"retrocomp.network/coord/server"
	"retrocomp.network/coord/store"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/crdt"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

type testClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Unix(1_700_000_000, 0).UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type noopAuth struct{}

func (noopAuth) AuthenticateNode(_ context.Context) (uint64, error) {
	return 0, errors.New("unauthenticated")
}

type coordEnv struct {
	clock    *testClock
	signer   *keytable.SignerV1
	verifier *keytable.Verifier
	store    *store.MemoryStore
	client   rcnpb.CoordinationClient
}

func startTestCoord(t *testing.T, leaseTTL time.Duration) *coordEnv {
	t.Helper()

	clk := newTestClock()
	signer, err := keytable.GenerateSignerV1("coord-syncer-test-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	st, err := store.NewMemoryStore(signer, leaseTTL, clk.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	srv, err := server.New(st, noopAuth{}, server.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	srv.Register(grpcServer)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := grpcServer.Serve(lis); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			return
		}
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		grpcServer.Stop()
		_ = lis.Close() // Best-effort cleanup on dial failure.
		<-serveDone
		t.Fatalf("grpc.NewClient() error: %v", err)
	}

	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("conn.Close() error: %v", err)
		}
		grpcServer.GracefulStop()
		if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("lis.Close() error: %v", err)
		}
		<-serveDone
	})

	return &coordEnv{
		clock:    clk,
		signer:   signer,
		verifier: verifier,
		store:    st,
		client:   rcnpb.NewCoordinationClient(conn),
	}
}

func openEndpointDB(t *testing.T, dbPath string) *db.Database {
	t.Helper()
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(%q) error: %v", dbPath, err)
	}
	return database
}

func TestSyncer_WatchStreamAndRevocation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, 30*time.Minute)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}
	peerBackend := wireguard.NewMemoryBackend()
	peerPub, err := peerBackend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	s, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		WatchdogInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	// Enroll self (node 1) and remote peer (node 2) -> epochs 1 and 2.
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	if err := s.WaitForEpoch(ctx, 2); err != nil {
		t.Fatalf("WaitForEpoch(2) error: %v", err)
	}

	st := s.Status()
	if st.Epoch != 2 || st.PeerCount != 1 || st.LeaseExpired || !st.Connected {
		t.Fatalf("Status() = %+v, want Epoch=2 PeerCount=1 LeaseExpired=false Connected=true", st)
	}
	peerCfg, ok := backend.PeerByKey(peerPub)
	if !ok {
		t.Fatal("MemoryBackend missing enrolled remote peer")
	}
	wantIPs := []uint32{keytable.IPv4(10, 253, 0, 2)}
	if !slices.Equal(peerCfg.AllowedIPs, wantIPs) {
		t.Errorf("peer AllowedIPs = %v, want %v", peerCfg.AllowedIPs, wantIPs)
	}
	if _, selfFound := backend.PeerByKey(selfPub); selfFound {
		t.Error("MemoryBackend unexpectedly contains self public key")
	}

	// Revoke peer 2 -> epoch 3; MemoryBackend must immediately remove peer 2.
	if _, err := env.store.RevokeNode(2); err != nil {
		t.Fatalf("RevokeNode(2) error: %v", err)
	}
	if err := s.WaitForEpoch(ctx, 3); err != nil {
		t.Fatalf("WaitForEpoch(3) error: %v", err)
	}
	if got := backend.Peers(); len(got) != 0 {
		t.Fatalf("MemoryBackend peers after revocation = %+v, want empty", got)
	}
	if st := s.Status(); st.Epoch != 3 || st.PeerCount != 0 {
		t.Errorf("Status() after revocation = %+v, want Epoch=3 PeerCount=0", st)
	}
}

func TestSyncer_DurableAntiRollbackAcrossRestart(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, time.Hour)
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")

	backend1 := wireguard.NewMemoryBackend()
	selfPub, err := backend1.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	skt1, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east")
	if err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	skt2, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west")
	if err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	db1 := openEndpointDB(t, dbPath)
	s1, err := syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend1,
		DB:         db1,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
	})
	if err != nil {
		t.Fatalf("syncer.New(1) error: %v", err)
	}

	if err := s1.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(initial) error: %v", err)
	}
	if got := s1.Status().Epoch; got != 2 {
		t.Fatalf("s1.Status().Epoch = %d, want 2", got)
	}
	// Repeating SyncOnce at the same epoch succeeds cleanly without error.
	if err := s1.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(unchanged epoch) error: %v", err)
	}
	if got := db1.GetKeyString(syncer.LastSeenEpochSettingKey); got != "2" {
		t.Fatalf("SQLite %s = %q, want %q", syncer.LastSeenEpochSettingKey, got, "2")
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("db1.Close() error: %v", err)
	}

	// Simulate endpoint reboot: reopen SQLite and construct a fresh Syncer.
	db2 := openEndpointDB(t, dbPath)
	t.Cleanup(func() {
		if err := db2.Close(); err != nil {
			t.Errorf("db2.Close() error: %v", err)
		}
	})
	backend2 := wireguard.NewMemoryBackend()
	s2, err := syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend2,
		DB:         db2,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
	})
	if err != nil {
		t.Fatalf("syncer.New(2) error: %v", err)
	}
	if got := s2.Status().Epoch; got != 2 {
		t.Fatalf("restarted s2.Status().Epoch = %d, want 2", got)
	}

	// Replaying older epoch 1 or same epoch 2 must be rejected with ErrEpochRollback.
	if err := s2.ApplySignedTable(skt1); !errors.Is(err, keytable.ErrEpochRollback) {
		t.Errorf("restarted ApplySignedTable(epoch 1) error = %v, want %v", err, keytable.ErrEpochRollback)
	}
	if err := s2.ApplySignedTable(skt2); !errors.Is(err, keytable.ErrEpochRollback) {
		t.Errorf("restarted ApplySignedTable(epoch 2) error = %v, want %v", err, keytable.ErrEpochRollback)
	}

	// Advancing to epoch 3 succeeds and updates durable state.
	if _, err := env.store.AllocateClientIP(2, keytable.IPv4(10, 128, 0, 5)); err != nil {
		t.Fatalf("AllocateClientIP() error: %v", err)
	}
	if err := s2.SyncOnce(ctx); err != nil {
		t.Fatalf("restarted s2.SyncOnce(epoch 3) error: %v", err)
	}
	if got := s2.Status().Epoch; got != 3 {
		t.Errorf("restarted s2.Status().Epoch = %d, want 3", got)
	}
	if got := db2.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
		t.Errorf("SQLite %s = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
	}
}

func TestSyncer_FailClosedLeaseWatchdog(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	s, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		WatchdogInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	if err := s.WaitForEpoch(ctx, 2); err != nil {
		t.Fatalf("WaitForEpoch(2) error: %v", err)
	}
	if len(backend.Peers()) != 1 {
		t.Fatalf("len(backend.Peers()) = %d, want 1", len(backend.Peers()))
	}

	// Partition syncer from coord by stopping the stream loop.
	runCancel()
	<-runDone

	// Lease is still valid right up to ExpiresAtUnix.
	expired, err := s.CheckLease()
	if err != nil || expired {
		t.Fatalf("CheckLease(before expiry) = (%v, %v), want (false, nil)", expired, err)
	}

	// Advance clock past lease expiry and invoke CheckLease -> fail-closed purge!
	env.clock.Advance(leaseTTL + time.Second)
	expired, err = s.CheckLease()
	if err != nil {
		t.Fatalf("CheckLease(after expiry) error: %v", err)
	}
	if !expired {
		t.Fatal("CheckLease(after expiry) = false, want true")
	}
	if got := backend.Peers(); len(got) != 0 {
		t.Errorf("backend.Peers() after lease expiry = %+v, want empty", got)
	}
	if got := backend.PurgeCount(); got < 1 {
		t.Errorf("backend.PurgeCount() = %d, want >= 1", got)
	}
	if st := s.Status(); !st.LeaseExpired || st.PeerCount != 0 {
		t.Errorf("Status() after lease expiry = %+v, want LeaseExpired=true PeerCount=0", st)
	}

	// Verify background watchdog tick inside Run also purges when partitioned from updates.
	if _, err := env.store.RefreshLease(); err != nil {
		t.Fatalf("RefreshLease() error: %v", err)
	}
	runCtx2, runCancel2 := context.WithCancel(ctx)
	runDone2 := make(chan struct{})
	go func() {
		defer close(runDone2)
		_ = s.Run(runCtx2) // Exits with context.Canceled on runCancel2.
	}()
	defer func() {
		runCancel2()
		<-runDone2
	}()

	if err := s.WaitForEpoch(ctx, 3); err != nil {
		t.Fatalf("WaitForEpoch(3) error: %v", err)
	}
	if st := s.Status(); st.LeaseExpired || st.PeerCount != 1 {
		t.Fatalf("Status() after RefreshLease = %+v, want LeaseExpired=false PeerCount=1", st)
	}

	// Advance clock past the refreshed lease without publishing new epochs; the
	// background watchdog ticker must purge peers automatically.
	env.clock.Advance(leaseTTL + time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Status().LeaseExpired && len(backend.Peers()) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Status().LeaseExpired || len(backend.Peers()) != 0 {
		t.Fatalf("background watchdog did not purge expired peers: status=%+v backendPeers=%d", s.Status(), len(backend.Peers()))
	}
}

func TestSyncer_PeerPSKOverlayRevocationAndLeaseExpiry(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}
	unknownPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(unknown) error: %v", err)
	}

	var (
		hookMu       sync.Mutex
		appliedEpoch uint64
		expiredCalls int
	)

	s, err := syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		OnKeyTableApplied: func(kt *rcnpb.KeyTable) {
			hookMu.Lock()
			appliedEpoch = kt.Epoch
			hookMu.Unlock()
		},
		OnLeaseExpired: func() {
			hookMu.Lock()
			expiredCalls++
			hookMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 2) error: %v", err)
	}

	hookMu.Lock()
	gotApplied := appliedEpoch
	hookMu.Unlock()
	if gotApplied != 2 {
		t.Fatalf("OnKeyTableApplied epoch = %d, want 2", gotApplied)
	}

	// Unknown peer must be rejected fail-closed.
	var psk1 [32]byte
	for i := range psk1 {
		psk1[i] = byte(i + 1)
	}
	if err := s.SetPeerPSK(unknownPub, psk1); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Errorf("SetPeerPSK(unknown) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}

	// Installing PSK on active peer updates backend and Status().PSKPeerCount.
	if err := s.SetPeerPSK(peerPub, psk1); err != nil {
		t.Fatalf("SetPeerPSK(peer) error: %v", err)
	}
	if got := s.Status().PSKPeerCount; got != 1 {
		t.Errorf("Status().PSKPeerCount = %d, want 1", got)
	}
	peerCfg, ok := backend.PeerByKey(peerPub)
	if !ok || peerCfg.PresharedKey != psk1 {
		t.Fatalf("backend peer PSK = (%x, %v), want %x", peerCfg.PresharedKey, ok, psk1)
	}

	// Subsequent KeyTable reconciliation preserves stored PSK on surviving peer.
	if _, err := env.store.AllocateClientIP(2, keytable.IPv4(10, 128, 0, 9)); err != nil {
		t.Fatalf("AllocateClientIP(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 3) error: %v", err)
	}
	peerCfg, ok = backend.PeerByKey(peerPub)
	if !ok || peerCfg.PresharedKey != psk1 {
		t.Fatalf("backend peer PSK after reconcile = (%x, %v), want preserved %x", peerCfg.PresharedKey, ok, psk1)
	}

	// Revoking peer removes it and clears its PSK; SetPeerPSK fails closed.
	if _, err := env.store.RevokeNode(2); err != nil {
		t.Fatalf("RevokeNode(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 4) error: %v", err)
	}
	if got := s.Status().PSKPeerCount; got != 0 {
		t.Errorf("Status().PSKPeerCount after revocation = %d, want 0", got)
	}
	if err := s.SetPeerPSK(peerPub, psk1); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Errorf("SetPeerPSK(revoked peer) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}

	// Re-enroll a peer (node 3), install PSK, expire lease -> CheckLease purges PSK and invokes OnLeaseExpired.
	peer3Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer3) error: %v", err)
	}
	if _, err := env.store.EnrollNode(3, peer3Pub, keytable.IPv4(10, 253, 0, 3), nil, "eu-west"); err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 5) error: %v", err)
	}
	if err := s.SetPeerPSK(peer3Pub, psk1); err != nil {
		t.Fatalf("SetPeerPSK(peer3) error: %v", err)
	}

	env.clock.Advance(leaseTTL + time.Second)
	// SetPeerPSK fails closed even before CheckLease runs.
	if err := s.SetPeerPSK(peer3Pub, psk1); !errors.Is(err, keytable.ErrLeaseExpired) {
		t.Errorf("SetPeerPSK(expired lease) error = %v, want %v", err, keytable.ErrLeaseExpired)
	}

	expired, err := s.CheckLease()
	if err != nil || !expired {
		t.Fatalf("CheckLease() = (%v, %v), want (true, nil)", expired, err)
	}
	if got := s.Status().PSKPeerCount; got != 0 {
		t.Errorf("Status().PSKPeerCount after lease expiry = %d, want 0", got)
	}
	hookMu.Lock()
	gotExpiredCalls := expiredCalls
	hookMu.Unlock()
	if gotExpiredCalls != 1 {
		t.Errorf("OnLeaseExpired call count = %d, want 1", gotExpiredCalls)
	}
}

func TestSyncer_EnsureInterfaceAndEndpointOverride(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	var (
		overrideMu sync.RWMutex
		overrideEP string
	)
	s, err := syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		EndpointOverride: func(peer wireguard.PeerConfig) []string {
			overrideMu.RLock()
			ep := overrideEP
			overrideMu.RUnlock()
			if peer.PublicKey == peerPub && ep != "" {
				return []string{ep}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	selfMgmtIP := keytable.IPv4(10, 253, 0, 10)
	if _, err := env.store.EnrollNode(1, selfPub, selfMgmtIP, nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 20), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.20", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 2) error: %v", err)
	}

	// EnsureInterface was automatically invoked with self's management IP.
	if got := backend.InterfaceMgmtIP(); got != selfMgmtIP {
		t.Errorf("backend.InterfaceMgmtIP() = %s, want %s", keytable.FormatIPv4(got), keytable.FormatIPv4(selfMgmtIP))
	}
	if got := backend.EnsureInterfaceCount(); got != 1 {
		t.Errorf("backend.EnsureInterfaceCount() = %d, want 1", got)
	}

	// Another epoch with unchanged self mgmtIP must not redundantly re-run EnsureInterface.
	if _, err := env.store.AllocateClientIP(2, keytable.IPv4(10, 128, 0, 42)); err != nil {
		t.Fatalf("AllocateClientIP(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 3) error: %v", err)
	}
	if got := backend.EnsureInterfaceCount(); got != 1 {
		t.Errorf("backend.EnsureInterfaceCount() after unchanged mgmtIP = %d, want 1", got)
	}

	// Direct endpoint is active initially.
	peerCfg, ok := backend.PeerByKey(peerPub)
	if !ok || !slices.Equal(peerCfg.Endpoints, []string{"198.51.100.20:51820"}) {
		t.Fatalf("initial peer endpoints = %v (ok=%v), want [198.51.100.20:51820]", peerCfg.Endpoints, ok)
	}

	// Switch peer to local WGBridge loopback endpoint and call ReapplyPeers.
	overrideMu.Lock()
	overrideEP = "127.0.0.1:45123"
	overrideMu.Unlock()
	if err := s.ReapplyPeers(); err != nil {
		t.Fatalf("ReapplyPeers(relay) error: %v", err)
	}
	peerCfg, ok = backend.PeerByKey(peerPub)
	if !ok || !slices.Equal(peerCfg.Endpoints, []string{"127.0.0.1:45123"}) {
		t.Fatalf("overridden peer endpoints = %v (ok=%v), want [127.0.0.1:45123]", peerCfg.Endpoints, ok)
	}

	// Clear override and ReapplyPeers: original KeyTable direct endpoint must be restored.
	overrideMu.Lock()
	overrideEP = ""
	overrideMu.Unlock()
	if err := s.ReapplyPeers(); err != nil {
		t.Fatalf("ReapplyPeers(direct) error: %v", err)
	}
	peerCfg, ok = backend.PeerByKey(peerPub)
	if !ok || !slices.Equal(peerCfg.Endpoints, []string{"198.51.100.20:51820"}) {
		t.Fatalf("restored peer endpoints = %v (ok=%v), want [198.51.100.20:51820]", peerCfg.Endpoints, ok)
	}

	// Expired lease makes ReapplyPeers fail closed.
	env.clock.Advance(leaseTTL + time.Second)
	if err := s.ReapplyPeers(); !errors.Is(err, keytable.ErrLeaseExpired) {
		t.Errorf("ReapplyPeers(expired) error = %v, want %v", err, keytable.ErrLeaseExpired)
	}
}

type staticNodeAuth struct {
	nodeID uint64
}

func (a staticNodeAuth) AuthenticateNode(_ context.Context) (uint64, error) {
	return a.nodeID, nil
}

type countingCoordClient struct {
	rcnpb.CoordinationClient
	registerCalls atomic.Int64
}

func (c *countingCoordClient) RegisterMLKEMKey(ctx context.Context, in *rcnpb.RegisterMLKEMKeyRequest, opts ...grpc.CallOption) (*rcnpb.RegisterMLKEMKeyResponse, error) {
	c.registerCalls.Add(1)
	return c.CoordinationClient.RegisterMLKEMKey(ctx, in, opts...)
}

func startTestCoordWithAuth(t *testing.T, leaseTTL time.Duration, nodeAuth server.NodeAuthenticator) *coordEnv {
	t.Helper()

	clk := newTestClock()
	signer, err := keytable.GenerateSignerV1("coord-syncer-mlkem-test-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	st, err := store.NewMemoryStore(signer, leaseTTL, clk.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	srv, err := server.New(st, nodeAuth, server.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	srv.Register(grpcServer)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := grpcServer.Serve(lis); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			return
		}
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		grpcServer.Stop()
		_ = lis.Close() // Best-effort cleanup on dial failure.
		<-serveDone
		t.Fatalf("grpc.NewClient() error: %v", err)
	}

	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("conn.Close() error: %v", err)
		}
		grpcServer.GracefulStop()
		if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("lis.Close() error: %v", err)
		}
		<-serveDone
	})

	return &coordEnv{
		clock:    clk,
		signer:   signer,
		verifier: verifier,
		store:    st,
		client:   rcnpb.NewCoordinationClient(conn),
	}
}

func TestSyncer_AutoRegisterMLKEMKey(t *testing.T) {
	t.Parallel()

	t.Run("matching_commitment_registers_automatically", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		env := startTestCoordWithAuth(t, 30*time.Minute, staticNodeAuth{nodeID: 1})
		countingClient := &countingCoordClient{CoordinationClient: env.client}

		backend := wireguard.NewMemoryBackend()
		selfPub, err := backend.EnsureKeyPair()
		if err != nil {
			t.Fatalf("EnsureKeyPair() error: %v", err)
		}
		mlkemKP, err := pqpsk.GenerateKeyPair()
		if err != nil {
			t.Fatalf("pqpsk.GenerateKeyPair() error: %v", err)
		}

		// Enroll node 1 and record ONLY its in-person 32-byte SHA-256 commitment.
		if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
			t.Fatalf("EnrollNode(1) error: %v", err)
		}
		if _, err := env.store.SetMLKEMCommitment(1, mlkemKP.CommitmentSHA256()); err != nil {
			t.Fatalf("SetMLKEMCommitment(1) error: %v", err)
		}

		s, err := syncer.New(syncer.Config{
			Client:     countingClient,
			Verifier:   env.verifier,
			Backend:    backend,
			SelfPubKey: selfPub,
			SelfMLKEM:  mlkemKP,
			Now:        env.clock.Now,
		})
		if err != nil {
			t.Fatalf("syncer.New() error: %v", err)
		}

		// First sync sees epoch 2 (commitment only) and automatically triggers RegisterMLKEMKey -> epoch 3.
		if err := s.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce() error: %v", err)
		}
		if err := s.WaitForEpoch(ctx, 3); err != nil {
			t.Fatalf("WaitForEpoch(3) after auto-registration error: %v", err)
		}

		if got := countingClient.registerCalls.Load(); got != 1 {
			t.Errorf("RegisterMLKEMKey call count = %d, want 1", got)
		}

		peers, err := env.store.ListPeers()
		if err != nil {
			t.Fatalf("store.ListPeers() error: %v", err)
		}
		if len(peers) != 1 {
			t.Fatalf("len(ListPeers()) = %d, want 1", len(peers))
		}
		if len(peers[0].MlkemPublicKey) != pqpsk.MLKEM1024PublicKeySize {
			t.Fatalf("registered MlkemPublicKey len = %d, want %d", len(peers[0].MlkemPublicKey), pqpsk.MLKEM1024PublicKeySize)
		}
		if !bytes.Equal(peers[0].MlkemPublicKey, mlkemKP.EncapsulationKeyBytes()) {
			t.Error("registered MlkemPublicKey bytes do not match local ML-KEM-1024 key")
		}

		// Subsequent epochs must not redundantly re-call RegisterMLKEMKey.
		if _, err := env.store.RefreshLease(); err != nil {
			t.Fatalf("RefreshLease() error: %v", err)
		}
		if err := s.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce(epoch 4) error: %v", err)
		}
		if got := countingClient.registerCalls.Load(); got != 1 {
			t.Errorf("RegisterMLKEMKey call count after subsequent epoch = %d, want 1", got)
		}
	})

	t.Run("mismatched_commitment_does_not_call_rpc", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		env := startTestCoordWithAuth(t, 30*time.Minute, staticNodeAuth{nodeID: 1})
		countingClient := &countingCoordClient{CoordinationClient: env.client}

		backend := wireguard.NewMemoryBackend()
		selfPub, err := backend.EnsureKeyPair()
		if err != nil {
			t.Fatalf("EnsureKeyPair() error: %v", err)
		}
		localKP, err := pqpsk.GenerateKeyPair()
		if err != nil {
			t.Fatalf("pqpsk.GenerateKeyPair(local) error: %v", err)
		}
		differentKP, err := pqpsk.GenerateKeyPair()
		if err != nil {
			t.Fatalf("pqpsk.GenerateKeyPair(different) error: %v", err)
		}

		if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
			t.Fatalf("EnrollNode(1) error: %v", err)
		}
		if _, err := env.store.SetMLKEMCommitment(1, differentKP.CommitmentSHA256()); err != nil {
			t.Fatalf("SetMLKEMCommitment(different) error: %v", err)
		}

		s, err := syncer.New(syncer.Config{
			Client:     countingClient,
			Verifier:   env.verifier,
			Backend:    backend,
			SelfPubKey: selfPub,
			SelfMLKEM:  localKP,
			Now:        env.clock.Now,
		})
		if err != nil {
			t.Fatalf("syncer.New() error: %v", err)
		}

		if err := s.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce() error: %v", err)
		}
		if got := s.Status().Epoch; got != 2 {
			t.Fatalf("Status().Epoch = %d, want 2", got)
		}
		if got := countingClient.registerCalls.Load(); got != 0 {
			t.Errorf("RegisterMLKEMKey call count with mismatched commitment = %d, want 0", got)
		}
	})
}

func TestSyncer_DeltaSyncAndFullFallback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peer2Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer2) error: %v", err)
	}
	peer3Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer3) error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peer2Pub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	s, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		WatchdogInterval: 50 * time.Millisecond,
		UseDeltaSync:     true,
		BackoffBase:      10 * time.Millisecond,
		BackoffMax:       50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()

	// Initial sync receives a full snapshot at epoch 2.
	if err := s.WaitForEpoch(ctx, 2); err != nil {
		runCancel()
		<-runDone
		t.Fatalf("WaitForEpoch(2) error: %v", err)
	}
	st := s.Status()
	if st.FullTablesApplied != 1 || st.DeltasApplied != 0 {
		runCancel()
		<-runDone
		t.Fatalf("initial Status() = (full=%d delta=%d), want (1, 0)", st.FullTablesApplied, st.DeltasApplied)
	}

	// Subsequent transitions stream as signed deltas: enroll peer 3 (epoch 3),
	// allocate client IP (epoch 4), revoke peer 2 (epoch 5).
	if _, err := env.store.EnrollNode(3, peer3Pub, keytable.IPv4(10, 253, 0, 3), nil, "eu-central"); err != nil {
		runCancel()
		<-runDone
		t.Fatalf("EnrollNode(3) error: %v", err)
	}
	if _, err := env.store.AllocateClientIP(3, keytable.IPv4(10, 128, 0, 10)); err != nil {
		runCancel()
		<-runDone
		t.Fatalf("AllocateClientIP(3) error: %v", err)
	}
	if _, err := env.store.RevokeNode(2); err != nil {
		runCancel()
		<-runDone
		t.Fatalf("RevokeNode(2) error: %v", err)
	}
	if err := s.WaitForEpoch(ctx, 5); err != nil {
		runCancel()
		<-runDone
		t.Fatalf("WaitForEpoch(5) error: %v", err)
	}

	st = s.Status()
	if st.Epoch != 5 || st.FullTablesApplied != 1 || st.DeltasApplied != 3 {
		runCancel()
		<-runDone
		t.Fatalf("Status() after deltas = (epoch=%d full=%d delta=%d), want (5, 1, 3)",
			st.Epoch, st.FullTablesApplied, st.DeltasApplied)
	}
	if _, ok := backend.PeerByKey(peer2Pub); ok {
		t.Error("revoked peer 2 still present in backend after delta revocation")
	}
	peer3Cfg, ok := backend.PeerByKey(peer3Pub)
	if !ok || !slices.Equal(peer3Cfg.AllowedIPs, []uint32{keytable.IPv4(10, 253, 0, 3), keytable.IPv4(10, 128, 0, 10)}) {
		t.Errorf("peer 3 config after deltas = (%+v, %v), want mgmt+client IPs", peer3Cfg, ok)
	}

	// Disconnect stream so we can test tampered delta rejection and full fallback.
	runCancel()
	<-runDone

	// Advance store by one epoch, fetch its signed delta, tamper with payload and
	// verify ApplySignedDelta rejects it fail-closed without mutating state.
	if _, err := env.store.RefreshLease(); err != nil {
		t.Fatalf("RefreshLease(epoch 6) error: %v", err)
	}
	validDelta, ok := env.store.DeltaSince(5)
	if !ok {
		t.Fatal("store.DeltaSince(5) = false, want true")
	}
	tampered := proto.Clone(validDelta).(*rcnpb.SignedKeyTableDelta)
	tampered.CanonicalPayload[len(tampered.CanonicalPayload)-1] ^= 0xff
	if err := s.ApplySignedDelta(tampered); err == nil {
		t.Fatal("ApplySignedDelta(tampered) = nil, want signature verification error")
	}
	if got := s.Status().Epoch; got != 5 {
		t.Fatalf("Status().Epoch after tampered delta = %d, want unchanged 5", got)
	}

	// Advance past DefaultDeltaHistorySize so epoch 5 is evicted from coord's
	// delta ring buffer; reconnecting Run must seamlessly fall back to FullTable.
	for range store.DefaultDeltaHistorySize + 4 {
		if _, err := env.store.RefreshLease(); err != nil {
			t.Fatalf("RefreshLease(lag) error: %v", err)
		}
	}
	wantEpoch := uint64(6 + store.DefaultDeltaHistorySize + 4)

	runCtx2, runCancel2 := context.WithCancel(ctx)
	runDone2 := make(chan struct{})
	go func() {
		defer close(runDone2)
		_ = s.Run(runCtx2) // Exits with context.Canceled on runCancel2.
	}()
	defer func() {
		runCancel2()
		<-runDone2
	}()

	if err := s.WaitForEpoch(ctx, wantEpoch); err != nil {
		t.Fatalf("WaitForEpoch(%d) after delta lag error: %v", wantEpoch, err)
	}
	st = s.Status()
	if st.FullTablesApplied != 2 {
		t.Errorf("Status().FullTablesApplied after lag fallback = %d, want 2", st.FullTablesApplied)
	}
}

func TestSyncer_DebouncedPSKCoalescingAndImmediateRevocation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}

	const numPeers = 50
	peerPubs := make([][32]byte, numPeers)
	for i := range numPeers {
		pub, genErr := wireguard.NewMemoryBackend().EnsureKeyPair()
		if genErr != nil {
			t.Fatalf("EnsureKeyPair(peer %d) error: %v", i, genErr)
		}
		peerPubs[i] = pub
		if _, err := env.store.EnrollNode(uint64(i+2), pub, keytable.IPv4(10, 253, 1, byte(i+1)), nil, "us-east"); err != nil {
			t.Fatalf("EnrollNode(%d) error: %v", i+2, err)
		}
	}

	s, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		PSKApplyDebounce: 80 * time.Millisecond,
		LazyKeepalive:    true,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce() error: %v", err)
	}

	// LazyKeepalive starts all peers idle (KeepaliveSeconds == 0) until MarkPeerActive.
	if p0, ok := backend.PeerByKey(peerPubs[0]); !ok || p0.KeepaliveSeconds != 0 {
		t.Fatalf("initial idle peer KeepaliveSeconds = (%d, %v), want (0, true)", p0.KeepaliveSeconds, ok)
	}
	s.MarkPeerActive(peerPubs[0])
	if p0, ok := backend.PeerByKey(peerPubs[0]); !ok || p0.KeepaliveSeconds != wireguard.DefaultPersistentKeepaliveSeconds {
		t.Fatalf("active peer KeepaliveSeconds = (%d, %v), want (%d, true)", p0.KeepaliveSeconds, ok, wireguard.DefaultPersistentKeepaliveSeconds)
	}
	if p1, ok := backend.PeerByKey(peerPubs[1]); !ok || p1.KeepaliveSeconds != 0 {
		t.Fatalf("other idle peer KeepaliveSeconds = (%d, %v), want (0, true)", p1.KeepaliveSeconds, ok)
	}

	// Issue 50 rapid SetPeerPSK calls within < 50ms and confirm they coalesce
	// into <= 2 ApplyPeers calls while applying every peer's PSK.
	beforeApplies := backend.ApplyCount()
	for i, pub := range peerPubs {
		var psk [32]byte
		psk[0] = byte(i + 1)
		psk[31] = 0xAA
		if err := s.SetPeerPSK(pub, psk); err != nil {
			t.Fatalf("SetPeerPSK(%d) error: %v", i, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pLast, ok := backend.PeerByKey(peerPubs[numPeers-1]); ok && pLast.PresharedKey[0] == byte(numPeers) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	coalescedApplies := backend.ApplyCount() - beforeApplies
	if coalescedApplies < 1 || coalescedApplies > 2 {
		t.Fatalf("50 rapid SetPeerPSK calls produced %d ApplyPeers calls, want in [1, 2]", coalescedApplies)
	}
	for i, pub := range peerPubs {
		pc, ok := backend.PeerByKey(pub)
		if !ok || pc.PresharedKey[0] != byte(i+1) || pc.PresharedKey[31] != 0xAA {
			t.Fatalf("peer %d PSK in backend = (%x, %v), want coalesced PSK", i, pc.PresharedKey, ok)
		}
	}

	// Fail-closed revocation invariant: start a long debounce window via
	// SetPeerPSK and immediately revoke peer 0 via ApplySignedTable. Revocation
	// must apply IMMEDIATELY with zero debounce delay and cancel the stale timer.
	sLong, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		PSKApplyDebounce: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("syncer.New(long) error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := sLong.Close(); closeErr != nil {
			t.Errorf("sLong.Close() error: %v", closeErr)
		}
	})
	if err := sLong.SyncOnce(ctx); err != nil {
		t.Fatalf("sLong.SyncOnce() error: %v", err)
	}

	var pskNew [32]byte
	pskNew[0] = 0xEE
	if err := sLong.SetPeerPSK(peerPubs[0], pskNew); err != nil {
		t.Fatalf("sLong.SetPeerPSK(0) error: %v", err)
	}

	revokedSKT, err := env.store.RevokeNode(2)
	if err != nil {
		t.Fatalf("RevokeNode(2) error: %v", err)
	}
	start := time.Now()
	if err := sLong.ApplySignedTable(revokedSKT); err != nil {
		t.Fatalf("sLong.ApplySignedTable(revoked) error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("ApplySignedTable(revoked) took %v, want immediate (<200ms) with zero debounce delay", elapsed)
	}
	if _, ok := backend.PeerByKey(peerPubs[0]); ok {
		t.Fatal("revoked peer 0 still present in backend after immediate ApplySignedTable")
	}

	// Fail-closed lease expiry invariant: queue another debounced PSK and verify
	// CheckLease cancels the timer and purges immediately.
	if err := sLong.SetPeerPSK(peerPubs[1], pskNew); err != nil {
		t.Fatalf("sLong.SetPeerPSK(1) error: %v", err)
	}
	env.clock.Advance(leaseTTL + time.Second)
	expired, err := sLong.CheckLease()
	if err != nil || !expired {
		t.Fatalf("sLong.CheckLease() = (%v, %v), want (true, nil)", expired, err)
	}
	if got := len(backend.Peers()); got != 0 {
		t.Fatalf("backend peers after CheckLease = %d, want 0", got)
	}
}

type flakyWatchClient struct {
	rcnpb.CoordinationClient
	mu        sync.Mutex
	failCount int
	calls     int
	callTimes []time.Time
	failErr   error
}

func (c *flakyWatchClient) WatchKeyTableUpdates(ctx context.Context, in *rcnpb.SyncRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[rcnpb.KeyTableUpdate], error) {
	c.mu.Lock()
	c.calls++
	c.callTimes = append(c.callTimes, time.Now())
	shouldFail := c.calls <= c.failCount
	err := c.failErr
	c.mu.Unlock()
	if shouldFail {
		return nil, err
	}
	return c.CoordinationClient.WatchKeyTableUpdates(ctx, in, opts...)
}

func TestSyncer_FullJitterBackoffBounds(t *testing.T) {
	t.Parallel()

	const (
		base     = 200 * time.Millisecond
		maxDelay = 30 * time.Second
	)
	for _, attempt := range []int{0, 1, 2, 5, 10, 30, 64, 1000} {
		wantCap := base
		for range attempt {
			if wantCap >= maxDelay/2 {
				wantCap = maxDelay
				break
			}
			wantCap *= 2
		}
		var seenDiff bool
		var first time.Duration
		for i := range 200 {
			d := syncer.FullJitterBackoff(base, maxDelay, attempt)
			if d < 0 || d >= wantCap || d > maxDelay {
				t.Fatalf("FullJitterBackoff(%v, %v, %d) = %v, want in [0, %v)", base, maxDelay, attempt, d, wantCap)
			}
			if i == 0 {
				first = d
			} else if d != first {
				seenDiff = true
			}
		}
		if !seenDiff {
			t.Errorf("FullJitterBackoff(%v, %v, %d) returned constant %v across 200 samples", base, maxDelay, attempt, first)
		}
	}

	// Verify Syncer.Run reconnect loop respects BackoffMax bounds and succeeds
	// after transient WatchKeyTableUpdates failures.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}

	flaky := &flakyWatchClient{
		CoordinationClient: env.client,
		failCount:          4,
		failErr:            errors.New("transient coord unavailable"),
	}
	const testMaxBackoff = 30 * time.Millisecond
	s, err := syncer.New(syncer.Config{
		Client:       flaky,
		Verifier:     env.verifier,
		Backend:      backend,
		SelfPubKey:   selfPub,
		Now:          env.clock.Now,
		UseDeltaSync: true,
		BackoffBase:  5 * time.Millisecond,
		BackoffMax:   testMaxBackoff,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	if err := s.WaitForEpoch(ctx, 1); err != nil {
		t.Fatalf("WaitForEpoch(1) after flaky reconnects error: %v", err)
	}

	flaky.mu.Lock()
	times := append([]time.Time(nil), flaky.callTimes...)
	flaky.mu.Unlock()
	if len(times) < 5 {
		t.Fatalf("WatchKeyTableUpdates attempts = %d, want >= 5", len(times))
	}
	// Each inter-attempt gap should remain well bounded near testMaxBackoff
	// (allowing generous scheduling slack under -race).
	for i := 1; i < len(times); i++ {
		gap := times[i].Sub(times[i-1])
		if gap > 500*time.Millisecond {
			t.Errorf("reconnect gap[%d] = %v, unexpectedly exceeded BackoffMax=%v", i, gap, testMaxBackoff)
		}
	}
}

func TestSyncer_OutOfBandCRDTRevocationCutsOffStaleEpochPeer(t *testing.T) {
	t.Parallel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}

	var peerBPub, peerCPub [32]byte
	for i := range 32 {
		peerBPub[i] = byte(0x20 + i)
		peerCPub[i] = byte(0x40 + i)
	}

	// Enroll self (node 1), peer B (node 2), and peer C (node 3) -> epoch 3.
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerBPub, keytable.IPv4(10, 253, 0, 2), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	sktEpoch3, err := env.store.EnrollNode(3, peerCPub, keytable.IPv4(10, 253, 0, 3), nil, "eu-west")
	if err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}

	// Syncer is offline from coord (Client: nil) and uses a long PSK debounce
	// timer so we prove out-of-band revocation cancels debounce immediately.
	s, err := syncer.New(syncer.Config{
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		PSKApplyDebounce: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("Syncer.Close() error: %v", closeErr)
		}
	})

	if err := s.ApplySignedTable(sktEpoch3); err != nil {
		t.Fatalf("ApplySignedTable(epoch 3) error: %v", err)
	}
	if st := s.Status(); st.Epoch != 3 || st.PeerCount != 2 {
		t.Fatalf("Status() after epoch 3 = (epoch=%d peers=%d), want (3, 2)", st.Epoch, st.PeerCount)
	}

	// Install debounced PSKs for both peer B and peer C.
	var pskB, pskC [32]byte
	for i := range 32 {
		pskB[i] = byte(0xaa + i)
		pskC[i] = byte(0xcc + i)
	}
	if err := s.SetPeerPSK(peerBPub, pskB); err != nil {
		t.Fatalf("SetPeerPSK(B) error: %v", err)
	}
	if err := s.SetPeerPSK(peerCPub, pskC); err != nil {
		t.Fatalf("SetPeerPSK(C) error: %v", err)
	}

	// Coord revokes peer B at epoch 4, producing a signed RevocationCertificate.
	// Note that Syncer NEVER receives epoch 4's SignedKeyTable (nd_max_epoch=3 < revoked_epoch=4).
	if _, err := env.store.RevokeNode(2); err != nil {
		t.Fatalf("RevokeNode(2) error: %v", err)
	}
	certs := env.store.RevocationCerts()
	if len(certs) != 1 || certs[0].WGPublicKey != peerBPub || certs[0].RevokedEpoch != 4 {
		t.Fatalf("store.RevocationCerts() = %+v, want 1 cert for peer B at epoch 4", certs)
	}
	revCertB := certs[0]

	// Tampered revocation certificate must be rejected without touching active peers.
	badCert := &crdt.RevocationCertificate{
		WGPublicKey:   revCertB.WGPublicKey,
		RevokedEpoch:  revCertB.RevokedEpoch + 1,
		RevokedAtUnix: revCertB.RevokedAtUnix,
		KeyID:         revCertB.KeyID,
		ECDSASig:      bytes.Clone(revCertB.ECDSASig),
		MLDSASig:      bytes.Clone(revCertB.MLDSASig),
	}
	if added, err := s.MergeRevocationCert(badCert); !errors.Is(err, keytable.ErrInvalidSignature) || added {
		t.Fatalf("MergeRevocationCert(tampered) = (%v, %v), want (false, %v)", added, err, keytable.ErrInvalidSignature)
	}
	if _, ok := backend.PeerByKey(peerBPub); !ok {
		t.Fatal("peer B was removed after rejected tampered revocation cert")
	}

	// Deliver genuine RevocationCertificate out-of-band while offline at stale epoch 3.
	applyBefore := backend.ApplyCount()
	added, err := s.MergeRevocationCert(revCertB)
	if err != nil || !added {
		t.Fatalf("MergeRevocationCert(valid) = (%v, %v), want (true, nil)", added, err)
	}

	// Verify immediate backend removal (debounce canceled, ApplyPeers invoked immediately).
	if backend.ApplyCount() != applyBefore+1 {
		t.Fatalf("backend.ApplyCount() = %d, want %d (immediate apply)", backend.ApplyCount(), applyBefore+1)
	}
	if _, ok := backend.PeerByKey(peerBPub); ok {
		t.Fatal("revoked peer B is still configured in wireguard backend")
	}
	gotC, ok := backend.PeerByKey(peerCPub)
	if !ok {
		t.Fatal("unrevoked peer C was unexpectedly removed from wireguard backend")
	}
	if gotC.PresharedKey != pskC {
		t.Fatal("unrevoked peer C lost its negotiated PSK")
	}

	st := s.Status()
	if st.Epoch != 3 || st.PeerCount != 1 || st.PSKPeerCount != 1 {
		t.Fatalf("Status() after out-of-band revocation = (epoch=%d peers=%d pskPeers=%d), want (3, 1, 1)",
			st.Epoch, st.PeerCount, st.PSKPeerCount)
	}
	if err := s.SetPeerPSK(peerBPub, pskB); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Errorf("SetPeerPSK(revoked B) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}

	// Even if a later signed KeyTable (epoch 5) still contained peer B, Reconcile
	// must filter out any key present in the Syncer's RevocationGSet.
	staleIncludedKT := &rcnpb.KeyTable{
		Epoch:         5,
		IssuedAtUnix:  env.clock.Now().Unix(),
		ExpiresAtUnix: env.clock.Now().Add(time.Hour).Unix(),
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			{NodeId: 1, WgPublicKey: selfPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 1)}},
			{NodeId: 2, WgPublicKey: peerBPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 2)}},
			{NodeId: 3, WgPublicKey: peerCPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 3)}},
		},
	}
	sktEpoch5, err := env.signer.SignKeyTable(staleIncludedKT)
	if err != nil {
		t.Fatalf("SignKeyTable(epoch 5) error: %v", err)
	}
	if err := s.ApplySignedTable(sktEpoch5); err != nil {
		t.Fatalf("ApplySignedTable(epoch 5) error: %v", err)
	}
	if _, ok := backend.PeerByKey(peerBPub); ok {
		t.Fatal("revoked peer B reappeared after applying epoch 5 KeyTable")
	}

	// MergeRevocationGSet also immediately removes newly revoked peer C out-of-band.
	revCertC, err := crdt.SignRevocationCert(env.signer, peerCPub, 6, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(C) error: %v", err)
	}
	gset := crdt.NewRevocationGSet()
	if _, err := gset.AddVerified(env.verifier, revCertC); err != nil {
		t.Fatalf("gset.AddVerified(C) error: %v", err)
	}
	merged, err := s.MergeRevocationGSet(gset)
	if err != nil || merged != 1 {
		t.Fatalf("MergeRevocationGSet(C) = (%d, %v), want (1, nil)", merged, err)
	}
	if _, ok := backend.PeerByKey(peerCPub); ok {
		t.Fatal("revoked peer C is still configured in wireguard backend after MergeRevocationGSet")
	}
	if len(backend.Peers()) != 0 {
		t.Fatalf("len(backend.Peers()) = %d, want 0", len(backend.Peers()))
	}
}

type testMonoClock struct {
	mu      sync.RWMutex
	elapsed time.Duration
}

func (c *testMonoClock) Now() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.elapsed
}

func (c *testMonoClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.elapsed += d
}

func TestSyncer_MonotonicLeaseDefeatsPi1970ClockSkew(t *testing.T) {
	t.Parallel()

	const leaseTTL = 24 * time.Hour

	type scenario struct {
		name           string
		initialWall    time.Time
		postSyncWall   time.Time
		advanceMono    time.Duration
		wantValidAtTTL bool
	}

	coordNow := time.Unix(1_700_000_000, 0).UTC()
	scenarios := []scenario{
		{
			name:           "wall_stuck_1970_mono_expires",
			initialWall:    time.Unix(0, 0).UTC(),
			postSyncWall:   time.Unix(0, 0).UTC(),
			advanceMono:    leaseTTL + time.Second,
			wantValidAtTTL: true,
		},
		{
			name:           "wall_jumps_backwards_10_years_mono_expires",
			initialWall:    coordNow,
			postSyncWall:   coordNow.Add(-10 * 365 * 24 * time.Hour),
			advanceMono:    leaseTTL + time.Second,
			wantValidAtTTL: true,
		},
		{
			name:           "fast_wall_clock_25h_ahead_fails_closed",
			initialWall:    coordNow,
			postSyncWall:   coordNow.Add(25 * time.Hour),
			advanceMono:    0,
			wantValidAtTTL: false,
		},
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			env := startTestCoord(t, leaseTTL)
			backend := wireguard.NewMemoryBackend()
			selfPub, err := backend.EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(self) error: %v", err)
			}
			peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(peer) error: %v", err)
			}

			if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 9, 1), nil, "us-east"); err != nil {
				t.Fatalf("EnrollNode(1) error: %v", err)
			}
			if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 9, 2), nil, "us-west"); err != nil {
				t.Fatalf("EnrollNode(2) error: %v", err)
			}

			wallClk := &testClock{now: tc.initialWall}
			monoClk := &testMonoClock{elapsed: 10 * time.Second}
			var expiredCalls atomic.Int32

			s, err := syncer.New(syncer.Config{
				Client:     env.client,
				Verifier:   env.verifier,
				Backend:    backend,
				SelfPubKey: selfPub,
				Now:        wallClk.Now,
				MonoNow:    monoClk.Now,
				OnLeaseExpired: func() {
					expiredCalls.Add(1)
				},
			})
			if err != nil {
				t.Fatalf("syncer.New() error: %v", err)
			}

			if err := s.SyncOnce(ctx); err != nil {
				t.Fatalf("SyncOnce() error: %v", err)
			}
			if got := len(backend.Peers()); got != 1 {
				t.Fatalf("len(backend.Peers()) after sync = %d, want 1", got)
			}

			var psk [32]byte
			for i := range psk {
				psk[i] = byte(0x50 + i)
			}
			if err := s.SetPeerPSK(peerPub, psk); err != nil {
				t.Fatalf("SetPeerPSK(initial) error: %v", err)
			}

			// Simulate post-sync wall-clock behavior (stuck 1970, -10y jump, or +25h fast clock).
			wallClk.mu.Lock()
			wallClk.now = tc.postSyncWall
			wallClk.mu.Unlock()

			if tc.wantValidAtTTL {
				// Right at the boundary (elapsed == leaseTTL) the lease is still valid.
				monoClk.Advance(leaseTTL)
				expired, checkErr := s.CheckLease()
				if checkErr != nil || expired {
					t.Fatalf("CheckLease(at boundary) = (%v, %v), want (false, nil)", expired, checkErr)
				}
				if got := len(backend.Peers()); got != 1 {
					t.Fatalf("len(backend.Peers()) at boundary = %d, want 1", got)
				}
				monoClk.Advance(tc.advanceMono - leaseTTL)
			} else if tc.advanceMono > 0 {
				monoClk.Advance(tc.advanceMono)
			}

			// SetPeerPSK must fail closed even before CheckLease runs.
			if err := s.SetPeerPSK(peerPub, psk); !errors.Is(err, keytable.ErrLeaseExpired) {
				t.Errorf("SetPeerPSK(after expiry) error = %v, want %v", err, keytable.ErrLeaseExpired)
			}

			expired, err := s.CheckLease()
			if err != nil {
				t.Fatalf("CheckLease(after expiry) error: %v", err)
			}
			if !expired {
				t.Fatal("CheckLease(after expiry) = false, want true")
			}
			if st := s.Status(); !st.LeaseExpired || st.PeerCount != 0 || st.PSKPeerCount != 0 {
				t.Errorf("Status() after expiry = %+v, want LeaseExpired=true PeerCount=0 PSKPeerCount=0", st)
			}
			if got := len(backend.Peers()); got != 0 {
				t.Errorf("len(backend.Peers()) after expiry = %d, want 0", got)
			}
			if got := backend.PurgeCount(); got < 1 {
				t.Errorf("backend.PurgeCount() = %d, want >= 1", got)
			}
			if got := expiredCalls.Load(); got != 1 {
				t.Errorf("OnLeaseExpired call count = %d, want 1", got)
			}
		})
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSyncer_SelfRevocationPurgeAndReenrollment(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = time.Hour
	env := startTestCoord(t, leaseTTL)
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database := openEndpointDB(t, dbPath)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	var (
		logBuf          lockedBuffer
		selfRevokeCalls atomic.Int32
		appliedMu       sync.Mutex
		lastAppliedKT   *rcnpb.KeyTable
	)
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	s, err := syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		DB:               database,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		Logger:           logger,
		PSKApplyDebounce: 5 * time.Second,
		OnSelfRevoked: func() {
			selfRevokeCalls.Add(1)
		},
		OnKeyTableApplied: func(kt *rcnpb.KeyTable) {
			appliedMu.Lock()
			lastAppliedKT = proto.Clone(kt).(*rcnpb.KeyTable)
			appliedMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	// 1. Normal sync where SelfPubKey IS present in KeyTable.Peers keeps remote peers.
	selfMgmtIP := keytable.IPv4(10, 253, 0, 1)
	peerMgmtIP := keytable.IPv4(10, 253, 0, 2)
	if _, err := env.store.EnrollNode(1, selfPub, selfMgmtIP, nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(self=1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, peerMgmtIP, []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(peer=2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(initial) error: %v", err)
	}

	if st := s.Status(); st.Epoch != 2 || st.PeerCount != 1 {
		t.Fatalf("Status() after initial sync = %+v, want Epoch=2 PeerCount=1", st)
	}
	if _, ok := backend.PeerByKey(peerPub); !ok {
		t.Fatal("backend missing remote peer after normal sync")
	}

	// Queue a debounced PSK update under the 5s debounce window before self-revocation.
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(0x70 + i)
	}
	if err := s.SetPeerPSK(peerPub, psk); err != nil {
		t.Fatalf("SetPeerPSK(peer) error: %v", err)
	}

	// 2. Revoke self (node 1) -> SelfPubKey disappears from verified KeyTable.Peers.
	// Must purge all remote peers immediately with 0ms debounce delay and PeerCount == 0.
	revokedSKT, err := env.store.RevokeNode(1)
	if err != nil {
		t.Fatalf("RevokeNode(self=1) error: %v", err)
	}
	purgeBefore := backend.PurgeCount()
	start := time.Now()
	if err := s.ApplySignedTable(revokedSKT); err != nil {
		t.Fatalf("ApplySignedTable(self revoked) error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("ApplySignedTable(self revoked) took %v, want immediate (<200ms) with 0ms debounce", elapsed)
	}

	if got := backend.Peers(); len(got) != 0 {
		t.Fatalf("backend.Peers() after self revocation = %+v, want empty", got)
	}
	if got := backend.PurgeCount(); got != purgeBefore+1 {
		t.Errorf("backend.PurgeCount() = %d, want %d", got, purgeBefore+1)
	}
	if st := s.Status(); st.Epoch != 3 || st.PeerCount != 0 || st.PSKPeerCount != 0 || st.LeaseExpired {
		t.Errorf("Status() after self revocation = %+v, want Epoch=3 PeerCount=0 PSKPeerCount=0 LeaseExpired=false", st)
	}
	if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
		t.Errorf("SQLite %s = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
	}
	if got := selfRevokeCalls.Load(); got != 1 {
		t.Errorf("OnSelfRevoked call count = %d, want 1", got)
	}
	if err := s.SetPeerPSK(peerPub, psk); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Errorf("SetPeerPSK(after self revocation) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}
	const wantWarn = "local endpoint revoked or absent from verified KeyTable; purging all WireGuard peers"
	if gotLog := logBuf.String(); !strings.Contains(gotLog, wantWarn) {
		t.Errorf("warning log = %q, want substring %q", gotLog, wantWarn)
	}

	// 3. Re-enrollment: a subsequent higher-epoch KeyTable restores SelfPubKey -> cleanly re-adds peers.
	reenrolledKT := &rcnpb.KeyTable{
		Epoch:         4,
		IssuedAtUnix:  env.clock.Now().Unix(),
		ExpiresAtUnix: env.clock.Now().Add(leaseTTL).Unix(),
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			{
				NodeId:      10,
				WgPublicKey: selfPub[:],
				MgmtIp:      &rcnpb.Ipv4Address{Address: selfMgmtIP},
			},
			{
				NodeId:            2,
				WgPublicKey:       peerPub[:],
				MgmtIp:            &rcnpb.Ipv4Address{Address: peerMgmtIP},
				UnderlayEndpoints: []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}},
				RelayRegion:       "us-west",
			},
		},
	}
	reenrolledSKT, err := env.signer.SignKeyTable(reenrolledKT)
	if err != nil {
		t.Fatalf("SignKeyTable(reenroll) error: %v", err)
	}
	if err := s.ApplySignedTable(reenrolledSKT); err != nil {
		t.Fatalf("ApplySignedTable(reenroll) error: %v", err)
	}
	if st := s.Status(); st.Epoch != 4 || st.PeerCount != 1 {
		t.Fatalf("Status() after re-enrollment = %+v, want Epoch=4 PeerCount=1", st)
	}
	if _, ok := backend.PeerByKey(peerPub); !ok {
		t.Fatal("backend missing remote peer after re-enrollment")
	}

	// 4. Out-of-band CRDT self-revocation cert also purges all peers immediately (0ms delay),
	// and subsequent KeyTables still containing SelfPubKey remain fail-closed with 0 peers.
	if err := s.SetPeerPSK(peerPub, psk); err != nil {
		t.Fatalf("SetPeerPSK(before CRDT self revoke) error: %v", err)
	}
	selfCert, err := crdt.SignRevocationCert(env.signer, selfPub, 5, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(self) error: %v", err)
	}
	startCRDT := time.Now()
	added, err := s.MergeRevocationCert(selfCert)
	if err != nil || !added {
		t.Fatalf("MergeRevocationCert(self) = (%v, %v), want (true, nil)", added, err)
	}
	if elapsed := time.Since(startCRDT); elapsed > 200*time.Millisecond {
		t.Errorf("MergeRevocationCert(self) took %v, want immediate (<200ms)", elapsed)
	}
	if got := len(backend.Peers()); got != 0 {
		t.Fatalf("backend.Peers() after CRDT self revocation = %d, want 0", got)
	}
	if st := s.Status(); st.PeerCount != 0 || st.PSKPeerCount != 0 {
		t.Errorf("Status() after CRDT self revocation = %+v, want PeerCount=0 PSKPeerCount=0", st)
	}
	if got := selfRevokeCalls.Load(); got != 2 {
		t.Errorf("OnSelfRevoked call count after CRDT self revocation = %d, want 2", got)
	}

	staleSelfKT := proto.Clone(reenrolledKT).(*rcnpb.KeyTable)
	staleSelfKT.Epoch = 6
	staleSelfSKT, err := env.signer.SignKeyTable(staleSelfKT)
	if err != nil {
		t.Fatalf("SignKeyTable(stale self epoch 6) error: %v", err)
	}
	if err := s.ApplySignedTable(staleSelfSKT); err != nil {
		t.Fatalf("ApplySignedTable(stale self epoch 6) error: %v", err)
	}
	if got := len(backend.Peers()); got != 0 {
		t.Fatalf("backend.Peers() after stale self table = %d, want 0", got)
	}
	if st := s.Status(); st.Epoch != 6 || st.PeerCount != 0 {
		t.Errorf("Status() after stale self table = %+v, want Epoch=6 PeerCount=0", st)
	}
	appliedMu.Lock()
	gotAppliedPeers := len(lastAppliedKT.GetPeers())
	appliedMu.Unlock()
	if gotAppliedPeers != 0 {
		t.Errorf("OnKeyTableApplied received %d peers after CRDT self revocation, want 0", gotAppliedPeers)
	}
}

func TestSyncer_ClosedDBReadFailsClosed(t *testing.T) {
	t.Parallel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair() error: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "closed.db")
	database := openEndpointDB(t, dbPath)
	if err := database.PutKey(syncer.LastSeenEpochSettingKey, "42"); err != nil {
		t.Fatalf("PutKey() error: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	if _, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
	}); err == nil {
		t.Fatal("syncer.New(closed DB) = nil error, want fail-closed read error")
	}
}

type staticSKTClient struct {
	rcnpb.CoordinationClient
	skt *rcnpb.SignedKeyTable
}

func (c *staticSKTClient) GetKeyTable(_ context.Context, _ *rcnpb.SyncRequest, _ ...grpc.CallOption) (*rcnpb.SignedKeyTable, error) {
	return c.skt, nil
}

func TestSyncer_RebootColdStartHydratesSameEpochAndRejectsRollback(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"sync_once", "watch_full", "watch_updates"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			env := startTestCoord(t, time.Hour)
			dbPath := filepath.Join(t.TempDir(), "endpoint.db")

			backend1 := wireguard.NewMemoryBackend()
			selfPub, err := backend1.EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(self) error: %v", err)
			}
			peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(peer) error: %v", err)
			}

			sktEpoch1, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east")
			if err != nil {
				t.Fatalf("EnrollNode(1) error: %v", err)
			}
			if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west"); err != nil {
				t.Fatalf("EnrollNode(2) error: %v", err)
			}

			db1 := openEndpointDB(t, dbPath)
			s1, err := syncer.New(syncer.Config{
				Client:     env.client,
				Verifier:   env.verifier,
				Backend:    backend1,
				DB:         db1,
				SelfPubKey: selfPub,
				Now:        env.clock.Now,
			})
			if err != nil {
				t.Fatalf("syncer.New(1) error: %v", err)
			}
			if err := s1.SyncOnce(ctx); err != nil {
				t.Fatalf("s1.SyncOnce() error: %v", err)
			}
			if got := s1.Status().Epoch; got != 2 {
				t.Fatalf("s1.Status().Epoch = %d, want 2", got)
			}
			if err := db1.Close(); err != nil {
				t.Fatalf("db1.Close() error: %v", err)
			}

			// Simulate reboot: reopen SQLite at epoch 2 with an empty WireGuard backend
			// while coord is STILL at epoch 2 (no epoch 3 published!).
			db2 := openEndpointDB(t, dbPath)
			t.Cleanup(func() {
				if err := db2.Close(); err != nil {
					t.Errorf("db2.Close() error: %v", err)
				}
			})

			// First verify rollback to epoch E-1 (1) is strictly rejected even before hydration.
			rollbackBackend := wireguard.NewMemoryBackend()
			sRollback, err := syncer.New(syncer.Config{
				Client:     &staticSKTClient{CoordinationClient: env.client, skt: sktEpoch1},
				Verifier:   env.verifier,
				Backend:    rollbackBackend,
				DB:         db2,
				SelfPubKey: selfPub,
				Now:        env.clock.Now,
			})
			if err != nil {
				t.Fatalf("syncer.New(rollback) error: %v", err)
			}
			if err := sRollback.SyncOnce(ctx); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("cold-start SyncOnce(epoch E-1) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
			if len(rollbackBackend.Peers()) != 0 {
				t.Fatalf("rollback backend unexpectedly installed %d peers", len(rollbackBackend.Peers()))
			}

			// Now start rebooted syncer against coord still at epoch E=2 -> peers MUST restore immediately!
			backend2 := wireguard.NewMemoryBackend()
			s2, err := syncer.New(syncer.Config{
				Client:       env.client,
				Verifier:     env.verifier,
				Backend:      backend2,
				DB:           db2,
				SelfPubKey:   selfPub,
				Now:          env.clock.Now,
				UseDeltaSync: mode == "watch_updates",
			})
			if err != nil {
				t.Fatalf("syncer.New(2) error: %v", err)
			}

			switch mode {
			case "sync_once":
				if err := s2.SyncOnce(ctx); err != nil {
					t.Fatalf("rebooted s2.SyncOnce(epoch 2) error: %v", err)
				}
			case "watch_full", "watch_updates":
				runCtx, runCancel := context.WithCancel(ctx)
				runDone := make(chan struct{})
				go func() {
					defer close(runDone)
					_ = s2.Run(runCtx)
				}()
				defer func() {
					runCancel()
					<-runDone
				}()
				if err := s2.WaitForEpoch(ctx, 2); err != nil {
					t.Fatalf("rebooted s2.WaitForEpoch(2) error: %v", err)
				}
			}

			if _, ok := backend2.PeerByKey(peerPub); !ok {
				t.Fatalf("mode=%s: rebooted backend missing peer at persisted epoch 2", mode)
			}
			if st := s2.Status(); st.Epoch != 2 || st.PeerCount != 1 {
				t.Fatalf("mode=%s: rebooted Status() = (epoch=%d peers=%d), want (2, 1)", mode, st.Epoch, st.PeerCount)
			}
			if !s2.IsAuthorizedPeer(peerPub) {
				t.Fatalf("mode=%s: IsAuthorizedPeer(peerPub) = false after cold-start hydration, want true", mode)
			}
		})
	}
}

func TestSyncer_ZeroDurationLeaseFailsClosed(t *testing.T) {
	t.Parallel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	// Simulate an RTC-less endpoint stuck at Unix epoch 0 (1970) so wall-clock
	// check now.Unix() <= ExpiresAtUnix passes, while IssuedAtUnix == ExpiresAtUnix
	// yields leaseDuration == 0.
	wallClk := &testClock{now: time.Unix(0, 0).UTC()}
	monoClk := &testMonoClock{elapsed: 10 * time.Second}

	s, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		SelfPubKey: selfPub,
		Now:        wallClk.Now,
		MonoNow:    monoClk.Now,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	zeroLeaseKT := &rcnpb.KeyTable{
		Epoch:         1,
		IssuedAtUnix:  1_700_000_000,
		ExpiresAtUnix: 1_700_000_000,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			{NodeId: 1, WgPublicKey: selfPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 1)}},
			{NodeId: 2, WgPublicKey: peerPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 2)}},
		},
	}
	// Construct a validly signed KeyTable envelope with IssuedAtUnix == ExpiresAtUnix
	// directly via SignPayloadV1 to test fail-closed handling even if a buggy authority
	// signs a zero-duration lease.
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(zeroLeaseKT)
	if err != nil {
		t.Fatalf("Marshal(zero lease) error: %v", err)
	}
	ecdsaSig, mldsaSig, err := env.signer.SignPayloadV1(keytable.V1DomainContext, payload)
	if err != nil {
		t.Fatalf("SignPayloadV1(zero lease) error: %v", err)
	}
	skt := &rcnpb.SignedKeyTable{
		CanonicalPayload: payload,
		SuiteVersion:     rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Signatures: []*rcnpb.Signature{
			{
				Algorithm: rcnpb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_P384_SHA384,
				KeyId:     env.signer.KeyID(),
				Signature: ecdsaSig,
			},
			{
				Algorithm: rcnpb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ML_DSA_65,
				KeyId:     env.signer.KeyID(),
				Signature: mldsaSig,
			},
		},
	}

	if err := s.ApplySignedTable(skt); !errors.Is(err, keytable.ErrInvalidLease) && !errors.Is(err, keytable.ErrLeaseExpired) {
		t.Fatalf("ApplySignedTable(zero-duration lease) error = %v, want %v or %v", err, keytable.ErrInvalidLease, keytable.ErrLeaseExpired)
	}
	if len(backend.Peers()) != 0 {
		t.Fatalf("backend.Peers() after zero-duration lease = %d, want 0", len(backend.Peers()))
	}
	if s.IsAuthorizedPeer(peerPub) {
		t.Fatal("IsAuthorizedPeer(peerPub) = true after rejected zero-duration lease, want false")
	}
}

func TestSyncer_PersistBeforeApplyFailsClosedOnDBWriteError(t *testing.T) {
	t.Parallel()

	env := startTestCoord(t, time.Hour)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	skt, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west")
	if err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database := openEndpointDB(t, dbPath)
	s, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	// Close DB before ApplySignedTable so PutKey fails.
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error: %v", err)
	}

	if err := s.ApplySignedTable(skt); err == nil {
		t.Fatal("ApplySignedTable(closed DB) = nil, want persistence error")
	}
	if got := backend.ApplyCount(); got != 0 {
		t.Errorf("backend.ApplyCount() = %d, want 0 (must persist epoch before ApplyPeers)", got)
	}
	if got := len(backend.Peers()); got != 0 {
		t.Errorf("backend.Peers() = %d, want 0 after DB write failure", got)
	}
}

func TestSyncer_RevocationGSetPersistenceFilteringAndRestart(t *testing.T) {
	t.Parallel()

	env := startTestCoord(t, time.Hour)
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database := openEndpointDB(t, dbPath)

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerBPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(B) error: %v", err)
	}
	peerCPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(C) error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerBPub, keytable.IPv4(10, 253, 0, 2), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	skt3, err := env.store.EnrollNode(3, peerCPub, keytable.IPv4(10, 253, 0, 3), nil, "eu-west")
	if err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}

	var (
		appliedMu sync.Mutex
		applied   []*rcnpb.KeyTable
	)
	s1, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		OnKeyTableApplied: func(kt *rcnpb.KeyTable) {
			appliedMu.Lock()
			applied = append(applied, proto.Clone(kt).(*rcnpb.KeyTable))
			appliedMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New(1) error: %v", err)
	}
	if err := s1.ApplySignedTable(skt3); err != nil {
		t.Fatalf("s1.ApplySignedTable(3) error: %v", err)
	}
	if !s1.IsAuthorizedPeer(peerBPub) || !s1.IsAuthorizedPeer(peerCPub) || s1.IsAuthorizedPeer(selfPub) {
		t.Fatal("IsAuthorizedPeer mismatch after initial apply")
	}

	// Revoke peer B out-of-band via CRDT certificate.
	revCertB, err := crdt.SignRevocationCert(env.signer, peerBPub, 4, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(B) error: %v", err)
	}
	added, err := s1.MergeRevocationCert(revCertB)
	if err != nil || !added {
		t.Fatalf("MergeRevocationCert(B) = (%v, %v), want (true, nil)", added, err)
	}

	if s1.IsAuthorizedPeer(peerBPub) {
		t.Fatal("IsAuthorizedPeer(revoked B) = true, want false")
	}
	if !s1.IsAuthorizedPeer(peerCPub) {
		t.Fatal("IsAuthorizedPeer(unrevoked C) = false, want true")
	}

	// Downstream OnKeyTableApplied MUST have been notified with a GSet-filtered KeyTable excluding peer B.
	appliedMu.Lock()
	if len(applied) != 2 {
		appliedMu.Unlock()
		t.Fatalf("OnKeyTableApplied count = %d, want 2 (initial + CRDT revocation)", len(applied))
	}
	lastKT := applied[len(applied)-1]
	appliedMu.Unlock()
	for _, p := range lastKT.Peers {
		if bytes.Equal(p.WgPublicKey, peerBPub[:]) {
			t.Fatal("OnKeyTableApplied after MergeRevocationCert still included GSet-revoked peer B")
		}
	}

	// Close and reopen SQLite -> persisted RevocationGSet must reload & verify on restart!
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error: %v", err)
	}
	db2 := openEndpointDB(t, dbPath)
	t.Cleanup(func() {
		if err := db2.Close(); err != nil {
			t.Errorf("db2.Close() error: %v", err)
		}
	})

	var (
		restartedMu sync.Mutex
		restartedKT *rcnpb.KeyTable
	)
	backend2 := wireguard.NewMemoryBackend()
	s2, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend2,
		DB:         db2,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		OnKeyTableApplied: func(kt *rcnpb.KeyTable) {
			restartedMu.Lock()
			restartedKT = proto.Clone(kt).(*rcnpb.KeyTable)
			restartedMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New(restarted) error: %v", err)
	}
	if !s2.Revocations().IsRevoked(peerBPub) {
		t.Fatal("restarted Syncer did not reload persisted revocation for peer B")
	}

	// Apply a higher-epoch KeyTable that STILL contains peer B: both backend and OnKeyTableApplied must exclude peer B.
	staleIncluded := &rcnpb.KeyTable{
		Epoch:         5,
		IssuedAtUnix:  env.clock.Now().Unix(),
		ExpiresAtUnix: env.clock.Now().Add(time.Hour).Unix(),
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			{NodeId: 1, WgPublicKey: selfPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 1)}},
			{NodeId: 2, WgPublicKey: peerBPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 2)}},
			{NodeId: 3, WgPublicKey: peerCPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 3)}},
		},
	}
	skt5, err := env.signer.SignKeyTable(staleIncluded)
	if err != nil {
		t.Fatalf("SignKeyTable(5) error: %v", err)
	}
	if err := s2.ApplySignedTable(skt5); err != nil {
		t.Fatalf("s2.ApplySignedTable(5) error: %v", err)
	}
	if _, ok := backend2.PeerByKey(peerBPub); ok {
		t.Fatal("restarted backend unexpectedly included persisted GSet-revoked peer B")
	}
	if s2.IsAuthorizedPeer(peerBPub) {
		t.Fatal("restarted IsAuthorizedPeer(peer B) = true, want false")
	}
	restartedMu.Lock()
	gotKT := restartedKT
	restartedMu.Unlock()
	if gotKT == nil {
		t.Fatal("restarted OnKeyTableApplied was not called")
	}
	for _, p := range gotKT.Peers {
		if bytes.Equal(p.WgPublicKey, peerBPub[:]) {
			t.Fatal("restarted OnKeyTableApplied received unfiltered GSet-revoked peer B")
		}
	}

	// Tampered persisted revocation JSON must fail closed in syncer.New.
	if err := db2.PutKey(syncer.RevocationGSetSettingKey, `[{"wg_public_key":"AAAA","revoked_epoch":1}]`); err != nil {
		t.Fatalf("PutKey(tampered gset) error: %v", err)
	}
	if _, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    wireguard.NewMemoryBackend(),
		DB:         db2,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
	}); err == nil {
		t.Fatal("syncer.New(tampered persisted RevocationGSet) = nil, want verification error")
	}
}

func TestSyncer_SerializedCallbacksAndIsAuthorizedPeer(t *testing.T) {
	t.Parallel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	skt2, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west")
	if err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	inApplied := make(chan struct{})
	releaseApplied := make(chan struct{})
	var (
		orderMu sync.Mutex
		events  []string
	)
	record := func(ev string) {
		orderMu.Lock()
		events = append(events, ev)
		orderMu.Unlock()
	}

	s, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		OnKeyTableApplied: func(_ *rcnpb.KeyTable) {
			record("applied_start")
			close(inApplied)
			<-releaseApplied
			record("applied_end")
		},
		OnLeaseExpired: func() {
			record("lease_expired")
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	applyDone := make(chan error, 1)
	go func() {
		applyDone <- s.ApplySignedTable(skt2)
	}()

	<-inApplied

	// Advance clock past lease expiry and run CheckLease concurrently while
	// OnKeyTableApplied is still executing. callbackMu must serialize them so
	// OnLeaseExpired does not run until OnKeyTableApplied finishes!
	env.clock.Advance(leaseTTL + time.Second)
	checkDone := make(chan error, 1)
	go func() {
		_, checkErr := s.CheckLease()
		checkDone <- checkErr
	}()

	// Give CheckLease a brief moment to block on callbackMu.
	time.Sleep(30 * time.Millisecond)
	orderMu.Lock()
	midEvents := slices.Clone(events)
	orderMu.Unlock()
	if !slices.Equal(midEvents, []string{"applied_start"}) {
		close(releaseApplied)
		t.Fatalf("events while OnKeyTableApplied blocked = %v, want [applied_start]", midEvents)
	}

	close(releaseApplied)
	if err := <-applyDone; err != nil {
		t.Fatalf("ApplySignedTable() error: %v", err)
	}
	if err := <-checkDone; err != nil {
		t.Fatalf("CheckLease() error: %v", err)
	}

	orderMu.Lock()
	finalEvents := slices.Clone(events)
	orderMu.Unlock()
	wantEvents := []string{"applied_start", "applied_end", "lease_expired"}
	if !slices.Equal(finalEvents, wantEvents) {
		t.Fatalf("callback execution order = %v, want %v", finalEvents, wantEvents)
	}
	if s.IsAuthorizedPeer(peerPub) {
		t.Fatal("IsAuthorizedPeer(peerPub) = true after lease expiry, want false")
	}
}

func TestSyncer_SelfRevocationClearsMemoryStateOnDBWriteFailure(t *testing.T) {
	t.Parallel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New() error: %v", err)
	}

	var (
		selfRevokeCalls atomic.Int32
		appliedCalls    atomic.Int32
	)

	s, err := syncer.New(syncer.Config{
		Verifier:   env.verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		OnSelfRevoked: func() {
			selfRevokeCalls.Add(1)
		},
		OnKeyTableApplied: func(_ *rcnpb.KeyTable) {
			appliedCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(self=1) error: %v", err)
	}
	skt2, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west")
	if err != nil {
		t.Fatalf("EnrollNode(peer=2) error: %v", err)
	}
	if err := s.ApplySignedTable(skt2); err != nil {
		t.Fatalf("ApplySignedTable(initial) error: %v", err)
	}
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(0x50 + i)
	}
	if err := s.SetPeerPSK(peerPub, psk); err != nil {
		t.Fatalf("SetPeerPSK(peer) error: %v", err)
	}
	if !s.IsAuthorizedPeer(peerPub) {
		t.Fatal("IsAuthorizedPeer(peerPub) = false before revocation, want true")
	}

	// Close the SQLite database so persisting LastSeenEpoch fails during self-revocation.
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error: %v", err)
	}

	revokedSKT, err := env.store.RevokeNode(1)
	if err != nil {
		t.Fatalf("RevokeNode(self=1) error: %v", err)
	}

	err = s.ApplySignedTable(revokedSKT)
	if err == nil {
		t.Fatal("ApplySignedTable(self revoked with closed DB) = nil, want PutKey persistence error")
	}

	if got := backend.Peers(); len(got) != 0 {
		t.Fatalf("backend.Peers() after self revocation = %+v, want empty", got)
	}
	if s.IsAuthorizedPeer(peerPub) {
		t.Fatal("IsAuthorizedPeer(peerPub) = true after self revocation with DB failure, want false")
	}
	if got := selfRevokeCalls.Load(); got != 1 {
		t.Fatalf("OnSelfRevoked call count = %d, want 1", got)
	}
	if got := appliedCalls.Load(); got != 2 {
		t.Fatalf("OnKeyTableApplied call count = %d, want 2", got)
	}
	if st := s.Status(); st.PeerCount != 0 || st.PSKPeerCount != 0 {
		t.Fatalf("Status() after self revocation with DB failure = %+v, want PeerCount=0 PSKPeerCount=0", st)
	}
	if err := s.SetPeerPSK(peerPub, psk); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Fatalf("SetPeerPSK(after self revocation with DB failure) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}

	// Subsequent ReapplyPeers must NOT re-install any peers into the backend.
	if err := s.ReapplyPeers(); err != nil {
		t.Fatalf("ReapplyPeers() error = %v, want nil", err)
	}
	if got := backend.Peers(); len(got) != 0 {
		t.Fatalf("backend.Peers() after ReapplyPeers = %+v, want empty", got)
	}
}

type recordingSKTClient struct {
	rcnpb.CoordinationClient
	mu           sync.Mutex
	skt          *rcnpb.SignedKeyTable
	lastReqEpoch uint64
}

func (c *recordingSKTClient) setSKT(skt *rcnpb.SignedKeyTable) {
	c.mu.Lock()
	c.skt = skt
	c.mu.Unlock()
}

func (c *recordingSKTClient) lastRequestedEpoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastReqEpoch
}

func (c *recordingSKTClient) GetKeyTable(ctx context.Context, req *rcnpb.SyncRequest, opts ...grpc.CallOption) (*rcnpb.SignedKeyTable, error) {
	c.mu.Lock()
	c.lastReqEpoch = req.GetLastSeenEpoch()
	skt := c.skt
	c.mu.Unlock()
	if skt != nil {
		return skt, nil
	}
	return c.CoordinationClient.GetKeyTable(ctx, req, opts...)
}

func TestSyncer_SelfRevocationDBFailureRejectsPreRevocationReplay(t *testing.T) {
	t.Parallel()

	for _, retryMode := range []string{"SyncOnce", "ApplySignedTable"} {
		t.Run("retry_via_"+retryMode, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			const leaseTTL = 30 * time.Minute
			env := startTestCoord(t, leaseTTL)
			backend := wireguard.NewMemoryBackend()
			selfPub, err := backend.EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(self) error: %v", err)
			}
			peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(peer) error: %v", err)
			}

			dbPath := filepath.Join(t.TempDir(), "endpoint.db")
			database := openEndpointDB(t, dbPath)
			dbClosed := false
			t.Cleanup(func() {
				if !dbClosed {
					if err := database.Close(); err != nil {
						t.Errorf("database.Close() error: %v", err)
					}
				}
			})

			client := &recordingSKTClient{CoordinationClient: env.client}
			s, err := syncer.New(syncer.Config{
				Client:     client,
				Verifier:   env.verifier,
				Backend:    backend,
				DB:         database,
				SelfPubKey: selfPub,
				Now:        env.clock.Now,
			})
			if err != nil {
				t.Fatalf("syncer.New() error: %v", err)
			}
			t.Cleanup(func() {
				if closeErr := s.Close(); closeErr != nil {
					t.Errorf("s.Close() error: %v", closeErr)
				}
			})

			// Enroll self (node 1) and peer (node 2) -> pre-revocation epoch E-1 = 2.
			if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
				t.Fatalf("EnrollNode(1) error: %v", err)
			}
			preRevokeSKT, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west")
			if err != nil {
				t.Fatalf("EnrollNode(2) error: %v", err)
			}
			if err := s.SyncOnce(ctx); err != nil {
				t.Fatalf("SyncOnce(pre-revocation epoch 2) error: %v", err)
			}
			if st := s.Status(); st.Epoch != 2 || st.PeerCount != 1 {
				t.Fatalf("Status() before revocation = %+v, want Epoch=2 PeerCount=1", st)
			}
			if !s.IsAuthorizedPeer(peerPub) {
				t.Fatal("IsAuthorizedPeer(peerPub) = false before revocation, want true")
			}

			// Start waiting for epoch E = 3; it must stay blocked until E = 3 is durably persisted.
			waitErrCh := make(chan error, 1)
			go func() {
				waitErrCh <- s.WaitForEpoch(ctx, 3)
			}()

			// Induce a temporary SQLite write failure by blocking creation of the DELETE-mode
			// rollback journal file with a directory at the same path.
			journalBlocker := dbPath + "-journal"
			if err := os.Mkdir(journalBlocker, 0o700); err != nil {
				t.Fatalf("os.Mkdir(%q) error: %v", journalBlocker, err)
			}
			if err := database.PutKey("test.probe", "blocked"); err == nil {
				t.Fatal("database.PutKey() unexpectedly succeeded while journal path is blocked")
			}

			// Revoke self at epoch E = 3 while DB writes are failing.
			revokedSKT, err := env.store.RevokeNode(1)
			if err != nil {
				t.Fatalf("RevokeNode(1) error: %v", err)
			}
			if err := s.ApplyUpdate(&rcnpb.KeyTableUpdate{
				Update: &rcnpb.KeyTableUpdate_FullTable{FullTable: revokedSKT},
			}); err == nil {
				t.Fatal("ApplyUpdate(self-revocation with failing DB) = nil, want persistence error")
			}

			if got := backend.Peers(); len(got) != 0 {
				t.Fatalf("backend.Peers() after self revocation = %+v, want empty", got)
			}
			if s.IsAuthorizedPeer(peerPub) {
				t.Fatal("IsAuthorizedPeer(peerPub) = true after self revocation, want false")
			}
			if st := s.Status(); st.Epoch != 3 || st.PeerCount != 0 || st.LastError == "" {
				t.Fatalf("Status() after self revocation with DB failure = %+v, want Epoch=3 PeerCount=0 LastError!=empty", st)
			}
			select {
			case err := <-waitErrCh:
				t.Fatalf("WaitForEpoch(3) unblocked prematurely while DB failed: %v", err)
			default:
			}

			// Recover DB writes and verify SQLite still holds E-1 = 2 before retry.
			if err := os.Remove(journalBlocker); err != nil {
				t.Fatalf("os.Remove(%q) error: %v", journalBlocker, err)
			}
			if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "2" {
				t.Fatalf("SQLite %s after DB recovery (before retry) = %q, want %q", syncer.LastSeenEpochSettingKey, got, "2")
			}
			if err := database.PutKey("test.probe", "recovered"); err != nil {
				t.Fatalf("database.PutKey() after recovery error: %v", err)
			}

			// Replay pre-revocation SignedKeyTable at epoch E-1 = 2 via allowColdStart=true paths
			// (ApplyUpdate and SyncOnce). Both must fail with ErrEpochRollback and resurrect 0 peers.
			if err := s.ApplyUpdate(&rcnpb.KeyTableUpdate{
				Update: &rcnpb.KeyTableUpdate_FullTable{FullTable: preRevokeSKT},
			}); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("ApplyUpdate(replayed epoch E-1) error = %v, want %v", err, keytable.ErrEpochRollback)
			}

			client.setSKT(preRevokeSKT)
			if err := s.SyncOnce(ctx); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("SyncOnce(replayed epoch E-1) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
			if gotReq := client.lastRequestedEpoch(); gotReq != 0 {
				t.Errorf("SyncOnce requested LastSeenEpoch = %d, want 0 while self-revocation epoch is unpersisted", gotReq)
			}

			// An authorized table at the exact same epoch E = 3 must ALSO be strictly rejected
			// with ErrEpochRollback, and SyncOnce must NOT swallow it or clear lastErr.
			authorizedEpoch3SKT, err := env.signer.SignKeyTable(&rcnpb.KeyTable{
				Epoch:         3,
				IssuedAtUnix:  env.clock.Now().Unix(),
				ExpiresAtUnix: env.clock.Now().Add(leaseTTL).Unix(),
				SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
				Peers: []*rcnpb.PeerRecord{
					{NodeId: 1, WgPublicKey: selfPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 1)}},
					{NodeId: 2, WgPublicKey: peerPub[:], MgmtIp: &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 2)}},
				},
			})
			if err != nil {
				t.Fatalf("SignKeyTable(authorized epoch 3) error: %v", err)
			}
			if err := s.ApplySignedTable(authorizedEpoch3SKT); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("ApplySignedTable(authorized epoch E) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
			client.setSKT(authorizedEpoch3SKT)
			if err := s.SyncOnce(ctx); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("SyncOnce(authorized epoch E) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
			if st := s.Status(); st.LastError == "" {
				t.Fatal("Status().LastError was cleared while self-revocation epoch is still unpersisted")
			}

			if got := backend.Peers(); len(got) != 0 {
				t.Fatalf("backend.Peers() after replay rejections = %+v, want empty", got)
			}
			if s.IsAuthorizedPeer(peerPub) {
				t.Fatal("IsAuthorizedPeer(peerPub) = true after replay rejections, want false")
			}
			select {
			case err := <-waitErrCh:
				t.Fatalf("WaitForEpoch(3) unblocked before epoch 3 persisted: %v", err)
			default:
			}

			// Retry the verified self-revoking table at epoch E = 3 after DB recovery.
			if retryMode == "SyncOnce" {
				client.setSKT(nil)
				if err := s.SyncOnce(ctx); err != nil {
					t.Fatalf("SyncOnce(retry self-revocation epoch 3) error: %v", err)
				}
				if gotReq := client.lastRequestedEpoch(); gotReq != 0 {
					t.Errorf("SyncOnce(retry) requested LastSeenEpoch = %d, want 0", gotReq)
				}
			} else {
				if err := s.ApplySignedTable(revokedSKT); err != nil {
					t.Fatalf("ApplySignedTable(retry self-revocation epoch 3) error: %v", err)
				}
			}

			// Verify durable persistence, cleared lastErr, and unblocked WaitForEpoch(3).
			if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
				t.Fatalf("SQLite %s after recovery retry = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
			}
			if st := s.Status(); st.Epoch != 3 || st.PeerCount != 0 || st.LastError != "" {
				t.Fatalf("Status() after recovery retry = %+v, want Epoch=3 PeerCount=0 LastError=\"\"", st)
			}
			select {
			case err := <-waitErrCh:
				if err != nil {
					t.Fatalf("WaitForEpoch(3) returned error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("WaitForEpoch(3) remained blocked after self-revocation epoch 3 was persisted")
			}

			// Subsequent SyncOnce now sends LastSeenEpoch=3 (no longer 0) and succeeds cleanly.
			client.setSKT(nil)
			if err := s.SyncOnce(ctx); err != nil {
				t.Fatalf("SyncOnce(steady state at epoch 3) error: %v", err)
			}
			if gotReq := client.lastRequestedEpoch(); gotReq != 3 {
				t.Errorf("SyncOnce(steady state) requested LastSeenEpoch = %d, want 3", gotReq)
			}

			// Restart Syncer from SQLite: must reload epoch 3 and strictly reject E-1 replay.
			if err := database.Close(); err != nil {
				t.Fatalf("database.Close() error: %v", err)
			}
			dbClosed = true

			db2 := openEndpointDB(t, dbPath)
			t.Cleanup(func() {
				if err := db2.Close(); err != nil {
					t.Errorf("db2.Close() error: %v", err)
				}
			})
			s2, err := syncer.New(syncer.Config{
				Client:     env.client,
				Verifier:   env.verifier,
				Backend:    wireguard.NewMemoryBackend(),
				DB:         db2,
				SelfPubKey: selfPub,
				Now:        env.clock.Now,
			})
			if err != nil {
				t.Fatalf("syncer.New(restarted) error: %v", err)
			}
			t.Cleanup(func() {
				if closeErr := s2.Close(); closeErr != nil {
					t.Errorf("s2.Close() error: %v", closeErr)
				}
			})
			if got := s2.Status().Epoch; got != 3 {
				t.Fatalf("restarted s2.Status().Epoch = %d, want 3", got)
			}
			if err := s2.ApplySignedTable(preRevokeSKT); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("restarted ApplySignedTable(E-1) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
			if err := s2.ApplyUpdate(&rcnpb.KeyTableUpdate{
				Update: &rcnpb.KeyTableUpdate_FullTable{FullTable: preRevokeSKT},
			}); !errors.Is(err, keytable.ErrEpochRollback) {
				t.Fatalf("restarted ApplyUpdate(E-1) error = %v, want %v", err, keytable.ErrEpochRollback)
			}
		})
	}
}

type failApplyBackend struct {
	*wireguard.MemoryBackend
	mu       sync.Mutex
	applyErr error
	onApply  func([]wireguard.PeerConfig)
}

func (b *failApplyBackend) setApplyErr(err error) {
	b.mu.Lock()
	b.applyErr = err
	b.mu.Unlock()
}

func (b *failApplyBackend) setOnApply(fn func([]wireguard.PeerConfig)) {
	b.mu.Lock()
	b.onApply = fn
	b.mu.Unlock()
}

func (b *failApplyBackend) ApplyPeers(peers []wireguard.PeerConfig) error {
	b.mu.Lock()
	err := b.applyErr
	hook := b.onApply
	b.mu.Unlock()
	if hook != nil {
		hook(peers)
	}
	if err != nil {
		return err
	}
	return b.MemoryBackend.ApplyPeers(peers)
}

func TestSyncer_AtomicSnapshotDuringApplyPeersAndOnApplyFailed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	monoClk := &testMonoClock{elapsed: 10 * time.Second}

	memBackend := wireguard.NewMemoryBackend()
	backend := &failApplyBackend{MemoryBackend: memBackend}
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peer1Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer1) error: %v", err)
	}
	peer2Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer2) error: %v", err)
	}

	var (
		s                *syncer.Syncer
		bridgeMu         sync.Mutex
		bridgeSockets    = make(map[[32]byte]string)
		applyFailedCount atomic.Int32
	)
	s, err = syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		MonoNow:    monoClk.Now,
		EndpointOverride: func(peer wireguard.PeerConfig) []string {
			var ep string
			switch peer.PublicKey {
			case peer1Pub:
				ep = "127.0.0.1:45101"
			case peer2Pub:
				ep = "127.0.0.1:45102"
			default:
				return nil
			}
			bridgeMu.Lock()
			bridgeSockets[peer.PublicKey] = ep
			bridgeMu.Unlock()
			return []string{ep}
		},
		OnApplyFailed: func() {
			applyFailedCount.Add(1)
			bridgeMu.Lock()
			for pub := range bridgeSockets {
				if !s.IsAuthorizedPeer(pub) {
					delete(bridgeSockets, pub)
				}
			}
			bridgeMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	// (i) Initial sync of brand-new peer1: during ApplyPeers, Status() and
	// IsAuthorizedPeer must NOT observe a torn or premature state.
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peer1Pub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.1", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}

	hookCalled := false
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		hookCalled = true
		st := s.Status()
		if st.Epoch != 0 || st.PeerCount != 0 || !st.ExpiresAt.IsZero() || st.LeaseExpired {
			t.Errorf("torn Status() during initial ApplyPeers: %+v, want Epoch=0 PeerCount=0 ExpiresAt=zero LeaseExpired=false", st)
		}
		if s.IsAuthorizedPeer(peer1Pub) {
			t.Error("IsAuthorizedPeer(peer1Pub) = true prematurely during initial ApplyPeers, want false")
		}
	})
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(initial brand-new peer) error: %v", err)
	}
	if !hookCalled {
		t.Fatal("ApplyPeers hook was not invoked on initial sync")
	}
	peer1Cfg, ok := backend.PeerByKey(peer1Pub)
	if !ok || !slices.Equal(peer1Cfg.Endpoints, []string{"127.0.0.1:45101"}) {
		t.Fatalf("initial peer1 endpoints = %v (ok=%v), want [127.0.0.1:45101]", peer1Cfg.Endpoints, ok)
	}
	if !s.IsAuthorizedPeer(peer1Pub) {
		t.Fatal("IsAuthorizedPeer(peer1Pub) = false after initial sync, want true")
	}

	// (ii) Expire lease and run CheckLease so LeaseExpired=true; then refresh
	// the KeyTable. During ApplyPeers, Status() must still reflect the expired
	// pre-apply snapshot (never new ExpiresAt/LeaseExpired=false with old Epoch/Peers).
	prevExp := s.Status().ExpiresAt
	env.clock.Advance(leaseTTL + time.Minute)
	monoClk.Advance(leaseTTL + time.Minute)
	if expired, err := s.CheckLease(); err != nil || !expired {
		t.Fatalf("CheckLease() = (%v, %v), want (true, nil)", expired, err)
	}
	if _, err := env.store.RefreshLease(); err != nil {
		t.Fatalf("RefreshLease() error: %v", err)
	}

	hookCalled = false
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		hookCalled = true
		st := s.Status()
		if st.Epoch != 2 || st.PeerCount != 0 || !st.LeaseExpired || !st.ExpiresAt.Equal(prevExp) {
			t.Errorf("torn Status() during post-expiry ApplyPeers: %+v, want Epoch=2 PeerCount=0 LeaseExpired=true ExpiresAt=%v", st, prevExp)
		}
		if s.IsAuthorizedPeer(peer1Pub) {
			t.Error("IsAuthorizedPeer(peer1Pub) = true prematurely during post-expiry ApplyPeers, want false")
		}
	})
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(refreshed lease) error: %v", err)
	}
	if !hookCalled {
		t.Fatal("ApplyPeers hook was not invoked on refreshed lease sync")
	}
	if st := s.Status(); st.Epoch != 3 || st.PeerCount != 1 || st.LeaseExpired || !st.ExpiresAt.After(prevExp) {
		t.Fatalf("Status() after refreshed lease = %+v, want Epoch=3 PeerCount=1 LeaseExpired=false ExpiresAt>%v", st, prevExp)
	}
	if !s.IsAuthorizedPeer(peer1Pub) {
		t.Fatal("IsAuthorizedPeer(peer1Pub) = false after lease refresh, want true")
	}

	// (iii) When ApplyPeers fails for newly added peer2: Status()/IsAuthorizedPeer
	// never expose peer2 during ApplyPeers, and OnApplyFailed fires to prune peer2's
	// newly allocated bridge socket (zero leaked sockets) while retaining peer1.
	if _, err := env.store.EnrollNode(3, peer2Pub, keytable.IPv4(10, 253, 0, 3), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "eu-west"); err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}
	prevExp = s.Status().ExpiresAt
	backend.setApplyErr(errors.New("simulated wireguard apply failure"))
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		st := s.Status()
		if st.Epoch != 3 || st.PeerCount != 1 || st.LeaseExpired || !st.ExpiresAt.Equal(prevExp) {
			t.Errorf("torn Status() during failing ApplyPeers: %+v, want Epoch=3 PeerCount=1 LeaseExpired=false ExpiresAt=%v", st, prevExp)
		}
		if s.IsAuthorizedPeer(peer2Pub) {
			t.Error("IsAuthorizedPeer(peer2Pub) = true during failing ApplyPeers, want false")
		}
		if !s.IsAuthorizedPeer(peer1Pub) {
			t.Error("IsAuthorizedPeer(peer1Pub) = false during failing ApplyPeers, want true")
		}
	})
	if err := s.SyncOnce(ctx); err == nil {
		t.Fatal("SyncOnce(peer2 with ApplyPeers error) = nil, want error")
	}
	if got := applyFailedCount.Load(); got != 1 {
		t.Fatalf("OnApplyFailed call count = %d, want 1", got)
	}
	if s.IsAuthorizedPeer(peer2Pub) {
		t.Fatal("IsAuthorizedPeer(peer2Pub) = true after ApplyPeers failure, want false")
	}
	if !s.IsAuthorizedPeer(peer1Pub) {
		t.Fatal("IsAuthorizedPeer(peer1Pub) = false after peer2 ApplyPeers failure, want true")
	}
	bridgeMu.Lock()
	_, hasPeer1Bridge := bridgeSockets[peer1Pub]
	_, hasPeer2Bridge := bridgeSockets[peer2Pub]
	bridgeMu.Unlock()
	if !hasPeer1Bridge || hasPeer2Bridge {
		t.Fatalf("bridgeSockets after ApplyPeers failure: peer1=%v peer2=%v, want peer1=true peer2=false", hasPeer1Bridge, hasPeer2Bridge)
	}

	// (iv) If lease expires and refreshed table fails in ApplyPeers, OnApplyFailed
	// fires and prunes all unauthorized sockets while IsAuthorizedPeer stays false.
	env.clock.Advance(leaseTTL + time.Minute)
	monoClk.Advance(leaseTTL + time.Minute)
	if _, err := env.store.RefreshLease(); err != nil {
		t.Fatalf("RefreshLease(2) error: %v", err)
	}
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		if s.IsAuthorizedPeer(peer1Pub) || s.IsAuthorizedPeer(peer2Pub) {
			t.Error("IsAuthorizedPeer returned true during failing ApplyPeers on expired lease, want false")
		}
	})
	if err := s.SyncOnce(ctx); err == nil {
		t.Fatal("SyncOnce(refreshed lease with ApplyPeers error) = nil, want error")
	}
	if got := applyFailedCount.Load(); got != 2 {
		t.Fatalf("OnApplyFailed call count = %d, want 2", got)
	}
	if s.IsAuthorizedPeer(peer1Pub) || s.IsAuthorizedPeer(peer2Pub) {
		t.Fatal("IsAuthorizedPeer returned true after failed ApplyPeers on expired lease, want false")
	}
	bridgeMu.Lock()
	leakedCount := len(bridgeSockets)
	bridgeMu.Unlock()
	if leakedCount != 0 {
		t.Fatalf("bridgeSockets count after expired failed ApplyPeers = %d, want 0", leakedCount)
	}

	// (v) Once ApplyPeers recovers, syncing succeeds without calling OnApplyFailed
	// and installs overrides for both peers.
	backend.setApplyErr(nil)
	backend.setOnApply(nil)
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(after ApplyPeers recovery) error: %v", err)
	}
	if got := applyFailedCount.Load(); got != 2 {
		t.Fatalf("OnApplyFailed call count after recovery = %d, want 2", got)
	}
	peer1Cfg, ok1 := backend.PeerByKey(peer1Pub)
	peer2Cfg, ok2 := backend.PeerByKey(peer2Pub)
	if !ok1 || !slices.Equal(peer1Cfg.Endpoints, []string{"127.0.0.1:45101"}) {
		t.Fatalf("recovered peer1 endpoints = %v (ok=%v), want [127.0.0.1:45101]", peer1Cfg.Endpoints, ok1)
	}
	if !ok2 || !slices.Equal(peer2Cfg.Endpoints, []string{"127.0.0.1:45102"}) {
		t.Fatalf("recovered peer2 endpoints = %v (ok=%v), want [127.0.0.1:45102]", peer2Cfg.Endpoints, ok2)
	}
	if !s.IsAuthorizedPeer(peer1Pub) || !s.IsAuthorizedPeer(peer2Pub) {
		t.Fatal("IsAuthorizedPeer = false for peer1 or peer2 after recovery, want true for both")
	}
}

type recordingWatchClient struct {
	rcnpb.CoordinationClient
	reqEpochs chan uint64
}

func (c *recordingWatchClient) recordEpoch(epoch uint64) {
	select {
	case c.reqEpochs <- epoch:
	default:
	}
}

func (c *recordingWatchClient) WatchKeyTableUpdates(ctx context.Context, in *rcnpb.SyncRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[rcnpb.KeyTableUpdate], error) {
	c.recordEpoch(in.GetLastSeenEpoch())
	return c.CoordinationClient.WatchKeyTableUpdates(ctx, in, opts...)
}

func (c *recordingWatchClient) WatchKeyTable(ctx context.Context, in *rcnpb.SyncRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[rcnpb.SignedKeyTable], error) {
	c.recordEpoch(in.GetLastSeenEpoch())
	return c.CoordinationClient.WatchKeyTable(ctx, in, opts...)
}

func TestSyncer_SelfRevocationUnpersistedRecoveryWatchdogAndStream(t *testing.T) {
	t.Parallel()

	t.Run("watchdog_CheckLease_recovery", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		env := startTestCoord(t, 30*time.Minute)
		backend := wireguard.NewMemoryBackend()
		selfPub, err := backend.EnsureKeyPair()
		if err != nil {
			t.Fatalf("EnsureKeyPair(self) error: %v", err)
		}
		peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
		if err != nil {
			t.Fatalf("EnsureKeyPair(peer) error: %v", err)
		}

		dbPath := filepath.Join(t.TempDir(), "endpoint.db")
		database := openEndpointDB(t, dbPath)
		t.Cleanup(func() {
			if err := database.Close(); err != nil {
				t.Errorf("database.Close() error: %v", err)
			}
		})

		s, err := syncer.New(syncer.Config{
			Client:     env.client,
			Verifier:   env.verifier,
			Backend:    backend,
			DB:         database,
			SelfPubKey: selfPub,
			Now:        env.clock.Now,
		})
		if err != nil {
			t.Fatalf("syncer.New() error: %v", err)
		}
		t.Cleanup(func() {
			if closeErr := s.Close(); closeErr != nil {
				t.Errorf("s.Close() error: %v", closeErr)
			}
		})

		if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
			t.Fatalf("EnrollNode(1) error: %v", err)
		}
		if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
			t.Fatalf("EnrollNode(2) error: %v", err)
		}
		if err := s.SyncOnce(ctx); err != nil {
			t.Fatalf("SyncOnce(epoch 2) error: %v", err)
		}

		waitErrCh := make(chan error, 1)
		go func() {
			waitErrCh <- s.WaitForEpoch(ctx, 3)
		}()

		journalBlocker := dbPath + "-journal"
		if err := os.Mkdir(journalBlocker, 0o700); err != nil {
			t.Fatalf("os.Mkdir(%q) error: %v", journalBlocker, err)
		}

		revokedSKT, err := env.store.RevokeNode(1)
		if err != nil {
			t.Fatalf("RevokeNode(1) error: %v", err)
		}
		if err := s.ApplyUpdate(&rcnpb.KeyTableUpdate{
			Update: &rcnpb.KeyTableUpdate_FullTable{FullTable: revokedSKT},
		}); err == nil {
			t.Fatal("ApplyUpdate(self-revocation with blocked DB) = nil, want persistence error")
		}

		// While DB writes are still failing, CheckLease reports persistence failure
		// and WaitForEpoch(3) stays blocked.
		if expired, err := s.CheckLease(); expired || err == nil {
			t.Fatalf("CheckLease(while DB blocked) = (%v, %v), want (false, non-nil)", expired, err)
		}
		select {
		case err := <-waitErrCh:
			t.Fatalf("WaitForEpoch(3) unblocked prematurely while DB blocked: %v", err)
		default:
		}

		// Recover DB writes; CheckLease must persist epoch 3 to SQLite, clear
		// LastError, and unblock WaitForEpoch(3) even without a stream reconnect.
		if err := os.Remove(journalBlocker); err != nil {
			t.Fatalf("os.Remove(%q) error: %v", journalBlocker, err)
		}
		if expired, err := s.CheckLease(); expired || err != nil {
			t.Fatalf("CheckLease(after DB recovery) = (%v, %v), want (false, nil)", expired, err)
		}
		if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
			t.Fatalf("SQLite %s after CheckLease recovery = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
		}
		if st := s.Status(); st.Epoch != 3 || st.LastError != "" || st.PeerCount != 0 {
			t.Fatalf("Status() after CheckLease recovery = %+v, want Epoch=3 LastError=\"\" PeerCount=0", st)
		}
		select {
		case err := <-waitErrCh:
			if err != nil {
				t.Fatalf("WaitForEpoch(3) returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("WaitForEpoch(3) remained blocked after CheckLease persisted epoch 3")
		}
	})

	for _, tc := range []struct {
		name         string
		useDeltaSync bool
	}{
		{name: "stream_watchOnceUpdates_reconnect", useDeltaSync: true},
		{name: "stream_watchOnce_reconnect", useDeltaSync: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			env := startTestCoord(t, 30*time.Minute)
			backend := wireguard.NewMemoryBackend()
			selfPub, err := backend.EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(self) error: %v", err)
			}
			peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
			if err != nil {
				t.Fatalf("EnsureKeyPair(peer) error: %v", err)
			}

			dbPath := filepath.Join(t.TempDir(), "endpoint.db")
			database := openEndpointDB(t, dbPath)
			t.Cleanup(func() {
				if err := database.Close(); err != nil {
					t.Errorf("database.Close() error: %v", err)
				}
			})

			watchClient := &recordingWatchClient{
				CoordinationClient: env.client,
				reqEpochs:          make(chan uint64, 64),
			}
			s, err := syncer.New(syncer.Config{
				Client:           watchClient,
				Verifier:         env.verifier,
				Backend:          backend,
				DB:               database,
				SelfPubKey:       selfPub,
				Now:              env.clock.Now,
				UseDeltaSync:     tc.useDeltaSync,
				WatchdogInterval: time.Hour, // Disable watchdog ticks so recovery must come from stream reconnect.
				BackoffBase:      5 * time.Millisecond,
				BackoffMax:       20 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("syncer.New() error: %v", err)
			}

			runCtx, runCancel := context.WithCancel(ctx)
			runDone := make(chan struct{})
			go func() {
				defer close(runDone)
				_ = s.Run(runCtx)
			}()
			defer func() {
				runCancel()
				<-runDone
			}()

			if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
				t.Fatalf("EnrollNode(1) error: %v", err)
			}
			if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
				t.Fatalf("EnrollNode(2) error: %v", err)
			}
			if err := s.WaitForEpoch(ctx, 2); err != nil {
				t.Fatalf("WaitForEpoch(2) error: %v", err)
			}

			// Drain initial connection request epochs.
		drainLoop:
			for {
				select {
				case <-watchClient.reqEpochs:
				default:
					break drainLoop
				}
			}

			waitErrCh := make(chan error, 1)
			go func() {
				waitErrCh <- s.WaitForEpoch(ctx, 3)
			}()

			journalBlocker := dbPath + "-journal"
			if err := os.Mkdir(journalBlocker, 0o700); err != nil {
				t.Fatalf("os.Mkdir(%q) error: %v", journalBlocker, err)
			}

			// Self-revoke at epoch 3 on the open stream while DB writes fail.
			if _, err := env.store.RevokeNode(1); err != nil {
				t.Fatalf("RevokeNode(1) error: %v", err)
			}

			// watchOnceUpdates / watchOnce must break out of stream.Recv() and
			// reconnect with syncRequestEpoch() == 0 instead of staying stuck.
			select {
			case reqEpoch := <-watchClient.reqEpochs:
				if reqEpoch != 0 {
					t.Fatalf("reconnect requested LastSeenEpoch = %d, want 0", reqEpoch)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("stream did not break out and reconnect after unpersisted self-revocation")
			}

			if st := s.Status(); st.Epoch != 3 || st.PeerCount != 0 || st.LastError == "" {
				t.Fatalf("Status() while DB blocked = %+v, want Epoch=3 PeerCount=0 LastError!=empty", st)
			}
			select {
			case err := <-waitErrCh:
				t.Fatalf("WaitForEpoch(3) unblocked prematurely while DB blocked: %v", err)
			default:
			}

			// Recover DB writes; the reconnect loop must persist epoch 3 and
			// unblock WaitForEpoch(3) automatically.
			if err := os.Remove(journalBlocker); err != nil {
				t.Fatalf("os.Remove(%q) error: %v", journalBlocker, err)
			}
			select {
			case err := <-waitErrCh:
				if err != nil {
					t.Fatalf("WaitForEpoch(3) returned error: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("WaitForEpoch(3) remained blocked after DB recovery on stream reconnect")
			}

			if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
				t.Fatalf("SQLite %s after stream reconnect recovery = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
			}
			if st := s.Status(); st.Epoch != 3 || st.LastError != "" || st.PeerCount != 0 {
				t.Fatalf("Status() after stream reconnect recovery = %+v, want Epoch=3 LastError=\"\" PeerCount=0", st)
			}
		})
	}
}

func TestSyncer_EndpointOverrideFilteringLeaseGuardAndOnApplyFailed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	monoClk := &testMonoClock{elapsed: 10 * time.Second}

	memBackend := wireguard.NewMemoryBackend()
	backend := &failApplyBackend{MemoryBackend: memBackend}
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peer1Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer1) error: %v", err)
	}
	peer2Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer2) error: %v", err)
	}
	peer3Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer3) error: %v", err)
	}

	var (
		s                *syncer.Syncer
		overrideMu       sync.Mutex
		overrideSeen     []wireguard.PeerConfig
		bridgeSockets    = make(map[[32]byte]string)
		applyFailedCount atomic.Int32
	)
	resetOverrideSeen := func() {
		overrideMu.Lock()
		overrideSeen = nil
		overrideMu.Unlock()
	}
	seenOverridePub := func(pub [32]byte) bool {
		overrideMu.Lock()
		defer overrideMu.Unlock()
		for _, p := range overrideSeen {
			if p.PublicKey == pub {
				return true
			}
		}
		return false
	}
	overrideSeenCount := func() int {
		overrideMu.Lock()
		defer overrideMu.Unlock()
		return len(overrideSeen)
	}

	s, err = syncer.New(syncer.Config{
		Client:        env.client,
		Verifier:      env.verifier,
		Backend:       backend,
		SelfPubKey:    selfPub,
		Now:           env.clock.Now,
		MonoNow:       monoClk.Now,
		LazyKeepalive: true,
		EndpointOverride: func(peer wireguard.PeerConfig) []string {
			var ep string
			switch peer.PublicKey {
			case peer1Pub:
				ep = "127.0.0.1:46101"
			case peer2Pub:
				ep = "127.0.0.1:46102"
			case peer3Pub:
				ep = "127.0.0.1:46103"
			default:
				return nil
			}
			overrideMu.Lock()
			overrideSeen = append(overrideSeen, peer)
			bridgeSockets[peer.PublicKey] = ep
			overrideMu.Unlock()
			return []string{ep}
		},
		OnApplyFailed: func() {
			applyFailedCount.Add(1)
			overrideMu.Lock()
			for pub := range bridgeSockets {
				if !s.IsAuthorizedPeer(pub) {
					delete(bridgeSockets, pub)
				}
			}
			overrideMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	// Enroll self (1), peer1 (2), peer2 (3) and sync epoch 3.
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peer1Pub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.1", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if _, err := env.store.EnrollNode(3, peer2Pub, keytable.IPv4(10, 253, 0, 3), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "eu-west"); err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 3) error: %v", err)
	}

	// 1. MergeRevocationCert(peer2) fails in backend.ApplyPeers:
	//    - OnApplyFailed must fire cleanly without deadlocking (even though
	//      MergeRevocationCert already holds callbackMu) and prune peer2's bridge socket.
	//    - peer2 remains in s.basePeers because ApplyPeers failed, yet subsequent
	//      ReapplyPeers / SetPeerPSK / MarkPeerActive must NEVER pass peer2 to EndpointOverride.
	backend.setApplyErr(errors.New("simulated wireguard apply failure"))
	resetOverrideSeen()

	revCert2, err := crdt.SignRevocationCert(env.signer, peer2Pub, 4, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(peer2) error: %v", err)
	}
	if added, err := s.MergeRevocationCert(revCert2); err == nil || !added {
		t.Fatalf("MergeRevocationCert(peer2 with failing ApplyPeers) = (%v, %v), want (true, non-nil)", added, err)
	}
	if got := applyFailedCount.Load(); got != 1 {
		t.Fatalf("OnApplyFailed count after MergeRevocationCert failure = %d, want 1", got)
	}
	if seenOverridePub(peer2Pub) {
		t.Fatal("EndpointOverride was called for revoked peer2 during MergeRevocationCert")
	}
	overrideMu.Lock()
	_, hasPeer2Socket := bridgeSockets[peer2Pub]
	overrideMu.Unlock()
	if hasPeer2Socket {
		t.Fatal("revoked peer2 bridge socket was not pruned by OnApplyFailed")
	}

	// Subsequent ReapplyPeers must not pass revoked peer2 to EndpointOverride and
	// must invoke OnApplyFailed cleanly without deadlocking on ApplyPeers failure.
	resetOverrideSeen()
	if err := s.ReapplyPeers(); err == nil {
		t.Fatal("ReapplyPeers(with failing ApplyPeers) = nil, want error")
	}
	if seenOverridePub(peer2Pub) {
		t.Fatal("ReapplyPeers passed revoked peer2 to EndpointOverride")
	}
	if !seenOverridePub(peer1Pub) {
		t.Fatal("ReapplyPeers did not pass authorized peer1 to EndpointOverride")
	}
	if got := applyFailedCount.Load(); got != 2 {
		t.Fatalf("OnApplyFailed count after ReapplyPeers failure = %d, want 2", got)
	}

	// SetPeerPSK on revoked peer2 must fail closed with ErrPeerNotActive and
	// must not invoke EndpointOverride; SetPeerPSK on peer1 must not pass peer2
	// to EndpointOverride and must invoke OnApplyFailed on ApplyPeers failure.
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(0x70 + i)
	}
	resetOverrideSeen()
	if err := s.SetPeerPSK(peer2Pub, psk); !errors.Is(err, syncer.ErrPeerNotActive) {
		t.Fatalf("SetPeerPSK(revoked peer2) error = %v, want %v", err, syncer.ErrPeerNotActive)
	}
	if overrideSeenCount() != 0 {
		t.Fatalf("SetPeerPSK(revoked peer2) invoked EndpointOverride %d times, want 0", overrideSeenCount())
	}

	resetOverrideSeen()
	if err := s.SetPeerPSK(peer1Pub, psk); err == nil {
		t.Fatal("SetPeerPSK(peer1 with failing ApplyPeers) = nil, want error")
	}
	if seenOverridePub(peer2Pub) {
		t.Fatal("SetPeerPSK(peer1) passed revoked peer2 to EndpointOverride")
	}
	if got := applyFailedCount.Load(); got != 3 {
		t.Fatalf("OnApplyFailed count after SetPeerPSK failure = %d, want 3", got)
	}

	// MarkPeerActive on revoked peer2 must not invoke EndpointOverride;
	// MarkPeerActive on peer1 must not pass peer2 to EndpointOverride and must
	// invoke OnApplyFailed on ApplyPeers failure.
	resetOverrideSeen()
	s.MarkPeerActive(peer2Pub)
	if overrideSeenCount() != 0 {
		t.Fatalf("MarkPeerActive(revoked peer2) invoked EndpointOverride %d times, want 0", overrideSeenCount())
	}

	resetOverrideSeen()
	s.MarkPeerActive(peer1Pub)
	if seenOverridePub(peer2Pub) {
		t.Fatal("MarkPeerActive(peer1) passed revoked peer2 to EndpointOverride")
	}
	if got := applyFailedCount.Load(); got != 4 {
		t.Fatalf("OnApplyFailed count after MarkPeerActive failure = %d, want 4", got)
	}

	// 2. Recover ApplyPeers, enroll peer3 (inactive/KeepaliveSeconds==0), then
	//    expire the lease WITHOUT running CheckLease yet. ReapplyPeers,
	//    SetPeerPSK, MarkPeerActive, and MergeRevocationCert must NOT pass any
	//    peer to EndpointOverride.
	backend.setApplyErr(nil)
	if _, err := env.store.EnrollNode(4, peer3Pub, keytable.IPv4(10, 253, 0, 4), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.3", Port: 51820}}, "ap-east"); err != nil {
		t.Fatalf("EnrollNode(4) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 4) error: %v", err)
	}

	env.clock.Advance(leaseTTL + time.Minute)
	monoClk.Advance(leaseTTL + time.Minute)

	resetOverrideSeen()
	if err := s.ReapplyPeers(); !errors.Is(err, keytable.ErrLeaseExpired) {
		t.Fatalf("ReapplyPeers(expired lease before CheckLease) error = %v, want %v", err, keytable.ErrLeaseExpired)
	}
	if err := s.SetPeerPSK(peer1Pub, psk); !errors.Is(err, keytable.ErrLeaseExpired) {
		t.Fatalf("SetPeerPSK(expired lease before CheckLease) error = %v, want %v", err, keytable.ErrLeaseExpired)
	}
	s.MarkPeerActive(peer3Pub)
	if overrideSeenCount() != 0 {
		t.Fatalf("EndpointOverride called %d times on expired lease before CheckLease, want 0", overrideSeenCount())
	}

	// MergeRevocationCert while lease is expired (before CheckLease) must purge
	// fail-closed and must NOT pass remaining stale peers to EndpointOverride.
	revCert3, err := crdt.SignRevocationCert(env.signer, peer3Pub, 5, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(peer3) error: %v", err)
	}
	if added, err := s.MergeRevocationCert(revCert3); err != nil || !added {
		t.Fatalf("MergeRevocationCert(peer3 on expired lease) = (%v, %v), want (true, nil)", added, err)
	}
	if overrideSeenCount() != 0 {
		t.Fatalf("MergeRevocationCert on expired lease invoked EndpointOverride %d times, want 0", overrideSeenCount())
	}
	if got := backend.Peers(); len(got) != 0 {
		t.Fatalf("backend.Peers() after MergeRevocationCert on expired lease = %+v, want empty", got)
	}
}

type fakeUpdatesStream struct {
	grpc.ClientStream
	ctx      context.Context
	updates  []*rcnpb.KeyTableUpdate
	idx      int
	blockEnd bool
}

func (f *fakeUpdatesStream) Context() context.Context {
	return f.ctx
}

func (f *fakeUpdatesStream) Recv() (*rcnpb.KeyTableUpdate, error) {
	if f.idx < len(f.updates) {
		upd := f.updates[f.idx]
		f.idx++
		return upd, nil
	}
	if f.blockEnd {
		<-f.ctx.Done()
		return nil, f.ctx.Err()
	}
	return nil, context.Canceled
}

type streamCtxCaptureClient struct {
	rcnpb.CoordinationClient
	mu         sync.Mutex
	attempts   int
	streamCtxs chan context.Context
	reqEpochs  chan uint64
}

func (c *streamCtxCaptureClient) WatchKeyTableUpdates(ctx context.Context, in *rcnpb.SyncRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[rcnpb.KeyTableUpdate], error) {
	c.mu.Lock()
	c.attempts++
	attempt := c.attempts
	c.mu.Unlock()

	select {
	case c.streamCtxs <- ctx:
	default:
	}
	select {
	case c.reqEpochs <- in.GetLastSeenEpoch():
	default:
	}

	if attempt == 1 {
		// Emit a delta when Syncer has no base table (currentTable == nil),
		// causing watchOnceUpdates to return early on keytable.ErrNilKeyTable.
		return &fakeUpdatesStream{
			ctx: ctx,
			updates: []*rcnpb.KeyTableUpdate{
				{Update: &rcnpb.KeyTableUpdate_Delta{Delta: &rcnpb.SignedKeyTableDelta{}}},
			},
			blockEnd: true,
		}, nil
	}
	return &fakeUpdatesStream{
		ctx:      ctx,
		blockEnd: true,
	}, nil
}

func TestSyncer_WatchOnceUpdatesCancelsStreamContextOnEarlyReturn(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, 30*time.Minute)
	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}

	captureClient := &streamCtxCaptureClient{
		CoordinationClient: env.client,
		streamCtxs:         make(chan context.Context, 8),
		reqEpochs:          make(chan uint64, 8),
	}

	s, err := syncer.New(syncer.Config{
		Client:           captureClient,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		UseDeltaSync:     true,
		WatchdogInterval: time.Hour,
		BackoffBase:      5 * time.Millisecond,
		BackoffMax:       15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	var firstStreamCtx context.Context
	select {
	case firstStreamCtx = <-captureClient.streamCtxs:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first WatchKeyTableUpdates call")
	}

	// watchOnceUpdates returns early on ErrNilKeyTable while runCtx is still
	// alive; the per-attempt stream context must be canceled immediately.
	select {
	case <-firstStreamCtx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("first WatchKeyTableUpdates stream context was not canceled after early return")
	}
	if !errors.Is(firstStreamCtx.Err(), context.Canceled) {
		t.Fatalf("firstStreamCtx.Err() = %v, want %v", firstStreamCtx.Err(), context.Canceled)
	}
	if runCtx.Err() != nil {
		t.Fatalf("parent runCtx unexpectedly canceled: %v", runCtx.Err())
	}

	// Confirm Run reconnects with a fresh stream context and LastSeenEpoch == 0.
	select {
	case secondStreamCtx := <-captureClient.streamCtxs:
		if secondStreamCtx.Err() != nil {
			t.Fatalf("secondStreamCtx unexpectedly canceled while runCtx active: %v", secondStreamCtx.Err())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reconnect WatchKeyTableUpdates call")
	}
}

func TestSyncer_SelfRevocationUnpersistedRecoveryAfterPreRevocationLeaseExpires(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	env := startTestCoord(t, leaseTTL)
	monoClk := &testMonoClock{elapsed: 10 * time.Second}

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database := openEndpointDB(t, dbPath)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	var leaseExpiredCalls atomic.Int32
	s, err := syncer.New(syncer.Config{
		Client:     env.client,
		Verifier:   env.verifier,
		Backend:    backend,
		DB:         database,
		SelfPubKey: selfPub,
		Now:        env.clock.Now,
		MonoNow:    monoClk.Now,
		OnLeaseExpired: func() {
			leaseExpiredCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	// Enroll self and peer at T0 -> epoch 2 expires at T0 + 30m.
	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(epoch 2) error: %v", err)
	}

	// Advance 20m, block SQLite writes, and self-revoke at epoch 3 (expires at T0 + 50m).
	env.clock.Advance(20 * time.Minute)
	monoClk.Advance(20 * time.Minute)

	journalBlocker := dbPath + "-journal"
	if err := os.Mkdir(journalBlocker, 0o700); err != nil {
		t.Fatalf("os.Mkdir(%q) error: %v", journalBlocker, err)
	}

	revokedSKT, err := env.store.RevokeNode(1)
	if err != nil {
		t.Fatalf("RevokeNode(1) error: %v", err)
	}
	if err := s.ApplySignedTable(revokedSKT); err == nil {
		t.Fatal("ApplySignedTable(self-revocation with blocked DB) = nil, want persistence error")
	}

	waitErrCh := make(chan error, 1)
	go func() {
		waitErrCh <- s.WaitForEpoch(ctx, 3)
	}()

	// Advance another 15m (T0 + 35m): the pre-revocation epoch 2 lease (T0 + 30m)
	// is now expired, while the verified self-revocation epoch 3 lease (T0 + 50m)
	// is still valid.
	env.clock.Advance(15 * time.Minute)
	monoClk.Advance(15 * time.Minute)

	// Recover DB writes and run CheckLease: retryPersistSelfRevokedLocked must
	// succeed without tripping ErrLeaseExpired / OnLeaseExpired on the stale lease.
	if err := os.Remove(journalBlocker); err != nil {
		t.Fatalf("os.Remove(%q) error: %v", journalBlocker, err)
	}
	if expired, err := s.CheckLease(); expired || err != nil {
		t.Fatalf("CheckLease(after DB recovery) = (%v, %v), want (false, nil)", expired, err)
	}
	if got := leaseExpiredCalls.Load(); got != 0 {
		t.Fatalf("OnLeaseExpired call count = %d, want 0", got)
	}
	if got := database.GetKeyString(syncer.LastSeenEpochSettingKey); got != "3" {
		t.Fatalf("SQLite %s = %q, want %q", syncer.LastSeenEpochSettingKey, got, "3")
	}
	st := s.Status()
	if st.LeaseExpired || st.LastError != "" || st.Epoch != 3 || st.PeerCount != 0 {
		t.Fatalf("Status() after CheckLease recovery = %+v, want LeaseExpired=false LastError=\"\" Epoch=3 PeerCount=0", st)
	}
	select {
	case err := <-waitErrCh:
		if err != nil {
			t.Fatalf("WaitForEpoch(3) returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForEpoch(3) remained blocked after CheckLease persisted epoch 3")
	}

	// SyncOnce at the same valid self-revocation epoch 3 must return nil.
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(after CheckLease recovery) error = %v, want nil", err)
	}
	if got := leaseExpiredCalls.Load(); got != 0 {
		t.Fatalf("OnLeaseExpired call count after SyncOnce = %d, want 0", got)
	}
}

func TestSyncer_MarkPeerActiveRetryAfterApplyFailureAndRevokedGuard(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, 30*time.Minute)
	memBackend := wireguard.NewMemoryBackend()
	backend := &failApplyBackend{MemoryBackend: memBackend}

	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peer1Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer1) error: %v", err)
	}
	peer2Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer2) error: %v", err)
	}
	peer3Pub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer3) error: %v", err)
	}

	var (
		overrideMu       sync.Mutex
		overrideSeen     []wireguard.PeerConfig
		applyFailedCount atomic.Int32
	)
	resetOverrideSeen := func() {
		overrideMu.Lock()
		overrideSeen = nil
		overrideMu.Unlock()
	}
	seenOverridePub := func(pub [32]byte) bool {
		overrideMu.Lock()
		defer overrideMu.Unlock()
		for _, p := range overrideSeen {
			if p.PublicKey == pub {
				return true
			}
		}
		return false
	}

	s, err := syncer.New(syncer.Config{
		Client:        env.client,
		Verifier:      env.verifier,
		Backend:       backend,
		SelfPubKey:    selfPub,
		Now:           env.clock.Now,
		LazyKeepalive: true,
		EndpointOverride: func(peer wireguard.PeerConfig) []string {
			overrideMu.Lock()
			overrideSeen = append(overrideSeen, peer)
			overrideMu.Unlock()
			return nil
		},
		OnApplyFailed: func() {
			applyFailedCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("s.Close() error: %v", closeErr)
		}
	})

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peer1Pub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if _, err := env.store.EnrollNode(3, peer2Pub, keytable.IPv4(10, 253, 0, 3), nil, "eu-west"); err != nil {
		t.Fatalf("EnrollNode(3) error: %v", err)
	}
	if _, err := env.store.EnrollNode(4, peer3Pub, keytable.IPv4(10, 253, 0, 4), nil, "ap-east"); err != nil {
		t.Fatalf("EnrollNode(4) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(initial) error: %v", err)
	}
	if p1, ok := backend.PeerByKey(peer1Pub); !ok || p1.KeepaliveSeconds != 0 {
		t.Fatalf("initial peer1 KeepaliveSeconds = (%d, %v), want (0, true)", p1.KeepaliveSeconds, ok)
	}

	// 1. Fail ApplyPeers during MarkPeerActive(peer1): peer1 must NOT be stuck
	//    in activePeers, so a subsequent SyncOnce keeps it idle and a subsequent
	//    MarkPeerActive retry enables KeepaliveSeconds > 0 once backend recovers.
	backend.setApplyErr(errors.New("simulated wireguard apply failure"))
	s.MarkPeerActive(peer1Pub)
	if got := applyFailedCount.Load(); got != 1 {
		t.Fatalf("OnApplyFailed count = %d, want 1", got)
	}
	if p1, ok := backend.PeerByKey(peer1Pub); !ok || p1.KeepaliveSeconds != 0 {
		t.Fatalf("peer1 KeepaliveSeconds after failed MarkPeerActive = (%d, %v), want (0, true)", p1.KeepaliveSeconds, ok)
	}

	backend.setApplyErr(nil)
	if _, err := env.store.RefreshLease(); err != nil {
		t.Fatalf("RefreshLease() error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(after recovery) error: %v", err)
	}
	if p1, ok := backend.PeerByKey(peer1Pub); !ok || p1.KeepaliveSeconds != 0 {
		t.Fatalf("peer1 KeepaliveSeconds after SyncOnce without retry = (%d, %v), want (0, true) (must not be in activePeers)", p1.KeepaliveSeconds, ok)
	}

	s.MarkPeerActive(peer1Pub)
	if p1, ok := backend.PeerByKey(peer1Pub); !ok || p1.KeepaliveSeconds != wireguard.DefaultPersistentKeepaliveSeconds {
		t.Fatalf("peer1 KeepaliveSeconds after MarkPeerActive retry = (%d, %v), want (%d, true)", p1.KeepaliveSeconds, ok, wireguard.DefaultPersistentKeepaliveSeconds)
	}
	if !s.IsPeerActive(peer1Pub) {
		t.Fatal("IsPeerActive(peer1) after MarkPeerActive retry = false, want true")
	}

	// 2. Concurrent revocation while MarkPeerActive(peer2) waits for applyMu:
	//    peer2 must not be inserted into activePeers before acquiring applyMu,
	//    and once peer2 is revoked before MarkPeerActive acquires applyMu,
	//    peer2 must not be inserted into activePeers, passed to EndpointOverride,
	//    or cause an ApplyPeers call.
	revCert2, err := crdt.SignRevocationCert(env.signer, peer2Pub, 10, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(peer2) error: %v", err)
	}

	applyCallsBefore := backend.ApplyCount()
	inApply := make(chan struct{})
	releaseApply := make(chan struct{})
	var (
		inApplyOnce    sync.Once
		releaseOnce    sync.Once
		hookApplyCalls atomic.Int32
	)
	release := func() {
		releaseOnce.Do(func() {
			close(releaseApply)
		})
	}
	defer release()
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		hookApplyCalls.Add(1)
		inApplyOnce.Do(func() {
			close(inApply)
			<-releaseApply
		})
	})

	reapplyDone := make(chan error, 1)
	go func() {
		reapplyDone <- s.ReapplyPeers()
	}()
	<-inApply

	mark2Started := make(chan struct{})
	mark2Done := make(chan struct{})
	go func() {
		defer close(mark2Done)
		close(mark2Started)
		s.MarkPeerActive(peer2Pub)
	}()
	<-mark2Started
	select {
	case <-mark2Done:
		t.Fatal("MarkPeerActive(peer2) returned while applyMu was held by ReapplyPeers")
	case <-time.After(20 * time.Millisecond):
	}
	if s.IsPeerActive(peer2Pub) {
		t.Fatal("IsPeerActive(peer2) while MarkPeerActive waits for applyMu = true, want false")
	}

	// Revoke peer2 while ReapplyPeers holds applyMu, then release applyMu.
	if _, err := s.Revocations().AddVerified(env.verifier, revCert2); err != nil {
		t.Fatalf("Revocations().AddVerified(peer2) error: %v", err)
	}
	resetOverrideSeen()
	release()

	if err := <-reapplyDone; err != nil {
		t.Fatalf("ReapplyPeers() error: %v", err)
	}
	<-mark2Done
	backend.setOnApply(nil)

	if got := hookApplyCalls.Load(); got != 1 {
		t.Fatalf("ApplyPeers hook calls during ReapplyPeers + revoked MarkPeerActive(peer2) = %d, want 1", got)
	}
	if got := backend.ApplyCount(); got != applyCallsBefore+1 {
		t.Fatalf("backend.ApplyCount() after ReapplyPeers + revoked MarkPeerActive(peer2) = %d, want %d", got, applyCallsBefore+1)
	}
	if s.IsPeerActive(peer2Pub) {
		t.Fatal("IsPeerActive(peer2) after concurrently revoked MarkPeerActive(peer2) = true, want false")
	}
	if seenOverridePub(peer2Pub) {
		t.Fatal("MarkPeerActive(peer2) passed concurrently revoked peer2 to EndpointOverride")
	}
	if p2, ok := backend.PeerByKey(peer2Pub); ok && p2.KeepaliveSeconds != 0 {
		t.Fatalf("revoked peer2 KeepaliveSeconds = %d, want 0", p2.KeepaliveSeconds)
	}

	// Calling MarkPeerActive directly on an already-revoked peer must not call
	// ApplyPeers or insert the peer into activePeers.
	applyCallsBeforeDirect := backend.ApplyCount()
	resetOverrideSeen()
	s.MarkPeerActive(peer2Pub)
	if got := backend.ApplyCount(); got != applyCallsBeforeDirect {
		t.Fatalf("backend.ApplyCount() after MarkPeerActive(revoked peer2) = %d, want %d", got, applyCallsBeforeDirect)
	}
	if s.IsPeerActive(peer2Pub) {
		t.Fatal("IsPeerActive(peer2) after direct MarkPeerActive(revoked peer2) = true, want false")
	}
	if seenOverridePub(peer2Pub) {
		t.Fatal("MarkPeerActive(revoked peer2) passed revoked peer2 to EndpointOverride")
	}

	// 3. Revocation racing during MarkPeerActive(peer3)'s ApplyPeers:
	//    peer3 is revoked inside ApplyPeers before ApplyPeers returns nil, so
	//    the post-ApplyPeers !isPeerOrSelfRevoked guard must prevent inserting
	//    peer3 into activePeers (verified immediately before MergeRevocationCert).
	revCert3, err := crdt.SignRevocationCert(env.signer, peer3Pub, 11, env.clock.Now())
	if err != nil {
		t.Fatalf("SignRevocationCert(peer3) error: %v", err)
	}
	var (
		revokeOnce sync.Once
		revoked3   atomic.Bool
	)
	backend.setOnApply(func(_ []wireguard.PeerConfig) {
		revokeOnce.Do(func() {
			if _, addErr := s.Revocations().AddVerified(env.verifier, revCert3); addErr != nil {
				t.Errorf("Revocations().AddVerified(peer3) error: %v", addErr)
				return
			}
			revoked3.Store(true)
		})
	})
	s.MarkPeerActive(peer3Pub)
	backend.setOnApply(nil)

	if !revoked3.Load() {
		t.Fatal("ApplyPeers hook did not execute during MarkPeerActive(peer3)")
	}
	if s.IsPeerActive(peer3Pub) {
		t.Fatal("IsPeerActive(peer3) immediately after MarkPeerActive(peer3) with in-ApplyPeers revocation = true, want false")
	}

	if _, err := s.MergeRevocationCert(revCert3); err != nil {
		t.Fatalf("MergeRevocationCert(peer3) error: %v", err)
	}
	if _, ok := backend.PeerByKey(peer3Pub); ok {
		t.Fatal("revoked peer3 still present in backend after MergeRevocationCert")
	}
}

func TestSyncer_CloseWaitsForInFlightDebouncedOnApplyFailed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	env := startTestCoord(t, 30*time.Minute)
	memBackend := wireguard.NewMemoryBackend()
	backend := &failApplyBackend{MemoryBackend: memBackend}

	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	onApplyFailedEntered := make(chan struct{})
	releaseOnApplyFailed := make(chan struct{})
	var (
		s                     *syncer.Syncer
		enterOnce             sync.Once
		onApplyFailedFinished atomic.Bool
	)

	s, err = syncer.New(syncer.Config{
		Client:           env.client,
		Verifier:         env.verifier,
		Backend:          backend,
		SelfPubKey:       selfPub,
		Now:              env.clock.Now,
		PSKApplyDebounce: 20 * time.Millisecond,
		OnApplyFailed: func() {
			enterOnce.Do(func() {
				close(onApplyFailedEntered)
			})
			<-releaseOnApplyFailed
			// Exercise Syncer status inspection inside OnApplyFailed while Close()
			// is waiting to confirm there is no AB-BA deadlock.
			_ = s.Status()
			onApplyFailedFinished.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	if _, err := env.store.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := env.store.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if err := s.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(initial) error: %v", err)
	}

	backend.setApplyErr(errors.New("simulated debounced PSK apply failure"))

	var psk [32]byte
	for i := range psk {
		psk[i] = byte(0x90 + i)
	}
	if err := s.SetPeerPSK(peerPub, psk); err != nil {
		t.Fatalf("SetPeerPSK(debounced) error: %v", err)
	}

	select {
	case <-onApplyFailedEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for debounced flush to invoke OnApplyFailed")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- s.Close()
	}()

	select {
	case err := <-closeDone:
		t.Fatalf("Close() returned prematurely while OnApplyFailed was still running: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if onApplyFailedFinished.Load() {
		t.Fatal("OnApplyFailed finished before releaseOnApplyFailed was closed")
	}

	close(releaseOnApplyFailed)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close() error = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close() did not return after OnApplyFailed finished")
	}
	if !onApplyFailedFinished.Load() {
		t.Fatal("Close() returned before OnApplyFailed finished")
	}

	// Repeated Close() must return immediately and cleanly.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() error = %v, want nil", err)
	}
}
