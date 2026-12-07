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
