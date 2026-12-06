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
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"retrocomp.network/coord/server"
	"retrocomp.network/coord/store"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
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
