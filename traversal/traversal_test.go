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

package traversal_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	"retrocomp.network/coord/server"
	"retrocomp.network/coord/store"
	"retrocomp.network/coord/stun"
	"retrocomp.network/endpoint/traversal"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/relay"
)

const testNodeIDHeader = "x-rcn-node-id"

type metadataNodeAuth struct{}

func (metadataNodeAuth) AuthenticateNode(ctx context.Context) (uint64, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return 0, errors.New("missing gRPC metadata")
	}
	vals := md.Get(testNodeIDHeader)
	if len(vals) != 1 {
		return 0, errors.New("missing node ID header")
	}
	id, err := strconv.ParseUint(vals[0], 10, 64)
	if err != nil || id == 0 {
		return 0, errors.New("invalid node ID")
	}
	return id, nil
}

func withNodeAuth(ctx context.Context, nodeID uint64) context.Context {
	return metadata.NewOutgoingContext(ctx, metadata.Pairs(testNodeIDHeader, strconv.FormatUint(nodeID, 10)))
}

func testWGKey(seed byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = seed + byte(i*5+1)
	}
	return k
}

func startLoopbackSTUN(t *testing.T) (string, *stun.Server) {
	t.Helper()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(stun) error: %v", err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close() // Non-UDP listener cannot serve STUN.
		t.Fatal("ListenPacket(stun) did not return *net.UDPConn")
	}

	srv := stun.NewServer()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Exits cleanly when ctx is canceled in t.Cleanup.
		_ = srv.Serve(ctx, udpConn)
	}()
	t.Cleanup(func() {
		cancel()
		if closeErr := udpConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("stun udpConn.Close() error: %v", closeErr)
		}
		wg.Wait()
	})
	return udpConn.LocalAddr().String(), srv
}

func startLoopbackRelay(t *testing.T, cfg relay.Config) (string, *relay.Server) {
	t.Helper()

	srv, err := relay.NewServer(cfg)
	if err != nil {
		t.Fatalf("relay.NewServer() error: %v", err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(relay) error: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Exits cleanly when ctx is canceled in t.Cleanup.
		_ = srv.Serve(ctx, pc)
	}()
	t.Cleanup(func() {
		cancel()
		if closeErr := pc.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("relay pc.Close() error: %v", closeErr)
		}
		wg.Wait()
	})
	return pc.LocalAddr().String(), srv
}

func startBufconnCoord(t *testing.T) (*store.MemoryStore, rcnpb.CoordinationClient, *keytable.Verifier) {
	t.Helper()

	signer, err := keytable.GenerateSignerV1("coord-traversal-test-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	memStore, err := store.NewMemoryStore(signer, time.Hour, time.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	coordSrv, err := server.New(memStore, metadataNodeAuth{})
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)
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
		if closeErr := conn.Close(); closeErr != nil {
			t.Errorf("grpc conn.Close() error: %v", closeErr)
		}
		grpcServer.GracefulStop()
		if closeErr := lis.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("bufconn lis.Close() error: %v", closeErr)
		}
		<-serveDone
	})

	return memStore, rcnpb.NewCoordinationClient(conn), verifier
}

func TestSTUNRefresherLoopbackWithCoord(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	stunAddr, stunSrv := startLoopbackSTUN(t)
	memStore, coordClient, verifier := startBufconnCoord(t)

	nodePub := testWGKey(1)
	if _, err := memStore.EnrollNode(1, nodePub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}

	// Bind a fixed local UDP socket connected to the STUN server so both
	// RefreshOnce calls observe the exact same local IP:port and we can verify
	// change-suppression deterministically.
	clientUDP, err := net.Dial("udp4", stunAddr)
	if err != nil {
		t.Fatalf("net.Dial(udp4, %q) error: %v", stunAddr, err)
	}
	t.Cleanup(func() {
		if closeErr := clientUDP.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("clientUDP.Close() error: %v", closeErr)
		}
	})
	wantAddr := netip.MustParseAddrPort(clientUDP.LocalAddr().String())

	refresher, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		STUNAddr:    stunAddr,
		CoordClient: coordClient,
		Interval:    50 * time.Millisecond,
		Timeout:     2 * time.Second,
		DiscoverFn: func(probeCtx context.Context, _ string) (netip.AddrPort, error) {
			return stun.DiscoverUnderlayConn(probeCtx, clientUDP)
		},
	})
	if err != nil {
		t.Fatalf("NewSTUNRefresher() error: %v", err)
	}

	nodeCtx := withNodeAuth(ctx, 1)

	// First RefreshOnce discovers exact UDP IP:port and pushes UpdateUnderlay.
	addr1, updated1, err := refresher.RefreshOnce(nodeCtx)
	if err != nil {
		t.Fatalf("RefreshOnce(1) error: %v", err)
	}
	if addr1 != wantAddr || !updated1 {
		t.Fatalf("RefreshOnce(1) = (%s, %v), want (%s, true)", addr1, updated1, wantAddr)
	}

	skt1, err := coordClient.GetKeyTable(ctx, &rcnpb.SyncRequest{LastSeenEpoch: 0})
	if err != nil {
		t.Fatalf("GetKeyTable() error: %v", err)
	}
	kt1, err := verifier.VerifySignedKeyTable(skt1, time.Now(), 0)
	if err != nil {
		t.Fatalf("VerifySignedKeyTable() error: %v", err)
	}
	if kt1.Epoch != 2 {
		t.Fatalf("KeyTable epoch after first RefreshOnce = %d, want 2", kt1.Epoch)
	}
	if len(kt1.Peers) != 1 || len(kt1.Peers[0].UnderlayEndpoints) != 1 {
		t.Fatalf("unexpected peers/underlays in KeyTable: %+v", kt1.Peers)
	}
	ep := kt1.Peers[0].UnderlayEndpoints[0]
	if ep.Host != wantAddr.Addr().String() || ep.Port != uint32(wantAddr.Port()) {
		t.Fatalf("KeyTable underlay = %s:%d, want %s", ep.Host, ep.Port, wantAddr)
	}

	// Second RefreshOnce observes the unchanged address and MUST NOT emit a
	// redundant UpdateUnderlay RPC.
	addr2, updated2, err := refresher.RefreshOnce(nodeCtx)
	if err != nil {
		t.Fatalf("RefreshOnce(2) error: %v", err)
	}
	if addr2 != wantAddr || updated2 {
		t.Fatalf("RefreshOnce(2) = (%s, %v), want (%s, false)", addr2, updated2, wantAddr)
	}

	skt2, err := coordClient.GetKeyTable(ctx, &rcnpb.SyncRequest{LastSeenEpoch: 0})
	if err != nil {
		t.Fatalf("GetKeyTable(after 2nd refresh) error: %v", err)
	}
	kt2, err := verifier.VerifySignedKeyTable(skt2, time.Now(), 0)
	if err != nil {
		t.Fatalf("VerifySignedKeyTable(after 2nd refresh) error: %v", err)
	}
	if kt2.Epoch != 2 {
		t.Errorf("KeyTable epoch after unchanged RefreshOnce = %d, want 2 (no redundant UpdateUnderlay)", kt2.Epoch)
	}

	st := refresher.Status()
	if st.LastUnderlay != wantAddr.String() || st.STUNDiscoveries != 2 || st.UnderlayUpdates != 1 || st.LastError != "" {
		t.Errorf("STUNRefresher.Status() = %+v, want LastUnderlay=%q STUNDiscoveries=2 UnderlayUpdates=1 LastError=\"\"", st, wantAddr.String())
	}
	if got := stunSrv.Responses.Load(); got != 2 {
		t.Errorf("stunSrv.Responses = %d, want 2", got)
	}

	// Verify Run executes periodic refreshes and exits cleanly on cancellation.
	runCtx, runCancel := context.WithCancel(nodeCtx)
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- refresher.Run(runCtx)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for refresher.Status().STUNDiscoveries < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	runCancel()
	if err := <-runErrCh; !errors.Is(err, context.Canceled) {
		t.Errorf("STUNRefresher.Run() error = %v, want context.Canceled", err)
	}
	if got := refresher.Status().UnderlayUpdates; got != 1 {
		t.Errorf("STUNRefresher.Status().UnderlayUpdates after Run = %d, want 1", got)
	}
}

func TestRelayFallbackDirectToBlindRelayAndRecovery(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	relayAddr, relaySrv := startLoopbackRelay(t, relay.Config{PeerTTL: time.Minute})

	keyA := testWGKey(10)
	keyB := testWGKey(20)

	fbA, err := traversal.NewRelayFallback(traversal.RelayConfig{
		RelayAddr:           relayAddr,
		SelfWGPub:           keyA,
		KeepaliveInterval:   50 * time.Millisecond,
		DirectFailThreshold: 2,
	})
	if err != nil {
		t.Fatalf("NewRelayFallback(A) error: %v", err)
	}
	fbB, err := traversal.NewRelayFallback(traversal.RelayConfig{
		RelayAddr:           relayAddr,
		SelfWGPub:           keyB,
		KeepaliveInterval:   50 * time.Millisecond,
		DirectFailThreshold: 2,
	})
	if err != nil {
		t.Fatalf("NewRelayFallback(B) error: %v", err)
	}

	if err := fbA.Connect(ctx); err != nil {
		t.Fatalf("fbA.Connect() error: %v", err)
	}
	if err := fbB.Connect(ctx); err != nil {
		t.Fatalf("fbB.Connect() error: %v", err)
	}

	type recvItem struct {
		sender  [32]byte
		payload []byte
	}
	recvB := make(chan recvItem, 8)
	recvA := make(chan recvItem, 8)

	runCtx, runCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = fbA.Run(runCtx, func(sender [32]byte, payload []byte) ([]byte, error) {
			recvA <- recvItem{sender: sender, payload: append([]byte(nil), payload...)}
			return nil, nil
		})
	}()
	go func() {
		defer wg.Done()
		_ = fbB.Run(runCtx, func(sender [32]byte, payload []byte) ([]byte, error) {
			recvB <- recvItem{sender: sender, payload: append([]byte(nil), payload...)}
			return append([]byte("ack:"), payload...), nil
		})
	}()
	t.Cleanup(func() {
		runCancel()
		wg.Wait()
	})

	// Wait until both peers are registered on the relay server.
	regDeadline := time.Now().Add(2 * time.Second)
	for relaySrv.ActivePeers() < 2 && time.Now().Before(regDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := relaySrv.ActivePeers(); got != 2 {
		t.Fatalf("relaySrv.ActivePeers() = %d, want 2", got)
	}

	// 1. Starts in PathDirect; successful directSend stays direct.
	if got := fbA.PathFor(keyB); got != traversal.PathDirect {
		t.Fatalf("initial PathFor(B) = %s, want direct", got)
	}
	var directCalls int
	usedRelay, err := fbA.SendToPeer(keyB, "198.51.100.2:51821", func(addr string, pkt []byte) error {
		directCalls++
		return nil
	}, []byte("direct-hello"))
	if err != nil || usedRelay {
		t.Fatalf("SendToPeer(direct ok) = (%v, %v), want (false, nil)", usedRelay, err)
	}
	if directCalls != 1 {
		t.Fatalf("directCalls = %d, want 1", directCalls)
	}

	// 2. First direct failure immediately falls back to relay for that packet,
	// while hysteresis keeps mode at PathDirect until threshold (2) is reached.
	failErr := errors.New("udp send blocked by symmetric NAT")
	payload1 := []byte("fallback-packet-1")
	usedRelay, err = fbA.SendToPeer(keyB, "198.51.100.2:51821", func(string, []byte) error {
		directCalls++
		return failErr
	}, payload1)
	if err != nil || !usedRelay {
		t.Fatalf("SendToPeer(direct fail 1) = (%v, %v), want (true, nil)", usedRelay, err)
	}
	if got := fbA.PathFor(keyB); got != traversal.PathDirect {
		t.Fatalf("PathFor(B) after 1 failure = %s, want direct", got)
	}

	select {
	case got := <-recvB:
		if got.sender != keyA || !bytes.Equal(got.payload, payload1) {
			t.Fatalf("B received (%x, %q), want (%x, %q)", got.sender[:4], got.payload, keyA[:4], payload1)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for payload1 on peer B")
	}
	select {
	case ack := <-recvA:
		if ack.sender != keyB || !bytes.Equal(ack.payload, append([]byte("ack:"), payload1...)) {
			t.Fatalf("A received unexpected ack: %q", ack.payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for relay ack on peer A")
	}

	// 3. Second consecutive direct failure switches peer B to PathBlindRelay.
	payload2 := []byte("fallback-packet-2")
	usedRelay, err = fbA.SendToPeer(keyB, "198.51.100.2:51821", func(string, []byte) error {
		directCalls++
		return failErr
	}, payload2)
	if err != nil || !usedRelay {
		t.Fatalf("SendToPeer(direct fail 2) = (%v, %v), want (true, nil)", usedRelay, err)
	}
	if got := fbA.PathFor(keyB); got != traversal.PathBlindRelay {
		t.Fatalf("PathFor(B) after 2 failures = %s, want blind_relay", got)
	}
	if got := fbA.Status().RelayedPeersCount; got != 1 {
		t.Fatalf("fbA.Status().RelayedPeersCount = %d, want 1", got)
	}

	select {
	case got := <-recvB:
		if !bytes.Equal(got.payload, payload2) {
			t.Fatalf("B received %q, want %q", got.payload, payload2)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for payload2 on peer B")
	}
	select {
	case <-recvA:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ack2 on peer A")
	}

	// 4. Subsequent send while in PathBlindRelay skips directSend completely.
	directCallsBefore := directCalls
	payload3 := []byte("blind-relay-direct-skipped")
	usedRelay, err = fbA.SendToPeer(keyB, "198.51.100.2:51821", func(string, []byte) error {
		directCalls++
		return nil
	}, payload3)
	if err != nil || !usedRelay {
		t.Fatalf("SendToPeer(while blind_relay) = (%v, %v), want (true, nil)", usedRelay, err)
	}
	if directCalls != directCallsBefore {
		t.Errorf("directSend invoked while in PathBlindRelay: calls=%d, want %d", directCalls, directCallsBefore)
	}
	select {
	case got := <-recvB:
		if !bytes.Equal(got.payload, payload3) {
			t.Fatalf("B received %q, want %q", got.payload, payload3)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for payload3 on peer B")
	}
	select {
	case <-recvA:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ack3 on peer A")
	}

	// 5. RecordDirectSuccess promotes peer B back to PathDirect.
	fbA.RecordDirectSuccess(keyB)
	if got := fbA.PathFor(keyB); got != traversal.PathDirect {
		t.Fatalf("PathFor(B) after RecordDirectSuccess = %s, want direct", got)
	}
	if got := fbA.Status().RelayedPeersCount; got != 0 {
		t.Fatalf("fbA.Status().RelayedPeersCount after recovery = %d, want 0", got)
	}
	usedRelay, err = fbA.SendToPeer(keyB, "198.51.100.2:51821", func(string, []byte) error {
		directCalls++
		return nil
	}, []byte("direct-recovered"))
	if err != nil || usedRelay {
		t.Fatalf("SendToPeer(recovered direct) = (%v, %v), want (false, nil)", usedRelay, err)
	}

	stA := fbA.Status()
	if !stA.RelayConnected || stA.RelayedPacketsSent != 3 || stA.RelayedPacketsRecv != 3 {
		t.Errorf("fbA.Status() = %+v, want RelayConnected=true Sent=3 Recv=3", stA)
	}
	stB := fbB.Status()
	if !stB.RelayConnected || stB.RelayedPacketsSent != 3 || stB.RelayedPacketsRecv != 3 {
		t.Errorf("fbB.Status() = %+v, want RelayConnected=true Sent=3 Recv=3", stB)
	}

	// CombinedStatusProvider merges both STUN and Relay telemetry cleanly.
	combined := &traversal.CombinedStatusProvider{Relay: fbA}
	cs := combined.Status()
	if !cs.RelayConnected || cs.RelayedPacketsSent != stA.RelayedPacketsSent || cs.RelayedPacketsRecv != stA.RelayedPacketsRecv {
		t.Errorf("CombinedStatusProvider.Status() = %+v, want relay fields matching %+v", cs, stA)
	}

	// Graceful shutdown marks RelayConnected=false.
	runCancel()
	wg.Wait()
	if fbA.Status().RelayConnected {
		t.Error("fbA.Status().RelayConnected = true after Run exit, want false")
	}
}

func genSeed(t *testing.T) uint64 {
	t.Helper()
	var seed uint64
	if raw := os.Getenv("RCN_GEN_SEED"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 0, 64)
		if err != nil {
			t.Fatalf("parse RCN_GEN_SEED=%q: %v", raw, err)
		}
		seed = parsed
	} else {
		seed = uint64(time.Now().UnixNano())
	}
	t.Logf("generative seed=%d (reproduce with RCN_GEN_SEED=%d)", seed, seed)
	return seed
}

func TestGenerativeTraversalStateMachine(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	// Real bufconn coord server for STUN UpdateUnderlay verification.
	memStore, coordClient, _ := startBufconnCoord(t)
	selfPub := testWGKey(99)
	if _, err := memStore.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 9, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	nodeCtx := withNodeAuth(ctx, 1)

	// Real loopback relay server for SendToPeer fallback counter verification.
	relayAddr, _ := startLoopbackRelay(t, relay.Config{PeerTTL: time.Minute})

	threshold := 1 + rng.IntN(4) // 1..4
	fb, err := traversal.NewRelayFallback(traversal.RelayConfig{
		RelayAddr:           relayAddr,
		SelfWGPub:           selfPub,
		DirectFailThreshold: threshold,
	})
	if err != nil {
		t.Fatalf("NewRelayFallback() error: %v", err)
	}
	if err := fb.Connect(ctx); err != nil {
		t.Fatalf("fb.Connect() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := fb.Close(); closeErr != nil {
			t.Errorf("fb.Close() error: %v", closeErr)
		}
	})

	var (
		nextSTUNAddr netip.AddrPort
		nextSTUNErr  error
	)
	refresher, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		STUNAddr:    "scripted-stun:3478",
		CoordClient: coordClient,
		Timeout:     2 * time.Second,
		DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
			return nextSTUNAddr, nextSTUNErr
		},
	})
	if err != nil {
		t.Fatalf("NewSTUNRefresher() error: %v", err)
	}
	combined := &traversal.CombinedStatusProvider{
		STUN:  refresher,
		Relay: fb,
	}

	const numPeers = 8
	peers := make([][32]byte, numPeers)
	for i := range numPeers {
		peers[i] = testWGKey(byte(100 + i))
	}

	stunPool := []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.1:41001"),
		netip.MustParseAddrPort("198.51.100.2:41002"),
		netip.MustParseAddrPort("203.0.113.5:51820"),
		netip.MustParseAddrPort("203.0.113.9:51821"),
	}

	// Reference model state.
	type modelPeer struct {
		mode        traversal.PathMode
		consecFails int
	}
	modelPeers := make(map[[32]byte]*modelPeer, numPeers)
	var (
		wantRelayedSent    uint64
		wantDiscoveries    uint64
		wantUnderlayUpdate uint64
		wantLastUnderlay   string
		lastReportedAddr   netip.AddrPort
		hasReported        bool
	)

	const totalSteps = 500
	for step := range totalSteps {
		action := rng.IntN(6)
		peer := peers[rng.IntN(numPeers)]

		switch action {
		case 0: // Direct failure
			gotMode := fb.RecordDirectFailure(peer)
			mp := modelPeers[peer]
			if mp == nil {
				mp = &modelPeer{mode: traversal.PathDirect}
				modelPeers[peer] = mp
			}
			mp.consecFails++
			if mp.consecFails >= threshold {
				mp.mode = traversal.PathBlindRelay
			}
			if gotMode != mp.mode {
				t.Fatalf("seed=%d step=%d RecordDirectFailure mode = %s, want %s (fails=%d threshold=%d)",
					seed, step, gotMode, mp.mode, mp.consecFails, threshold)
			}

		case 1: // Direct success
			fb.RecordDirectSuccess(peer)
			delete(modelPeers, peer)

		case 2: // Remove peer
			fb.RemovePeer(peer)
			delete(modelPeers, peer)

		case 3: // SendToPeer with random direct success/failure or empty directAddr
			hasDirectAddr := rng.IntN(4) != 0
			directOK := rng.IntN(2) == 0
			directAddr := ""
			if hasDirectAddr {
				directAddr = fmt.Sprintf("198.51.100.%d:51821", 10+rng.IntN(20))
			}

			mp := modelPeers[peer]
			curMode := traversal.PathDirect
			if mp != nil {
				curMode = mp.mode
			}

			directInvoked := false
			usedRelay, sendErr := fb.SendToPeer(peer, directAddr, func(string, []byte) error {
				directInvoked = true
				if directOK {
					return nil
				}
				return errors.New("simulated direct drop")
			}, []byte("gen-payload"))
			if sendErr != nil {
				t.Fatalf("seed=%d step=%d SendToPeer unexpected error: %v", seed, step, sendErr)
			}

			if curMode == traversal.PathDirect && hasDirectAddr {
				if !directInvoked {
					t.Fatalf("seed=%d step=%d expected directSend invocation in PathDirect", seed, step)
				}
				if directOK {
					if usedRelay {
						t.Fatalf("seed=%d step=%d SendToPeer usedRelay=true on direct success", seed, step)
					}
					delete(modelPeers, peer)
				} else {
					if !usedRelay {
						t.Fatalf("seed=%d step=%d SendToPeer usedRelay=false on direct failure with connected relay", seed, step)
					}
					if mp == nil {
						mp = &modelPeer{mode: traversal.PathDirect}
						modelPeers[peer] = mp
					}
					mp.consecFails++
					if mp.consecFails >= threshold {
						mp.mode = traversal.PathBlindRelay
					}
					wantRelayedSent++
				}
			} else {
				if directInvoked {
					t.Fatalf("seed=%d step=%d directSend invoked unexpectedly (mode=%s hasAddr=%v)", seed, step, curMode, hasDirectAddr)
				}
				if !usedRelay {
					t.Fatalf("seed=%d step=%d SendToPeer usedRelay=false in fallback mode", seed, step)
				}
				wantRelayedSent++
			}

		case 4: // STUN address discovery / flip
			candidate := stunPool[rng.IntN(len(stunPool))]
			nextSTUNAddr = candidate
			nextSTUNErr = nil
			gotAddr, updated, refErr := refresher.RefreshOnce(nodeCtx)
			if refErr != nil {
				t.Fatalf("seed=%d step=%d RefreshOnce() unexpected error: %v", seed, step, refErr)
			}
			wantDiscoveries++
			wantLastUnderlay = candidate.String()
			wantUpdated := !hasReported || lastReportedAddr != candidate
			if wantUpdated {
				lastReportedAddr = candidate
				hasReported = true
				wantUnderlayUpdate++
			}
			if gotAddr != candidate || updated != wantUpdated {
				t.Fatalf("seed=%d step=%d RefreshOnce() = (%s, %v), want (%s, %v)",
					seed, step, gotAddr, updated, candidate, wantUpdated)
			}

		case 5: // Transient STUN probe failure must not corrupt counters or lastReported
			nextSTUNAddr = netip.AddrPort{}
			nextSTUNErr = errors.New("simulated STUN timeout")
			if _, updated, refErr := refresher.RefreshOnce(nodeCtx); refErr == nil || updated {
				t.Fatalf("seed=%d step=%d RefreshOnce(err) = (_, %v, %v), want (_, false, err)", seed, step, updated, refErr)
			}
		}

		// Assert exact per-peer path mode and aggregate status invariants after every step.
		wantRelayedPeers := 0
		for _, p := range peers {
			wantMode := traversal.PathDirect
			if mp := modelPeers[p]; mp != nil {
				wantMode = mp.mode
			}
			if wantMode == traversal.PathBlindRelay {
				wantRelayedPeers++
			}
			if gotMode := fb.PathFor(p); gotMode != wantMode {
				t.Fatalf("seed=%d step=%d PathFor(%x) = %s, want %s", seed, step, p[:4], gotMode, wantMode)
			}
		}

		cs := combined.Status()
		if cs.LastUnderlay != wantLastUnderlay ||
			cs.STUNDiscoveries != wantDiscoveries ||
			cs.UnderlayUpdates != wantUnderlayUpdate ||
			!cs.RelayConnected ||
			cs.RelayedPacketsSent != wantRelayedSent ||
			cs.RelayedPeersCount != wantRelayedPeers {
			t.Fatalf("seed=%d step=%d combined.Status() = %+v, want underlay=%q disc=%d upd=%d connected=true sent=%d relayedPeers=%d",
				seed, step, cs, wantLastUnderlay, wantDiscoveries, wantUnderlayUpdate, wantRelayedSent, wantRelayedPeers)
		}
	}
}

func TestTraversalValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("path_mode_string", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			mode traversal.PathMode
			want string
		}{
			{mode: traversal.PathDirect, want: "direct"},
			{mode: traversal.PathBlindRelay, want: "blind_relay"},
			{mode: traversal.PathMode(99), want: "PathMode(99)"},
		}
		for _, tc := range tests {
			if got := tc.mode.String(); got != tc.want {
				t.Errorf("PathMode(%d).String() = %q, want %q", int(tc.mode), got, tc.want)
			}
		}
	})

	t.Run("stun_config_validation", func(t *testing.T) {
		t.Parallel()
		tests := []struct {
			name string
			cfg  traversal.STUNConfig
		}{
			{name: "missing_addr", cfg: traversal.STUNConfig{}},
			{name: "negative_interval", cfg: traversal.STUNConfig{STUNAddr: "127.0.0.1:3478", Interval: -time.Second}},
			{name: "negative_timeout", cfg: traversal.STUNConfig{STUNAddr: "127.0.0.1:3478", Timeout: -time.Second}},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := traversal.NewSTUNRefresher(tc.cfg); err == nil {
					t.Errorf("NewSTUNRefresher(%s) = nil, want error", tc.name)
				}
			})
		}
	})

	t.Run("stun_edge_cases", func(t *testing.T) {
		t.Parallel()

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		// Invalid discovered address (port 0) returns ErrInvalidSTUNAddr.
		badRef, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
			DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
				return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0), nil
			},
		})
		if err != nil {
			t.Fatalf("NewSTUNRefresher(badRef) error: %v", err)
		}
		if _, _, err := badRef.RefreshOnce(canceledCtx); !errors.Is(err, context.Canceled) {
			t.Errorf("RefreshOnce(canceled) error = %v, want context.Canceled", err)
		}
		if err := badRef.Run(canceledCtx); !errors.Is(err, context.Canceled) {
			t.Errorf("Run(canceled) error = %v, want context.Canceled", err)
		}
		if _, updated, err := badRef.RefreshOnce(t.Context()); !errors.Is(err, traversal.ErrInvalidSTUNAddr) || updated {
			t.Errorf("RefreshOnce(port 0) = (_, %v, %v), want (_, false, %v)", updated, err, traversal.ErrInvalidSTUNAddr)
		}

		// Nil CoordClient still updates LastUnderlay and STUNDiscoveries without error.
		localRef, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
			DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("198.51.100.77:51820"), nil
			},
		})
		if err != nil {
			t.Fatalf("NewSTUNRefresher(localRef) error: %v", err)
		}
		addr, updated, err := localRef.RefreshOnce(t.Context())
		if err != nil || updated || addr.String() != "198.51.100.77:51820" {
			t.Fatalf("RefreshOnce(nil coord) = (%s, %v, %v), want (198.51.100.77:51820, false, nil)", addr, updated, err)
		}

		// UpdateUnderlay RPC error (unauthenticated node) is captured in LastError.
		_, coordClient, _ := startBufconnCoord(t)
		unauthRef, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
			CoordClient: coordClient,
			DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("198.51.100.88:51820"), nil
			},
		})
		if err != nil {
			t.Fatalf("NewSTUNRefresher(unauthRef) error: %v", err)
		}
		if _, updated, err := unauthRef.RefreshOnce(t.Context()); err == nil || updated {
			t.Fatalf("RefreshOnce(unauthenticated coord) = (_, %v, %v), want (_, false, err)", updated, err)
		}
		if st := unauthRef.Status(); st.LastError == "" || st.UnderlayUpdates != 0 || st.STUNDiscoveries != 1 {
			t.Errorf("unauthRef.Status() = %+v, want LastError!=\"\" UnderlayUpdates=0 STUNDiscoveries=1", st)
		}
	})

	t.Run("relay_config_and_disconnected_paths", func(t *testing.T) {
		t.Parallel()
		validKey := testWGKey(77)

		badCfgs := []struct {
			name string
			cfg  traversal.RelayConfig
		}{
			{name: "missing_addr", cfg: traversal.RelayConfig{SelfWGPub: validKey}},
			{name: "zero_wg_key", cfg: traversal.RelayConfig{RelayAddr: "127.0.0.1:41641"}},
			{name: "negative_keepalive", cfg: traversal.RelayConfig{RelayAddr: "127.0.0.1:41641", SelfWGPub: validKey, KeepaliveInterval: -time.Second}},
			{name: "negative_threshold", cfg: traversal.RelayConfig{RelayAddr: "127.0.0.1:41641", SelfWGPub: validKey, DirectFailThreshold: -1}},
		}
		for _, tc := range badCfgs {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := traversal.NewRelayFallback(tc.cfg); err == nil {
					t.Errorf("NewRelayFallback(%s) = nil, want error", tc.name)
				}
			})
		}

		dialErr := errors.New("simulated dial failure")
		fb, err := traversal.NewRelayFallback(traversal.RelayConfig{
			SelfWGPub: validKey,
			DialFn: func(string, [32]byte) (*relay.Client, error) {
				return nil, dialErr
			},
		})
		if err != nil {
			t.Fatalf("NewRelayFallback() error: %v", err)
		}

		// Close on disconnected instance is a safe no-op.
		if err := fb.Close(); err != nil {
			t.Errorf("Close(disconnected) error: %v", err)
		}

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := fb.Connect(canceledCtx); !errors.Is(err, context.Canceled) {
			t.Errorf("Connect(canceled) error = %v, want context.Canceled", err)
		}
		if err := fb.Run(canceledCtx, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("Run(canceled) error = %v, want context.Canceled", err)
		}

		// Dial failure sets LastError and propagates error.
		if err := fb.Connect(t.Context()); !errors.Is(err, dialErr) {
			t.Errorf("Connect(dialErr) error = %v, want %v", err, dialErr)
		}
		if err := fb.Run(t.Context(), nil); !errors.Is(err, dialErr) {
			t.Errorf("Run(dialErr) error = %v, want %v", err, dialErr)
		}

		// Disconnected SendViaRelay and SendToPeer behavior.
		peer := testWGKey(78)
		if err := fb.SendViaRelay(peer, []byte("x")); !errors.Is(err, traversal.ErrRelayNotConnected) {
			t.Errorf("SendViaRelay(disconnected) error = %v, want %v", err, traversal.ErrRelayNotConnected)
		}
		directErr := errors.New("direct udp unreachable")
		usedRelay, err := fb.SendToPeer(peer, "198.51.100.5:51821", func(string, []byte) error {
			return directErr
		}, []byte("x"))
		if usedRelay || !errors.Is(err, directErr) {
			t.Errorf("SendToPeer(direct fail, disconnected relay) = (%v, %v), want (false, %v)", usedRelay, err, directErr)
		}
		usedRelay, err = fb.SendToPeer(peer, "", nil, []byte("x"))
		if !usedRelay || !errors.Is(err, traversal.ErrRelayNotConnected) {
			t.Errorf("SendToPeer(no direct, disconnected relay) = (%v, %v), want (true, %v)", usedRelay, err, traversal.ErrRelayNotConnected)
		}

		// CombinedStatusProvider handles nil receiver and merges errors from both sources.
		var nilCombined *traversal.CombinedStatusProvider
		if st := nilCombined.Status(); st != (traversal.Status{}) {
			t.Errorf("(*CombinedStatusProvider)(nil).Status() = %+v, want zero", st)
		}
		errSTUN, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
			DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
				return netip.AddrPort{}, errors.New("stun boom")
			},
		})
		if err != nil {
			t.Fatalf("NewSTUNRefresher(errSTUN) error: %v", err)
		}
		_, _, _ = errSTUN.RefreshOnce(t.Context()) // Populates LastError for combined check.
		combined := &traversal.CombinedStatusProvider{STUN: errSTUN, Relay: fb}
		if cs := combined.Status(); cs.LastError != "stun boom; simulated dial failure" {
			t.Errorf("combined.Status().LastError = %q, want %q", cs.LastError, "stun boom; simulated dial failure")
		}
	})
}

func TestSTUNRefresherJitter(t *testing.T) {
	t.Parallel()

	dummyDiscover := func(context.Context, string) (netip.AddrPort, error) {
		return netip.MustParseAddrPort("198.51.100.1:51820"), nil
	}

	if _, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		DiscoverFn:     dummyDiscover,
		JitterFraction: -0.1,
	}); err == nil {
		t.Error("NewSTUNRefresher(negative JitterFraction) = nil error, want error")
	}
	if _, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		DiscoverFn:     dummyDiscover,
		JitterFraction: 1.0,
	}); err == nil {
		t.Error("NewSTUNRefresher(JitterFraction=1.0) = nil error, want error")
	}

	const (
		baseInterval = 40 * time.Millisecond
		jitterFrac   = 0.45
		wantProbes   = 21 // 20 inter-probe intervals
	)

	var (
		tsMu       sync.Mutex
		timestamps []time.Time
	)
	enoughCh := make(chan struct{})
	var closeOnce sync.Once

	refresher, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
			now := time.Now()
			tsMu.Lock()
			timestamps = append(timestamps, now)
			count := len(timestamps)
			tsMu.Unlock()
			if count >= wantProbes {
				closeOnce.Do(func() { close(enoughCh) })
			}
			return netip.MustParseAddrPort("198.51.100.1:51820"), nil
		},
		Interval:       baseInterval,
		JitterFraction: jitterFrac,
	})
	if err != nil {
		t.Fatalf("NewSTUNRefresher() error: %v", err)
	}

	runCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- refresher.Run(runCtx)
	}()

	select {
	case <-enoughCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for %d STUN probes (got %d)", wantProbes, refresher.Status().STUNDiscoveries)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("STUNRefresher.Run() error = %v, want %v", err, context.Canceled)
	}

	tsMu.Lock()
	recorded := append([]time.Time(nil), timestamps...)
	tsMu.Unlock()
	if len(recorded) < wantProbes {
		t.Fatalf("recorded %d probe timestamps, want >= %d", len(recorded), wantProbes)
	}

	minExpected := time.Duration(float64(baseInterval) * (1.0 - jitterFrac))
	maxExpected := time.Duration(float64(baseInterval) * (1.0 + jitterFrac))
	const (
		lowerSlack = 2 * time.Millisecond
		upperSlack = 120 * time.Millisecond
	)

	var (
		minDelta  time.Duration
		maxDelta  time.Duration
		belowBase int
	)
	for i := 1; i < len(recorded); i++ {
		delta := recorded[i].Sub(recorded[i-1])
		if i == 1 || delta < minDelta {
			minDelta = delta
		}
		if i == 1 || delta > maxDelta {
			maxDelta = delta
		}
		if delta < minExpected-lowerSlack {
			t.Errorf("probe interval[%d] = %v, below jitter lower bound %v (-%v slack)", i, delta, minExpected, lowerSlack)
		}
		if delta > maxExpected+upperSlack {
			t.Errorf("probe interval[%d] = %v, above jitter upper bound %v (+%v slack)", i, delta, maxExpected, upperSlack)
		}
		if delta < baseInterval-2*time.Millisecond {
			belowBase++
		}
	}

	// Unjittered timers never fire early (< baseInterval - 2ms) and exhibit
	// near-zero spread. Require both sub-base intervals and measurable spread
	// so disabling jitter causes this test to fail deterministically.
	if belowBase == 0 {
		t.Errorf("no probe intervals fell below baseInterval-2ms (%v); min=%v max=%v (jitter missing?)",
			baseInterval-2*time.Millisecond, minDelta, maxDelta)
	}
	if spread := maxDelta - minDelta; spread < 5*time.Millisecond {
		t.Errorf("probe interval spread = %v (min=%v max=%v), want >= 5ms", spread, minDelta, maxDelta)
	}
}

func TestWGBridgeAuthorizationCapAndPruning(t *testing.T) {
	t.Parallel()

	wgLocal, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP(wgLocal) error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := wgLocal.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("wgLocal.Close() error: %v", closeErr)
		}
	})

	var (
		authMu     sync.RWMutex
		authorized = make(map[[32]byte]bool)
	)
	setAuth := func(k [32]byte, ok bool) {
		authMu.Lock()
		if ok {
			authorized[k] = true
		} else {
			delete(authorized, k)
		}
		authMu.Unlock()
	}
	isAuth := func(k [32]byte) bool {
		authMu.RLock()
		defer authMu.RUnlock()
		return authorized[k]
	}

	if _, err := traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
		WGLocalAddr:  wgLocal.LocalAddr().String(),
		SendViaRelay: func([32]byte, []byte) error { return nil },
		MaxPeers:     -1,
	}); err == nil {
		t.Fatal("NewWGBridgeWithConfig(MaxPeers=-1) = nil, want error")
	}

	bridge, err := traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
		WGLocalAddr:   wgLocal.LocalAddr().String(),
		SendViaRelay:  func([32]byte, []byte) error { return nil },
		AuthorizePeer: isAuth,
		MaxPeers:      2,
	})
	if err != nil {
		t.Fatalf("NewWGBridgeWithConfig() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := bridge.Close(); closeErr != nil {
			t.Errorf("bridge.Close() error: %v", closeErr)
		}
	})

	peer1 := testWGKey(11)
	peer2 := testWGKey(12)
	peer3 := testWGKey(13)
	rogue := testWGKey(99)

	// 1. Unauthorized sender must be rejected before allocating any bridge socket.
	if err := bridge.DeliverFromRelay(rogue, []byte("spoofed")); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
		t.Fatalf("DeliverFromRelay(unauthorized) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
	}
	if _, err := bridge.EnsurePeer(rogue); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
		t.Fatalf("EnsurePeer(unauthorized) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
	}
	if got := bridge.ActiveBridges(); got != 0 {
		t.Fatalf("ActiveBridges() after unauthorized attempts = %d, want 0", got)
	}

	// 2. Authorized peers up to MaxPeers (2) succeed; 3rd hits ErrWGBridgePeerLimit.
	setAuth(peer1, true)
	setAuth(peer2, true)
	setAuth(peer3, true)

	if err := bridge.DeliverFromRelay(peer1, []byte("pkt-1")); err != nil {
		t.Fatalf("DeliverFromRelay(peer1) error: %v", err)
	}
	if _, err := bridge.EnsurePeer(peer2); err != nil {
		t.Fatalf("EnsurePeer(peer2) error: %v", err)
	}
	if got := bridge.ActiveBridges(); got != 2 {
		t.Fatalf("ActiveBridges() = %d, want 2", got)
	}
	if err := bridge.DeliverFromRelay(peer3, []byte("pkt-3")); !errors.Is(err, traversal.ErrWGBridgePeerLimit) {
		t.Fatalf("DeliverFromRelay(peer3 over cap) error = %v, want %v", err, traversal.ErrWGBridgePeerLimit)
	}
	if _, err := bridge.EnsurePeer(peer3); !errors.Is(err, traversal.ErrWGBridgePeerLimit) {
		t.Fatalf("EnsurePeer(peer3 over cap) error = %v, want %v", err, traversal.ErrWGBridgePeerLimit)
	}
	if got := bridge.ActiveBridges(); got != 2 {
		t.Fatalf("ActiveBridges() after cap rejection = %d, want 2", got)
	}

	// 3. Revoking peer1 rejects subsequent deliveries and PruneUnauthorized frees its slot.
	setAuth(peer1, false)
	if err := bridge.DeliverFromRelay(peer1, []byte("revoked")); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
		t.Fatalf("DeliverFromRelay(revoked peer1) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
	}
	if pruned := bridge.PruneUnauthorized(); pruned != 1 {
		t.Fatalf("PruneUnauthorized() = %d, want 1", pruned)
	}
	if _, ok := bridge.PeerEndpoint(peer1); ok {
		t.Error("PeerEndpoint(peer1) = true after PruneUnauthorized, want false")
	}
	if got := bridge.ActiveBridges(); got != 1 {
		t.Fatalf("ActiveBridges() after prune = %d, want 1", got)
	}

	// Now peer3 fits within MaxPeers.
	if err := bridge.DeliverFromRelay(peer3, []byte("pkt-3-ok")); err != nil {
		t.Fatalf("DeliverFromRelay(peer3 after prune) error: %v", err)
	}
	if got := bridge.ActiveBridges(); got != 2 {
		t.Fatalf("ActiveBridges() after adding peer3 = %d, want 2", got)
	}

	// 4. PurgeAll tears down all active sockets while leaving the bridge usable.
	bridge.PurgeAll()
	if got := bridge.ActiveBridges(); got != 0 {
		t.Fatalf("ActiveBridges() after PurgeAll = %d, want 0", got)
	}
	if _, err := bridge.EnsurePeer(peer2); err != nil {
		t.Fatalf("EnsurePeer(peer2 after PurgeAll) error: %v", err)
	}
	if got := bridge.ActiveBridges(); got != 1 {
		t.Fatalf("ActiveBridges() after re-adding peer2 = %d, want 1", got)
	}
}

func TestWGBridgeNoTOCTOULeakOnConcurrentRevocation(t *testing.T) {
	t.Parallel()

	t.Run("deterministic_revoke_during_authorize_never_leaks", func(t *testing.T) {
		t.Parallel()

		modes := []struct {
			name   string
			entry  string
			revoke string
		}{
			{name: "deliver_vs_prune", entry: "deliver", revoke: "prune"},
			{name: "deliver_vs_purge", entry: "deliver", revoke: "purge"},
			{name: "ensure_vs_prune", entry: "ensure", revoke: "prune"},
			{name: "ensure_vs_purge", entry: "ensure", revoke: "purge"},
		}

		for _, tc := range modes {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				wgLocal, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					t.Fatalf("ListenUDP(wgLocal) error: %v", err)
				}
				t.Cleanup(func() {
					if closeErr := wgLocal.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
						t.Errorf("wgLocal.Close() error: %v", closeErr)
					}
				})

				peer := testWGKey(55)
				var (
					authMu      sync.RWMutex
					authorized  = map[[32]byte]bool{peer: true}
					triggerOnce sync.Once
					revokeDone  = make(chan struct{})
					bridge      *traversal.WGBridge
				)
				isAuth := func(k [32]byte) bool {
					authMu.RLock()
					ok := authorized[k]
					authMu.RUnlock()

					if ok && k == peer {
						triggerOnce.Do(func() {
							go func() {
								defer close(revokeDone)
								authMu.Lock()
								delete(authorized, peer)
								authMu.Unlock()
								if tc.revoke == "prune" {
									bridge.PruneUnauthorized()
								} else {
									bridge.PurgeAll()
								}
							}()
							// Give the concurrent revocation+prune goroutine ample time to
							// race into WGBridge.mu if AuthorizePeer were evaluated unlocked.
							time.Sleep(15 * time.Millisecond)
						})
					}
					return ok
				}

				bridge, err = traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
					WGLocalAddr:   wgLocal.LocalAddr().String(),
					SendViaRelay:  func([32]byte, []byte) error { return nil },
					AuthorizePeer: isAuth,
				})
				if err != nil {
					t.Fatalf("NewWGBridgeWithConfig() error: %v", err)
				}
				t.Cleanup(func() {
					if closeErr := bridge.Close(); closeErr != nil {
						t.Errorf("bridge.Close() error: %v", closeErr)
					}
				})

				if tc.entry == "deliver" {
					if err := bridge.DeliverFromRelay(peer, []byte("in-flight-pkt")); err != nil && !errors.Is(err, traversal.ErrUnauthorizedPeer) {
						t.Fatalf("DeliverFromRelay() unexpected error: %v", err)
					}
				} else {
					if _, err := bridge.EnsurePeer(peer); err != nil && !errors.Is(err, traversal.ErrUnauthorizedPeer) {
						t.Fatalf("EnsurePeer() unexpected error: %v", err)
					}
				}

				<-revokeDone

				if got := bridge.ActiveBridges(); got != 0 {
					t.Fatalf("ActiveBridges() = %d after concurrent revocation (%s), want 0 (TOCTOU socket leak)", got, tc.name)
				}
				if _, ok := bridge.PeerEndpoint(peer); ok {
					t.Fatalf("PeerEndpoint(revoked peer) = true after concurrent revocation (%s), want false", tc.name)
				}
				if err := bridge.DeliverFromRelay(peer, []byte("post-revoke")); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
					t.Fatalf("DeliverFromRelay(after revoke) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
				}
			})
		}
	})

	t.Run("concurrent_deliver_and_revocation_race", func(t *testing.T) {
		t.Parallel()

		wgLocal, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP(wgLocal) error: %v", err)
		}
		t.Cleanup(func() {
			if closeErr := wgLocal.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Errorf("wgLocal.Close() error: %v", closeErr)
			}
		})

		var (
			authMu     sync.RWMutex
			authorized = make(map[[32]byte]bool)
		)
		setAuth := func(k [32]byte, ok bool) {
			authMu.Lock()
			if ok {
				authorized[k] = true
			} else {
				delete(authorized, k)
			}
			authMu.Unlock()
		}
		isAuth := func(k [32]byte) bool {
			authMu.RLock()
			defer authMu.RUnlock()
			return authorized[k]
		}

		bridge, err := traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
			WGLocalAddr:   wgLocal.LocalAddr().String(),
			SendViaRelay:  func([32]byte, []byte) error { return nil },
			AuthorizePeer: isAuth,
		})
		if err != nil {
			t.Fatalf("NewWGBridgeWithConfig() error: %v", err)
		}
		t.Cleanup(func() {
			if closeErr := bridge.Close(); closeErr != nil {
				t.Errorf("bridge.Close() error: %v", closeErr)
			}
		})

		for round := range 40 {
			peer := testWGKey(byte(60 + round))
			setAuth(peer, true)

			startCh := make(chan struct{})
			var wg sync.WaitGroup
			for worker := range 4 {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					<-startCh
					for range 10 {
						if id%2 == 0 {
							_ = bridge.DeliverFromRelay(peer, []byte("race-payload"))
						} else {
							_, _ = bridge.EnsurePeer(peer)
						}
					}
				}(worker)
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				setAuth(peer, false)
				if round%2 == 0 {
					bridge.PruneUnauthorized()
				} else {
					bridge.PurgeAll()
				}
			}()

			close(startCh)
			wg.Wait()

			if got := bridge.ActiveBridges(); got != 0 {
				t.Fatalf("round %d: ActiveBridges() = %d after revocation + teardown, want 0", round, got)
			}
			if _, ok := bridge.PeerEndpoint(peer); ok {
				t.Fatalf("round %d: PeerEndpoint(revoked peer) = true, want false", round)
			}
		}
	})
}

func TestWGBridgeVerifiedTableEnsurePruneAndReadLoopAuth(t *testing.T) {
	t.Parallel()

	wgLocal, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP(wgLocal) error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := wgLocal.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("wgLocal.Close() error: %v", closeErr)
		}
	})

	type sentPkt struct {
		peer    [32]byte
		payload []byte
	}
	sentCh := make(chan sentPkt, 8)
	authDeniedCh := make(chan [32]byte, 8)

	var (
		authMu     sync.RWMutex
		authorized = make(map[[32]byte]bool)
	)
	setAuth := func(k [32]byte, ok bool) {
		authMu.Lock()
		if ok {
			authorized[k] = true
		} else {
			delete(authorized, k)
		}
		authMu.Unlock()
	}
	isAuth := func(k [32]byte) bool {
		authMu.RLock()
		ok := authorized[k]
		authMu.RUnlock()
		if !ok {
			select {
			case authDeniedCh <- k:
			default:
			}
		}
		return ok
	}

	bridge, err := traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
		WGLocalAddr: wgLocal.LocalAddr().String(),
		SendViaRelay: func(peer [32]byte, payload []byte) error {
			sentCh <- sentPkt{peer: peer, payload: append([]byte(nil), payload...)}
			return nil
		},
		AuthorizePeer: isAuth,
		MaxPeers:      1,
	})
	if err != nil {
		t.Fatalf("NewWGBridgeWithConfig() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := bridge.Close(); closeErr != nil {
			t.Errorf("bridge.Close() error: %v", closeErr)
		}
	})

	peer1 := testWGKey(141)
	peer2 := testWGKey(142)

	// Zero key is rejected.
	if _, err := bridge.EnsurePeerForVerifiedTable([32]byte{}); !errors.Is(err, relay.ErrZeroPublicKey) {
		t.Fatalf("EnsurePeerForVerifiedTable(zero) error = %v, want %v", err, relay.ErrZeroPublicKey)
	}

	// EnsurePeer and DeliverFromRelay remain strictly guarded by AuthorizePeer.
	if _, err := bridge.EnsurePeer(peer1); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
		t.Fatalf("EnsurePeer(unauthorized) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
	}
	if err := bridge.DeliverFromRelay(peer1, []byte("denied")); !errors.Is(err, traversal.ErrUnauthorizedPeer) {
		t.Fatalf("DeliverFromRelay(unauthorized) error = %v, want %v", err, traversal.ErrUnauthorizedPeer)
	}

	// Drain any authDenied notifications from the rejected calls above.
	for len(authDeniedCh) > 0 {
		<-authDeniedCh
	}

	// EnsurePeerForVerifiedTable binds a loopback socket before peer1 is committed
	// in Syncer's peerSet, and still enforces MaxPeers.
	ep1, err := bridge.EnsurePeerForVerifiedTable(peer1)
	if err != nil {
		t.Fatalf("EnsurePeerForVerifiedTable(peer1) error: %v", err)
	}
	if ep1Again, err := bridge.EnsurePeerForVerifiedTable(peer1); err != nil || ep1Again != ep1 {
		t.Fatalf("EnsurePeerForVerifiedTable(peer1 reuse) = (%q, %v), want (%q, nil)", ep1Again, err, ep1)
	}
	if _, err := bridge.EnsurePeerForVerifiedTable(peer2); !errors.Is(err, traversal.ErrWGBridgePeerLimit) {
		t.Fatalf("EnsurePeerForVerifiedTable(peer2 over cap) error = %v, want %v", err, traversal.ErrWGBridgePeerLimit)
	}
	if got := bridge.ActiveBridges(); got != 1 {
		t.Fatalf("ActiveBridges() = %d, want 1", got)
	}

	ep1Addr, err := net.ResolveUDPAddr("udp4", ep1)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%q) error: %v", ep1, err)
	}

	// Outbound packet sent from local WireGuard while AuthorizePeer(peer1) == false
	// must be dropped by readLoop (never passed to sendViaRelay).
	if _, err := wgLocal.WriteToUDP([]byte("drop-before-commit"), ep1Addr); err != nil {
		t.Fatalf("WriteToUDP(drop-before-commit) error: %v", err)
	}
	select {
	case deniedPeer := <-authDeniedCh:
		if deniedPeer != peer1 {
			t.Fatalf("authDenied peer = %x, want %x", deniedPeer[:4], peer1[:4])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for readLoop to check AuthorizePeer and drop unauthorized packet")
	}

	// Simulate ApplyPeers failure: OnApplyFailed -> PruneUnauthorized immediately
	// tears down the newly allocated socket (zero leaked sockets).
	if pruned := bridge.PruneUnauthorized(); pruned != 1 {
		t.Fatalf("PruneUnauthorized() after simulated ApplyPeers failure = %d, want 1", pruned)
	}
	if got := bridge.ActiveBridges(); got != 0 {
		t.Fatalf("ActiveBridges() after PruneUnauthorized = %d, want 0", got)
	}
	if _, ok := bridge.PeerEndpoint(peer1); ok {
		t.Fatal("PeerEndpoint(peer1) = true after PruneUnauthorized, want false")
	}

	// Simulate successful verified table commit: EnsurePeerForVerifiedTable followed
	// by peer1 becoming authorized allows readLoop to forward outbound packets.
	ep1, err = bridge.EnsurePeerForVerifiedTable(peer1)
	if err != nil {
		t.Fatalf("EnsurePeerForVerifiedTable(peer1 retry) error: %v", err)
	}
	ep1Addr, err = net.ResolveUDPAddr("udp4", ep1)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%q) error: %v", ep1, err)
	}
	setAuth(peer1, true)
	if _, err := wgLocal.WriteToUDP([]byte("allowed-outbound"), ep1Addr); err != nil {
		t.Fatalf("WriteToUDP(allowed-outbound) error: %v", err)
	}
	select {
	case got := <-sentCh:
		if got.peer != peer1 || !bytes.Equal(got.payload, []byte("allowed-outbound")) {
			t.Fatalf("sendViaRelay received (%x, %q), want (%x, %q)", got.peer[:4], got.payload, peer1[:4], "allowed-outbound")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for authorized outbound packet in sendViaRelay")
	}

	// Revoke peer1 (before PruneUnauthorized runs): readLoop must immediately drop
	// subsequent outbound packets.
	for len(authDeniedCh) > 0 {
		<-authDeniedCh
	}
	setAuth(peer1, false)
	if _, err := wgLocal.WriteToUDP([]byte("drop-after-revoke"), ep1Addr); err != nil {
		t.Fatalf("WriteToUDP(drop-after-revoke) error: %v", err)
	}
	select {
	case deniedPeer := <-authDeniedCh:
		if deniedPeer != peer1 {
			t.Fatalf("authDenied peer after revoke = %x, want %x", deniedPeer[:4], peer1[:4])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for readLoop to drop post-revoke outbound packet")
	}

	// Re-authorize and send a sentinel packet: the next packet delivered to sendViaRelay
	// must be the sentinel, proving neither dropped packet was forwarded.
	setAuth(peer1, true)
	if _, err := wgLocal.WriteToUDP([]byte("sentinel-after-reauth"), ep1Addr); err != nil {
		t.Fatalf("WriteToUDP(sentinel-after-reauth) error: %v", err)
	}
	select {
	case got := <-sentCh:
		if got.peer != peer1 || !bytes.Equal(got.payload, []byte("sentinel-after-reauth")) {
			t.Fatalf("sendViaRelay received (%x, %q), want sentinel %q", got.peer[:4], got.payload, "sentinel-after-reauth")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sentinel packet in sendViaRelay")
	}

	// Closed bridge rejects EnsurePeerForVerifiedTable with net.ErrClosed.
	if err := bridge.Close(); err != nil {
		t.Fatalf("bridge.Close() error: %v", err)
	}
	if _, err := bridge.EnsurePeerForVerifiedTable(peer1); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("EnsurePeerForVerifiedTable(closed) error = %v, want %v", err, net.ErrClosed)
	}
}
