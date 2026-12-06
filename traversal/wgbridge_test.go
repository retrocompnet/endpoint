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
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"retrocomp.network/endpoint/traversal"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/relay"
)

func TestWGBridgeBidirectionalOverLiveBlindRelay(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	relayAddr, relaySrv := startLoopbackRelay(t, relay.Config{PeerTTL: time.Minute})

	keyA := testWGKey(31)
	keyB := testWGKey(32)

	// Simulated kernel wg0 UDP sockets for Endpoint A and Endpoint B.
	wgA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP(wgA) error: %v", err)
	}
	wgB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = wgA.Close()
		t.Fatalf("ListenUDP(wgB) error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := wgA.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("wgA.Close() error: %v", closeErr)
		}
		if closeErr := wgB.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("wgB.Close() error: %v", closeErr)
		}
	})

	fbA, err := traversal.NewRelayFallback(traversal.RelayConfig{
		RelayAddr:         relayAddr,
		SelfWGPub:         keyA,
		KeepaliveInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelayFallback(A) error: %v", err)
	}
	fbB, err := traversal.NewRelayFallback(traversal.RelayConfig{
		RelayAddr:         relayAddr,
		SelfWGPub:         keyB,
		KeepaliveInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewRelayFallback(B) error: %v", err)
	}

	bridgeA, err := traversal.NewWGBridge(wgA.LocalAddr().String(), fbA.SendViaRelay)
	if err != nil {
		t.Fatalf("NewWGBridge(A) error: %v", err)
	}
	bridgeB, err := traversal.NewWGBridge(wgB.LocalAddr().String(), fbB.SendViaRelay)
	if err != nil {
		_ = bridgeA.Close()
		t.Fatalf("NewWGBridge(B) error: %v", err)
	}

	if err := fbA.Connect(ctx); err != nil {
		_ = bridgeA.Close()
		_ = bridgeB.Close()
		t.Fatalf("fbA.Connect() error: %v", err)
	}
	if err := fbB.Connect(ctx); err != nil {
		_ = bridgeA.Close()
		_ = bridgeB.Close()
		t.Fatalf("fbB.Connect() error: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = fbA.Run(runCtx, func(sender [32]byte, payload []byte) ([]byte, error) {
			return nil, bridgeA.DeliverFromRelay(sender, payload)
		})
	}()
	go func() {
		defer wg.Done()
		_ = fbB.Run(runCtx, func(sender [32]byte, payload []byte) ([]byte, error) {
			return nil, bridgeB.DeliverFromRelay(sender, payload)
		})
	}()
	t.Cleanup(func() {
		runCancel()
		wg.Wait()
		if closeErr := bridgeA.Close(); closeErr != nil {
			t.Errorf("bridgeA.Close() error: %v", closeErr)
		}
		if closeErr := bridgeB.Close(); closeErr != nil {
			t.Errorf("bridgeB.Close() error: %v", closeErr)
		}
	})

	// Wait for both endpoints to register with the live relay server.
	deadline := time.Now().Add(2 * time.Second)
	for relaySrv.ActivePeers() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := relaySrv.ActivePeers(); got != 2 {
		t.Fatalf("relaySrv.ActivePeers() = %d, want 2", got)
	}

	// Ensure loopback bridge endpoint for B on A (verify idempotency).
	epBOnA, err := bridgeA.EnsurePeer(keyB)
	if err != nil {
		t.Fatalf("bridgeA.EnsurePeer(B) error: %v", err)
	}
	epBOnA2, err := bridgeA.EnsurePeer(keyB)
	if err != nil {
		t.Fatalf("bridgeA.EnsurePeer(B, second) error: %v", err)
	}
	if epBOnA != epBOnA2 {
		t.Fatalf("EnsurePeer not idempotent: %q != %q", epBOnA, epBOnA2)
	}
	if !strings.HasPrefix(epBOnA, "127.0.0.1:") {
		t.Fatalf("epBOnA = %q, want 127.0.0.1:<port>", epBOnA)
	}
	if gotEP, ok := bridgeA.PeerEndpoint(keyB); !ok || gotEP != epBOnA {
		t.Fatalf("bridgeA.PeerEndpoint(B) = (%q, %v), want (%q, true)", gotEP, ok, epBOnA)
	}
	if got := bridgeA.ActiveBridges(); got != 1 {
		t.Fatalf("bridgeA.ActiveBridges() = %d, want 1", got)
	}

	epBOnAAddr, err := net.ResolveUDPAddr("udp4", epBOnA)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%q) error: %v", epBOnA, err)
	}

	// 1. wgA sends a simulated WireGuard Handshake Initiation (type=1, reserved=0,0,0)
	// to bridgeA's loopback endpoint. Notice bridgeB has NOT called EnsurePeer(keyA)
	// yet — DeliverFromRelay auto-binds a loopback socket for keyA so wgB can roam!
	wgInit := append([]byte{0x01, 0x00, 0x00, 0x00}, bytes.Repeat([]byte{0xA5}, 144)...)
	if _, err := wgA.WriteToUDP(wgInit, epBOnAAddr); err != nil {
		t.Fatalf("wgA.WriteToUDP(wgInit) error: %v", err)
	}

	readBuf := make([]byte, 4096)
	if err := wgB.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("wgB.SetReadDeadline() error: %v", err)
	}
	n, fromOnB, err := wgB.ReadFromUDP(readBuf)
	if err != nil {
		t.Fatalf("wgB.ReadFromUDP(wgInit) error: %v", err)
	}
	if !bytes.Equal(readBuf[:n], wgInit) {
		t.Fatalf("wgB received %x, want %x", readBuf[:n], wgInit)
	}
	epAOnB, ok := bridgeB.PeerEndpoint(keyA)
	if !ok {
		t.Fatal("bridgeB.PeerEndpoint(A) = false after inbound DeliverFromRelay, want true")
	}
	if fromOnB.String() != epAOnB {
		t.Errorf("wgB saw packet from %s, want bridgeB.PeerEndpoint(A) = %s", fromOnB.String(), epAOnB)
	}

	// 2. wgB replies directly to fromOnB (exact Linux WireGuard roaming behavior)
	// with a simulated Handshake Response (type=2) and encrypted transport packet (type=4).
	wgResp := append([]byte{0x02, 0x00, 0x00, 0x00}, bytes.Repeat([]byte{0x5A}, 88)...)
	if _, err := wgB.WriteToUDP(wgResp, fromOnB); err != nil {
		t.Fatalf("wgB.WriteToUDP(wgResp) error: %v", err)
	}

	if err := wgA.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("wgA.SetReadDeadline() error: %v", err)
	}
	n, fromOnA, err := wgA.ReadFromUDP(readBuf)
	if err != nil {
		t.Fatalf("wgA.ReadFromUDP(wgResp) error: %v", err)
	}
	if !bytes.Equal(readBuf[:n], wgResp) {
		t.Fatalf("wgA received %x, want %x", readBuf[:n], wgResp)
	}
	if fromOnA.String() != epBOnA {
		t.Errorf("wgA saw reply from %s, want bridgeA.PeerEndpoint(B) = %s", fromOnA.String(), epBOnA)
	}

	// 3. Exchange multiple bidirectional encrypted WireGuard transport datagrams (type=4).
	for i := range 5 {
		payloadAB := append([]byte{0x04, 0x00, 0x00, 0x00, byte(i)}, bytes.Repeat([]byte{byte(0x30 + i)}, 1280)...)
		if _, err := wgA.WriteToUDP(payloadAB, epBOnAAddr); err != nil {
			t.Fatalf("wgA.WriteToUDP(data %d) error: %v", i, err)
		}
		if err := wgB.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("wgB.SetReadDeadline(data %d) error: %v", i, err)
		}
		n, _, err := wgB.ReadFromUDP(readBuf)
		if err != nil {
			t.Fatalf("wgB.ReadFromUDP(data %d) error: %v", i, err)
		}
		if !bytes.Equal(readBuf[:n], payloadAB) {
			t.Fatalf("data %d A->B mismatch", i)
		}

		payloadBA := append([]byte{0x04, 0x00, 0x00, 0x00, byte(100 + i)}, bytes.Repeat([]byte{byte(0x70 + i)}, 900)...)
		if _, err := wgB.WriteToUDP(payloadBA, fromOnB); err != nil {
			t.Fatalf("wgB.WriteToUDP(data %d) error: %v", i, err)
		}
		if err := wgA.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("wgA.SetReadDeadline(data %d) error: %v", i, err)
		}
		n, _, err = wgA.ReadFromUDP(readBuf)
		if err != nil {
			t.Fatalf("wgA.ReadFromUDP(data %d) error: %v", i, err)
		}
		if !bytes.Equal(readBuf[:n], payloadBA) {
			t.Fatalf("data %d B->A mismatch", i)
		}
	}

	// 4. RemovePeer cleanly tears down socket and goroutine without leaks.
	bridgeA.RemovePeer(keyB)
	if got := bridgeA.ActiveBridges(); got != 0 {
		t.Errorf("bridgeA.ActiveBridges() after RemovePeer = %d, want 0", got)
	}
	if _, ok := bridgeA.PeerEndpoint(keyB); ok {
		t.Error("bridgeA.PeerEndpoint(B) after RemovePeer = true, want false")
	}
	// Removing unknown peer is a safe no-op.
	bridgeA.RemovePeer(keyB)

	// 5. Close shuts down remaining sockets cleanly and rejects new calls.
	runCancel()
	wg.Wait()
	if err := bridgeB.Close(); err != nil {
		t.Fatalf("bridgeB.Close() error: %v", err)
	}
	if err := bridgeB.Close(); err != nil {
		t.Fatalf("bridgeB.Close(second) error: %v", err)
	}
	if got := bridgeB.ActiveBridges(); got != 0 {
		t.Errorf("bridgeB.ActiveBridges() after Close = %d, want 0", got)
	}
	if _, err := bridgeB.EnsurePeer(keyA); !errors.Is(err, net.ErrClosed) {
		t.Errorf("bridgeB.EnsurePeer() after Close error = %v, want net.ErrClosed", err)
	}
	if err := bridgeB.DeliverFromRelay(keyA, wgInit); !errors.Is(err, net.ErrClosed) {
		t.Errorf("bridgeB.DeliverFromRelay() after Close error = %v, want net.ErrClosed", err)
	}
}

func TestWGBridgeValidation(t *testing.T) {
	t.Parallel()

	noopSend := func([32]byte, []byte) error { return nil }

	if _, err := traversal.NewWGBridge("", noopSend); err == nil {
		t.Error("NewWGBridge(empty addr) = nil, want error")
	}
	if _, err := traversal.NewWGBridge("127.0.0.1:0", noopSend); err == nil {
		t.Error("NewWGBridge(port 0) = nil, want error")
	}
	if _, err := traversal.NewWGBridge("127.0.0.1:51820", nil); err == nil {
		t.Error("NewWGBridge(nil send) = nil, want error")
	}

	b, err := traversal.NewWGBridge("127.0.0.1:51820", noopSend)
	if err != nil {
		t.Fatalf("NewWGBridge() error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := b.Close(); closeErr != nil {
			t.Errorf("b.Close() error: %v", closeErr)
		}
	})

	if _, err := b.EnsurePeer([32]byte{}); !errors.Is(err, relay.ErrZeroPublicKey) {
		t.Errorf("EnsurePeer(zero) error = %v, want %v", err, relay.ErrZeroPublicKey)
	}
	if err := b.DeliverFromRelay([32]byte{}, []byte("x")); !errors.Is(err, relay.ErrZeroPublicKey) {
		t.Errorf("DeliverFromRelay(zero) error = %v, want %v", err, relay.ErrZeroPublicKey)
	}
	if err := b.DeliverFromRelay(testWGKey(7), nil); err == nil {
		t.Error("DeliverFromRelay(empty payload) = nil, want error")
	}
}

func TestSTUNRefresherAdvertisedPort(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	memStore, coordClient, verifier := startBufconnCoord(t)
	nodePub := testWGKey(88)
	if _, err := memStore.EnrollNode(1, nodePub, keytable.IPv4(10, 253, 8, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}

	// Simulate STUN probes coming from different ephemeral UDP ports on the
	// same public IP: AdvertisedPort must publish 51820 and suppress redundant
	// UpdateUnderlay RPCs when only the ephemeral probe port changes.
	probePorts := []uint16{41001, 41002}
	probeIdx := 0
	refresher, err := traversal.NewSTUNRefresher(traversal.STUNConfig{
		STUNAddr:       "fake-stun:3478",
		CoordClient:    coordClient,
		Timeout:        2 * time.Second,
		AdvertisedPort: 51820,
		DiscoverFn: func(context.Context, string) (netip.AddrPort, error) {
			port := probePorts[probeIdx]
			if probeIdx+1 < len(probePorts) {
				probeIdx++
			}
			return netip.AddrPortFrom(netip.MustParseAddr("198.51.100.77"), port), nil
		},
	})
	if err != nil {
		t.Fatalf("NewSTUNRefresher() error: %v", err)
	}

	nodeCtx := withNodeAuth(ctx, 1)
	addr1, updated1, err := refresher.RefreshOnce(nodeCtx)
	if err != nil || !updated1 {
		t.Fatalf("RefreshOnce(1) = (%s, %v, %v), want (198.51.100.77:51820, true, nil)", addr1, updated1, err)
	}
	if addr1.String() != "198.51.100.77:51820" {
		t.Fatalf("RefreshOnce(1) addr = %s, want 198.51.100.77:51820", addr1)
	}

	// Verify coord stored the advertised port 51820, not ephemeral port 41001.
	skt, err := coordClient.GetKeyTable(ctx, &rcnpb.SyncRequest{LastSeenEpoch: 0})
	if err != nil {
		t.Fatalf("GetKeyTable() error: %v", err)
	}
	kt, err := verifier.VerifySignedKeyTable(skt, time.Now(), 0)
	if err != nil {
		t.Fatalf("VerifySignedKeyTable() error: %v", err)
	}
	if len(kt.Peers) != 1 || len(kt.Peers[0].UnderlayEndpoints) != 1 {
		t.Fatalf("unexpected KeyTable peers: %+v", kt.Peers)
	}
	ep := kt.Peers[0].UnderlayEndpoints[0]
	if ep.Host != "198.51.100.77" || ep.Port != 51820 {
		t.Fatalf("coord KeyTable underlay = %s:%d, want 198.51.100.77:51820", ep.Host, ep.Port)
	}

	// Second probe sees ephemeral port 41002 on the same public IP: must NOT
	// issue a redundant UpdateUnderlay RPC.
	addr2, updated2, err := refresher.RefreshOnce(nodeCtx)
	if err != nil || updated2 {
		t.Fatalf("RefreshOnce(2) = (%s, %v, %v), want (198.51.100.77:51820, false, nil)", addr2, updated2, err)
	}
	if got := refresher.Status().UnderlayUpdates; got != 1 {
		t.Errorf("Status().UnderlayUpdates = %d, want 1", got)
	}
}
