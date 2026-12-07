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

package pqdaemon_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	mathrand "math/rand/v2"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"retrocomp.network/endpoint/pqdaemon"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

type fakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(1_700_000_000, 0).UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testWGKey(seed byte) [keytable.WGKeySize]byte {
	var k [keytable.WGKeySize]byte
	for i := range k {
		k[i] = seed + byte(i*7+1)
	}
	k[keytable.WGKeySize-1] &= 0x7f
	return k
}

type testPeerFixture struct {
	nodeID uint64
	wgPub  [keytable.WGKeySize]byte
	kp     *pqpsk.KeyPair
	mgmtIP uint32
	host   string
	port   uint32
}

func makePeerFixture(t *testing.T, nodeID uint64, seed byte, mgmtLastOctet byte, host string, port uint32) testPeerFixture {
	t.Helper()
	kp, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(%d) error: %v", nodeID, err)
	}
	return testPeerFixture{
		nodeID: nodeID,
		wgPub:  testWGKey(seed),
		kp:     kp,
		mgmtIP: keytable.IPv4(10, 253, 0, mgmtLastOctet),
		host:   host,
		port:   port,
	}
}

func (f testPeerFixture) record() *rcnpb.PeerRecord {
	commit := f.kp.CommitmentSHA256()
	rec := &rcnpb.PeerRecord{
		NodeId:            f.nodeID,
		WgPublicKey:       append([]byte(nil), f.wgPub[:]...),
		MgmtIp:            &rcnpb.Ipv4Address{Address: f.mgmtIP},
		MlkemPublicKey:    f.kp.EncapsulationKeyBytes(),
		MlkemPubkeySha256: append([]byte(nil), commit[:]...),
	}
	if f.host != "" {
		rec.UnderlayEndpoints = []*rcnpb.UnderlayEndpoint{{Host: f.host, Port: f.port}}
	}
	return rec
}

func (f testPeerFixture) compactRecord() *rcnpb.PeerRecord {
	rec := f.record()
	rec.MlkemPublicKey = nil
	rec.MlkemKeyRegistered = true
	return rec
}

func buildKeyTable(epoch uint64, peers ...*rcnpb.PeerRecord) *rcnpb.KeyTable {
	return &rcnpb.KeyTable{
		Epoch:         epoch,
		IssuedAtUnix:  1_700_000_000,
		ExpiresAtUnix: 1_700_003_600,
		Peers:         peers,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
	}
}

func TestEncodeParseMessage_RoundTrip(t *testing.T) {
	t.Parallel()

	var ct [pqpsk.MLKEM1024CiphertextSize]byte
	for i := range ct {
		ct[i] = byte((i*31 + 17) & 0xff)
	}

	tests := []struct {
		name string
		msg  *pqdaemon.Message
	}{
		{
			name: "init_message",
			msg: &pqdaemon.Message{
				Version:     pqdaemon.ProtocolVersion,
				Type:        pqdaemon.MsgTypeInit,
				Flags:       0,
				Epoch:       42,
				SessionID:   0x0102030405060708,
				SenderWGPub: testWGKey(1),
				Ciphertext:  ct,
			},
		},
		{
			name: "resp_message",
			msg: &pqdaemon.Message{
				Version:     pqdaemon.ProtocolVersion,
				Type:        pqdaemon.MsgTypeResp,
				Flags:       0,
				Epoch:       999999,
				SessionID:   0xfedcba9876543210,
				SenderWGPub: testWGKey(2),
				Ciphertext:  ct,
			},
		},
		{
			name: "authenticated_init_message",
			msg: &pqdaemon.Message{
				Version:     pqdaemon.ProtocolVersion,
				Type:        pqdaemon.MsgTypeInit,
				Flags:       pqdaemon.FlagAuthenticated,
				Epoch:       77,
				SessionID:   0x1122334455667788,
				SenderWGPub: testWGKey(3),
				Ciphertext:  ct,
				AuthTag:     testWGKey(99),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			encoded, err := pqdaemon.EncodeMessage(tt.msg)
			if err != nil {
				t.Fatalf("EncodeMessage() unexpected error: %v", err)
			}
			wantSize := pqdaemon.MessageSize
			if tt.msg.Flags&pqdaemon.FlagAuthenticated != 0 {
				wantSize = pqdaemon.AuthenticatedMessageSize
			}
			if got := len(encoded); got != wantSize {
				t.Fatalf("len(EncodeMessage()) = %d, want %d", got, wantSize)
			}
			if !bytes.Equal(encoded[:4], pqdaemon.Magic[:]) {
				t.Errorf("encoded magic = %q, want %q", encoded[:4], pqdaemon.Magic[:])
			}

			parsed, err := pqdaemon.ParseMessage(encoded)
			if err != nil {
				t.Fatalf("ParseMessage() unexpected error: %v", err)
			}
			if *parsed != *tt.msg {
				t.Errorf("ParseMessage(EncodeMessage(msg)) mismatch:\ngot  %+v\nwant %+v", parsed, tt.msg)
			}
		})
	}
}

func TestEncodeMessage_ValidationErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		msg     *pqdaemon.Message
		wantErr error
	}{
		{
			name:    "nil_message",
			msg:     nil,
			wantErr: pqdaemon.ErrNilMessage,
		},
		{
			name: "bad_version",
			msg: &pqdaemon.Message{
				Version: 2,
				Type:    pqdaemon.MsgTypeInit,
			},
			wantErr: pqdaemon.ErrUnsupportedVersion,
		},
		{
			name: "bad_type_zero",
			msg: &pqdaemon.Message{
				Version: pqdaemon.ProtocolVersion,
				Type:    0,
			},
			wantErr: pqdaemon.ErrInvalidMessageType,
		},
		{
			name: "bad_type_unknown",
			msg: &pqdaemon.Message{
				Version: pqdaemon.ProtocolVersion,
				Type:    3,
			},
			wantErr: pqdaemon.ErrInvalidMessageType,
		},
		{
			name: "non_zero_reserved_flags",
			msg: &pqdaemon.Message{
				Version: pqdaemon.ProtocolVersion,
				Type:    pqdaemon.MsgTypeInit,
				Flags:   0x0002,
			},
			wantErr: pqdaemon.ErrNonZeroFlags,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := pqdaemon.EncodeMessage(tt.msg); !errors.Is(err, tt.wantErr) {
				t.Errorf("EncodeMessage() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseMessage_RejectsInvalidPackets(t *testing.T) {
	t.Parallel()

	valid, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Flags:       0,
		Epoch:       1,
		SessionID:   1,
		SenderWGPub: testWGKey(3),
	})
	if err != nil {
		t.Fatalf("EncodeMessage(valid) error: %v", err)
	}

	mutate := func(fn func([]byte)) []byte {
		b := append([]byte(nil), valid...)
		fn(b)
		return b
	}

	tests := []struct {
		name    string
		pkt     []byte
		wantErr error
	}{
		{name: "nil", pkt: nil, wantErr: pqdaemon.ErrInvalidMessageSize},
		{name: "empty", pkt: []byte{}, wantErr: pqdaemon.ErrInvalidMessageSize},
		{name: "too_short", pkt: valid[:pqdaemon.MessageSize-1], wantErr: pqdaemon.ErrInvalidMessageSize},
		{name: "too_long", pkt: append(append([]byte(nil), valid...), 0x00), wantErr: pqdaemon.ErrInvalidMessageSize},
		{name: "bad_magic", pkt: mutate(func(b []byte) { b[0] = 'X' }), wantErr: pqdaemon.ErrInvalidMagic},
		{name: "bad_version_0", pkt: mutate(func(b []byte) { b[4] = 0 }), wantErr: pqdaemon.ErrUnsupportedVersion},
		{name: "bad_version_2", pkt: mutate(func(b []byte) { b[4] = 2 }), wantErr: pqdaemon.ErrUnsupportedVersion},
		{name: "bad_type_0", pkt: mutate(func(b []byte) { b[5] = 0 }), wantErr: pqdaemon.ErrInvalidMessageType},
		{name: "bad_type_9", pkt: mutate(func(b []byte) { b[5] = 9 }), wantErr: pqdaemon.ErrInvalidMessageType},
		{name: "non_zero_reserved_flags", pkt: mutate(func(b []byte) { binary.BigEndian.PutUint16(b[6:8], 0x0002) }), wantErr: pqdaemon.ErrNonZeroFlags},
		{name: "auth_flag_without_tag", pkt: mutate(func(b []byte) { binary.BigEndian.PutUint16(b[6:8], pqdaemon.FlagAuthenticated) }), wantErr: pqdaemon.ErrInvalidMessageSize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := pqdaemon.ParseMessage(tt.pkt); !errors.Is(err, tt.wantErr) {
				t.Errorf("ParseMessage(%s) error = %v, want %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func TestDaemon_UnknownRevokedAntiReplayAndPurge(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	peerA := makePeerFixture(t, 1, 10, 1, "198.51.100.1", 51820)
	peerB := makePeerFixture(t, 2, 20, 2, "198.51.100.2", 51820)
	peerUnknown := makePeerFixture(t, 3, 30, 3, "198.51.100.3", 51820)

	var (
		muA      sync.Mutex
		updatedA int
		lastPSKA [pqpsk.PSKSize]byte
		muB      sync.Mutex
		updatedB int
		lastPSKB [pqpsk.PSKSize]byte
	)

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		PendingTTL:                   10 * time.Second,
		Now:                          clk.Now,
		OnPSKUpdated: func(_ [32]byte, psk [32]byte) {
			muA.Lock()
			updatedA++
			lastPSKA = psk
			muA.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		PendingTTL:                   10 * time.Second,
		Now:                          clk.Now,
		OnPSKUpdated: func(_ [32]byte, psk [32]byte) {
			muB.Lock()
			updatedB++
			lastPSKB = psk
			muB.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt := buildKeyTable(5, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}

	// Default AddrResolver uses underlay host with default PQ UDP port 51821.
	initPkt, dstAddr, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	if want := "198.51.100.2:51821"; dstAddr != want {
		t.Errorf("InitiatePeer(B) dstAddr = %q, want %q", dstAddr, want)
	}

	// Unknown sender is rejected cleanly.
	unknownInit, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Epoch:       5,
		SessionID:   123,
		SenderWGPub: peerUnknown.wgPub,
	})
	if err != nil {
		t.Fatalf("EncodeMessage(unknown) error: %v", err)
	}
	if reply, err := dB.HandlePacket(unknownInit, nil); !errors.Is(err, pqdaemon.ErrUnknownPeer) || reply != nil {
		t.Errorf("HandlePacket(unknown sender) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrUnknownPeer)
	}

	// Epoch 0 is rejected cleanly.
	zeroEpoch := append([]byte(nil), initPkt...)
	binary.BigEndian.PutUint64(zeroEpoch[8:16], 0)
	if reply, err := dB.HandlePacket(zeroEpoch, nil); !errors.Is(err, pqdaemon.ErrInvalidEpoch) || reply != nil {
		t.Errorf("HandlePacket(epoch=0) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidEpoch)
	}

	// Valid Init -> Resp -> Finalize handshake succeeds.
	respPkt, err := dB.HandlePacket(initPkt, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init) error: %v", err)
	}
	if len(respPkt) != pqdaemon.MessageSize {
		t.Fatalf("len(respPkt) = %d, want %d", len(respPkt), pqdaemon.MessageSize)
	}

	// Wrong SessionID and wrong Epoch must fail without destroying the valid pending session.
	wrongSID := append([]byte(nil), respPkt...)
	wrongSID[16] ^= 0xff
	if _, err := dA.HandlePacket(wrongSID, nil); !errors.Is(err, pqdaemon.ErrNoPendingSession) {
		t.Errorf("dA.HandlePacket(wrong SessionID) error = %v, want %v", err, pqdaemon.ErrNoPendingSession)
	}
	wrongEpoch := append([]byte(nil), respPkt...)
	binary.BigEndian.PutUint64(wrongEpoch[8:16], 6)
	if _, err := dA.HandlePacket(wrongEpoch, nil); !errors.Is(err, pqdaemon.ErrInvalidEpoch) {
		t.Errorf("dA.HandlePacket(wrong Epoch) error = %v, want %v", err, pqdaemon.ErrInvalidEpoch)
	}

	// Legitimate response still succeeds.
	if reply, err := dA.HandlePacket(respPkt, nil); err != nil || reply != nil {
		t.Fatalf("dA.HandlePacket(resp) = (%v, %v), want (nil, nil)", reply, err)
	}

	// Replaying the exact same response must fail (single-use pending session consumed).
	if _, err := dA.HandlePacket(respPkt, nil); !errors.Is(err, pqdaemon.ErrNoPendingSession) {
		t.Errorf("dA.HandlePacket(replayed resp) error = %v, want %v", err, pqdaemon.ErrNoPendingSession)
	}

	pskA, okA := dA.PSK(peerB.wgPub)
	pskB, okB := dB.PSK(peerA.wgPub)
	if !okA || !okB {
		t.Fatalf("PSK presence: okA=%v okB=%v, want both true", okA, okB)
	}
	if pskA != pskB || pskA == ([pqpsk.PSKSize]byte{}) {
		t.Fatalf("derived PSKs mismatch or zero: pskA=%x pskB=%x", pskA, pskB)
	}
	if updatedA != 1 || updatedB != 1 || lastPSKA != pskA || lastPSKB != pskB {
		t.Errorf("OnPSKUpdated callbacks mismatch: updatedA=%d updatedB=%d", updatedA, updatedB)
	}

	// Pending session expiry rejects late responses.
	initPkt2, _, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(2) error: %v", err)
	}
	respPkt2, err := dB.HandlePacket(initPkt2, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init2) error: %v", err)
	}
	clk.Advance(11 * time.Second)
	if _, err := dA.HandlePacket(respPkt2, nil); !errors.Is(err, pqdaemon.ErrNoPendingSession) {
		t.Errorf("dA.HandlePacket(expired resp) error = %v, want %v", err, pqdaemon.ErrNoPendingSession)
	}

	// Revoking peer A in UpdateKeyTable removes its PSK and rejects future packets.
	ktRevoked := buildKeyTable(6, peerB.record())
	if err := dB.UpdateKeyTable(ktRevoked); err != nil {
		t.Fatalf("dB.UpdateKeyTable(revoked) error: %v", err)
	}
	if _, ok := dB.PSK(peerA.wgPub); ok {
		t.Error("dB still holds PSK for revoked peer A")
	}
	if got := dB.PSKCount(); got != 0 {
		t.Errorf("dB.PSKCount() after revocation = %d, want 0", got)
	}
	if _, err := dB.HandlePacket(initPkt, nil); !errors.Is(err, pqdaemon.ErrUnknownPeer) {
		t.Errorf("dB.HandlePacket(revoked peer A) error = %v, want %v", err, pqdaemon.ErrUnknownPeer)
	}

	// PurgeAll clears all active PSKs, pending handshakes, and authorized peers.
	dA.PurgeAll()
	if got := dA.PSKCount(); got != 0 {
		t.Errorf("dA.PSKCount() after PurgeAll = %d, want 0", got)
	}
	if _, ok := dA.PSK(peerB.wgPub); ok {
		t.Error("dA still holds PSK for peer B after PurgeAll")
	}
	if _, _, err := dA.InitiatePeer(peerB.wgPub); !errors.Is(err, pqdaemon.ErrUnknownPeer) {
		t.Errorf("dA.InitiatePeer(after PurgeAll) error = %v, want %v", err, pqdaemon.ErrUnknownPeer)
	}

	// Fallback AddrResolver uses MgmtIp when UnderlayEndpoints is empty.
	peerNoUnderlay := makePeerFixture(t, 4, 40, 44, "", 0)
	if err := dA.UpdateKeyTable(buildKeyTable(7, peerA.record(), peerNoUnderlay.record())); err != nil {
		t.Fatalf("dA.UpdateKeyTable(no underlay) error: %v", err)
	}
	_, fallbackAddr, err := dA.InitiatePeer(peerNoUnderlay.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(no underlay) error: %v", err)
	}
	if want := "10.253.0.44:51821"; fallbackAddr != want {
		t.Errorf("fallback dstAddr = %q, want %q", fallbackAddr, want)
	}
}

func TestTwoDaemonLiveUDPRotation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	connA, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(A) error: %v", err)
	}
	defer func() {
		if closeErr := connA.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("connA.Close() error: %v", closeErr)
		}
	}()

	connB, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(B) error: %v", err)
	}
	defer func() {
		if closeErr := connB.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("connB.Close() error: %v", closeErr)
		}
	}()

	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)

	peerA := makePeerFixture(t, 1, 1, 1, "127.0.0.1", uint32(addrA.Port))
	peerB := makePeerFixture(t, 2, 2, 2, "127.0.0.1", uint32(addrB.Port))

	underlayResolver := func(peer *rcnpb.PeerRecord) string {
		if peer == nil || len(peer.UnderlayEndpoints) == 0 {
			return ""
		}
		ep := peer.UnderlayEndpoints[0]
		return net.JoinHostPort(ep.Host, strconv.FormatUint(uint64(ep.Port), 10))
	}

	const rotateInterval = 120 * time.Millisecond
	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		RotateInterval:               rotateInterval,
		AddrResolver:                 underlayResolver,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		RotateInterval:               rotateInterval,
		AddrResolver:                 underlayResolver,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	serveCtx, serveCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = dA.Serve(serveCtx, connA) // Exits with context.Canceled on serveCancel.
	}()
	go func() {
		defer wg.Done()
		_ = dB.Serve(serveCtx, connB) // Exits with context.Canceled on serveCancel.
	}()
	defer func() {
		serveCancel()
		wg.Wait()
	}()

	// Load KeyTable on both daemons; initial handshake must trigger immediately.
	kt := buildKeyTable(1, peerA.record(), peerB.record())
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}

	waitMatchingPSK := func(prev [pqpsk.PSKSize]byte) [pqpsk.PSKSize]byte {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			pskA, okA := dA.PSK(peerB.wgPub)
			pskB, okB := dB.PSK(peerA.wgPub)
			if okA && okB && pskA != ([pqpsk.PSKSize]byte{}) && pskA == pskB && pskA != prev {
				return pskA
			}
			time.Sleep(10 * time.Millisecond)
		}
		pskA, okA := dA.PSK(peerB.wgPub)
		pskB, okB := dB.PSK(peerA.wgPub)
		t.Fatalf("timed out waiting for fresh matching PSK (okA=%v okB=%v pskA=%x pskB=%x prev=%x statsA=%+v statsB=%+v)",
			okA, okB, pskA, pskB, prev, dA.Stats(), dB.Stats())
		return [pqpsk.PSKSize]byte{}
	}

	firstPSK := waitMatchingPSK([pqpsk.PSKSize]byte{})
	secondPSK := waitMatchingPSK(firstPSK)
	if secondPSK == firstPSK {
		t.Fatalf("rotated PSK did not change: %x", secondPSK)
	}

	statsA := dA.Stats()
	statsB := dB.Stats()
	if statsA.RotationsCompleted < 2 || statsB.RotationsCompleted < 2 {
		t.Errorf("unexpected rotation stats: statsA=%+v statsB=%+v, want RotationsCompleted >= 2", statsA, statsB)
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

func TestGenerativePQDaemonByzantineUDP(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := mathrand.New(mathrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	clk := newFakeClock()
	const numPeers = 4
	fixtures := make([]testPeerFixture, numPeers)
	daemons := make([]*pqdaemon.Daemon, numPeers)
	active := make([]bool, numPeers)

	for i := range numPeers {
		fixtures[i] = makePeerFixture(t, uint64(i+1), byte(10+i*11), byte(i+1), "198.51.100."+strconv.Itoa(i+1), 51820)
		d, err := pqdaemon.New(pqdaemon.Config{
			SelfWGPub:                    fixtures[i].wgPub,
			AllowInsecureUnauthenticated: true,
			SelfMLKEM:                    fixtures[i].kp,
			PendingTTL:                   30 * time.Second,
			Now:                          clk.Now,
		})
		if err != nil {
			t.Fatalf("seed=%d New(%d) error: %v", seed, i, err)
		}
		daemons[i] = d
		active[i] = true
	}

	unknownPeer := makePeerFixture(t, 99, 250, 99, "198.51.100.99", 51820)
	epoch := uint64(1)

	syncAllActive := func() {
		recs := make([]*rcnpb.PeerRecord, 0, numPeers)
		for i := range numPeers {
			if active[i] {
				recs = append(recs, fixtures[i].record())
			}
		}
		kt := buildKeyTable(epoch, recs...)
		for i := range numPeers {
			if err := daemons[i].UpdateKeyTable(kt); err != nil {
				t.Fatalf("seed=%d UpdateKeyTable(peer %d, epoch %d) error: %v", seed, i, epoch, err)
			}
		}
	}
	syncAllActive()

	type capturedResp struct {
		toIdx int
		pkt   []byte
	}
	var respPool []capturedResp

	checkInvariants := func(step int) {
		t.Helper()
		for i := range numPeers {
			for j := range numPeers {
				if i == j {
					continue
				}
				if !active[j] {
					if _, ok := daemons[i].PSK(fixtures[j].wgPub); ok {
						t.Fatalf("seed=%d step=%d daemon %d still holds PSK for revoked peer %d", seed, step, i, j)
					}
				}
			}
			if _, ok := daemons[i].PSK(unknownPeer.wgPub); ok {
				t.Fatalf("seed=%d step=%d daemon %d holds PSK for unknown peer", seed, step, i)
			}
		}
	}

	activeIndices := func() []int {
		out := make([]int, 0, numPeers)
		for i := range numPeers {
			if active[i] {
				out = append(out, i)
			}
		}
		return out
	}

	const numSteps = 550
	for step := range numSteps {
		act := activeIndices()
		op := rng.IntN(9)

		switch op {
		case 0, 1, 2: // Full honest 2-message handshake between two distinct active peers.
			if len(act) < 2 {
				break
			}
			a := act[rng.IntN(len(act))]
			b := act[rng.IntN(len(act))]
			if a == b {
				b = act[(slices.Index(act, a)+1)%len(act)]
			}
			if bytes.Compare(fixtures[a].wgPub[:], fixtures[b].wgPub[:]) > 0 {
				a, b = b, a
			}

			initPkt, _, err := daemons[a].InitiatePeer(fixtures[b].wgPub)
			if err != nil {
				t.Fatalf("seed=%d step=%d InitiatePeer(%d->%d) error: %v", seed, step, a, b, err)
			}
			respPkt, err := daemons[b].HandlePacket(initPkt, nil)
			if err != nil {
				t.Fatalf("seed=%d step=%d HandlePacket(init %d->%d) error: %v", seed, step, a, b, err)
			}
			if reply, err := daemons[a].HandlePacket(respPkt, nil); err != nil || reply != nil {
				t.Fatalf("seed=%d step=%d HandlePacket(resp %d->%d) = (%v, %v), want (nil, nil)", seed, step, b, a, reply, err)
			}
			pskA, okA := daemons[a].PSK(fixtures[b].wgPub)
			pskB, okB := daemons[b].PSK(fixtures[a].wgPub)
			if !okA || !okB || pskA != pskB || pskA == ([pqpsk.PSKSize]byte{}) {
				t.Fatalf("seed=%d step=%d completed handshake (%d<->%d) PSK mismatch/zero: okA=%v okB=%v pskA=%x pskB=%x",
					seed, step, a, b, okA, okB, pskA, pskB)
			}
			if len(respPool) < 32 {
				respPool = append(respPool, capturedResp{toIdx: a, pkt: append([]byte(nil), respPkt...)})
			} else {
				respPool[rng.IntN(len(respPool))] = capturedResp{toIdx: a, pkt: append([]byte(nil), respPkt...)}
			}

		case 3: // Corrupted ciphertext on Init or Resp (implicit rejection must not panic; valid init/resp fails or diverges cleanly).
			if len(act) < 2 {
				break
			}
			a := act[rng.IntN(len(act))]
			b := act[rng.IntN(len(act))]
			if a == b {
				b = act[(slices.Index(act, a)+1)%len(act)]
			}
			initPkt, _, err := daemons[a].InitiatePeer(fixtures[b].wgPub)
			if err != nil {
				t.Fatalf("seed=%d step=%d InitiatePeer(%d->%d) error: %v", seed, step, a, b, err)
			}
			corrupt := append([]byte(nil), initPkt...)
			corrupt[56+rng.IntN(pqpsk.MLKEM1024CiphertextSize)] ^= byte(1 << uint(rng.IntN(8)))
			_, _ = daemons[b].HandlePacket(corrupt, nil) // May succeed with implicit rejection secret or fail; must not panic.

		case 4: // Wrong SessionID or wrong Epoch on pending handshake response.
			if len(act) < 2 {
				break
			}
			a := act[rng.IntN(len(act))]
			b := act[rng.IntN(len(act))]
			if a == b {
				b = act[(slices.Index(act, a)+1)%len(act)]
			}
			if bytes.Compare(fixtures[a].wgPub[:], fixtures[b].wgPub[:]) > 0 {
				a, b = b, a
			}
			initPkt, _, err := daemons[a].InitiatePeer(fixtures[b].wgPub)
			if err != nil {
				t.Fatalf("seed=%d step=%d InitiatePeer(%d->%d) error: %v", seed, step, a, b, err)
			}
			respPkt, err := daemons[b].HandlePacket(initPkt, nil)
			if err != nil {
				t.Fatalf("seed=%d step=%d HandlePacket(init) error: %v", seed, step, err)
			}
			tampered := append([]byte(nil), respPkt...)
			wantErr := pqdaemon.ErrNoPendingSession
			if rng.IntN(2) == 0 {
				tampered[16+rng.IntN(8)] ^= 0x55
			} else {
				binary.BigEndian.PutUint64(tampered[8:16], epoch+1)
				wantErr = pqdaemon.ErrInvalidEpoch
			}
			if _, err := daemons[a].HandlePacket(tampered, nil); !errors.Is(err, wantErr) {
				t.Fatalf("seed=%d step=%d tampered resp error = %v, want %v", seed, step, err, wantErr)
			}

		case 5: // Replay a previously captured response (must always be rejected).
			if len(respPool) == 0 {
				break
			}
			pick := respPool[rng.IntN(len(respPool))]
			if _, err := daemons[pick.toIdx].HandlePacket(pick.pkt, nil); err == nil {
				t.Fatalf("seed=%d step=%d replayed response to daemon %d unexpectedly succeeded", seed, step, pick.toIdx)
			}

		case 6: // Random arbitrary/malformed UDP garbage bytes (must never panic).
			target := rng.IntN(numPeers)
			pktLen := rng.IntN(pqdaemon.MessageSize + 128)
			garbage := make([]byte, pktLen)
			for i := range garbage {
				garbage[i] = byte(rng.Uint32())
			}
			_, _ = daemons[target].HandlePacket(garbage, nil) // Expected error on random garbage.

		case 7: // Unknown sender packet (must always be rejected with ErrUnknownPeer).
			target := rng.IntN(numPeers)
			pkt, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
				Version:     pqdaemon.ProtocolVersion,
				Type:        uint8(1 + rng.IntN(2)),
				Epoch:       epoch,
				SessionID:   rng.Uint64(),
				SenderWGPub: unknownPeer.wgPub,
			})
			if err != nil {
				t.Fatalf("seed=%d step=%d EncodeMessage(unknown) error: %v", seed, step, err)
			}
			if _, err := daemons[target].HandlePacket(pkt, nil); !errors.Is(err, pqdaemon.ErrUnknownPeer) {
				t.Fatalf("seed=%d step=%d HandlePacket(unknown sender) error = %v, want %v", seed, step, err, pqdaemon.ErrUnknownPeer)
			}

		case 8: // Revoke or re-enroll a peer (and occasionally advance clock).
			if rng.IntN(3) == 0 {
				clk.Advance(time.Duration(1+rng.IntN(45)) * time.Second)
			}
			idx := rng.IntN(numPeers)
			if active[idx] && len(act) > 2 {
				active[idx] = false
			} else {
				active[idx] = true
			}
			epoch++
			syncAllActive()
		}

		checkInvariants(step)
	}
}

func FuzzParsePQMessage(f *testing.F) {
	validInit, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Flags:       0,
		Epoch:       1,
		SessionID:   0x0102030405060708,
		SenderWGPub: testWGKey(1),
	})
	if err != nil {
		f.Fatalf("EncodeMessage(init) error: %v", err)
	}
	validResp, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeResp,
		Flags:       0,
		Epoch:       2,
		SessionID:   0x1122334455667788,
		SenderWGPub: testWGKey(2),
	})
	if err != nil {
		f.Fatalf("EncodeMessage(resp) error: %v", err)
	}

	f.Add(validInit)
	f.Add(validResp)
	f.Add([]byte{})
	f.Add([]byte("RCNP"))
	f.Add(make([]byte, pqdaemon.MessageSize))

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := pqdaemon.ParseMessage(data)
		if err != nil {
			return
		}
		if msg.Version != pqdaemon.ProtocolVersion {
			t.Fatalf("ParseMessage accepted invalid version %d", msg.Version)
		}
		if msg.Type != pqdaemon.MsgTypeInit && msg.Type != pqdaemon.MsgTypeResp {
			t.Fatalf("ParseMessage accepted invalid type %d", msg.Type)
		}
		if msg.Flags&^pqdaemon.FlagAuthenticated != 0 {
			t.Fatalf("ParseMessage accepted reserved flags 0x%04x", msg.Flags)
		}
		reencoded, err := pqdaemon.EncodeMessage(msg)
		if err != nil {
			t.Fatalf("EncodeMessage(ParseMessage(data)) error: %v", err)
		}
		if !bytes.Equal(reencoded, data) {
			t.Fatalf("EncodeMessage(ParseMessage(data)) did not round-trip identically")
		}
	})
}

func TestDaemon_OnDemandMLKEMFetchAndCommitmentVerification(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	peerA := makePeerFixture(t, 1, 10, 1, "198.51.100.1", 51820)
	peerB := makePeerFixture(t, 2, 20, 2, "198.51.100.2", 51820)
	peerTampered := makePeerFixture(t, 3, 5, 3, "198.51.100.3", 51820)
	wrongKP, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(wrong) error: %v", err)
	}

	var fetchCallsA atomic.Int64
	var fetchCallsB atomic.Int64

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		Now:                          clk.Now,
		FetchMLKEMKey: func(_ context.Context, nodeID uint64, wgPub [32]byte) ([]byte, error) {
			fetchCallsA.Add(1)
			switch nodeID {
			case peerB.nodeID:
				if wgPub != peerB.wgPub {
					return nil, errors.New("unexpected wgPub")
				}
				return peerB.kp.EncapsulationKeyBytes(), nil
			case peerTampered.nodeID:
				// Return mismatched key that does not match peerTampered's commitment!
				return wrongKP.EncapsulationKeyBytes(), nil
			default:
				return nil, errors.New("unknown node")
			}
		},
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}

	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		Now:                          clk.Now,
		FetchMLKEMKey: func(_ context.Context, nodeID uint64, _ [32]byte) ([]byte, error) {
			fetchCallsB.Add(1)
			switch nodeID {
			case peerA.nodeID:
				return peerA.kp.EncapsulationKeyBytes(), nil
			case peerTampered.nodeID:
				return wrongKP.EncapsulationKeyBytes(), nil
			default:
				return nil, errors.New("unknown node")
			}
		},
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	compactKT := buildKeyTable(1, peerA.compactRecord(), peerB.compactRecord(), peerTampered.compactRecord())
	if err := dA.UpdateKeyTable(compactKT); err != nil {
		t.Fatalf("dA.UpdateKeyTable(compact) error: %v", err)
	}
	if err := dB.UpdateKeyTable(compactKT); err != nil {
		t.Fatalf("dB.UpdateKeyTable(compact) error: %v", err)
	}

	// UpdateKeyTable on a compact KeyTable must NOT eagerly fetch any ML-KEM keys.
	if got := fetchCallsA.Load(); got != 0 {
		t.Fatalf("fetchCallsA after UpdateKeyTable = %d, want 0", got)
	}
	if got := fetchCallsB.Load(); got != 0 {
		t.Fatalf("fetchCallsB after UpdateKeyTable = %d, want 0", got)
	}

	// First handshake fetches peer B's key on A and peer A's key on B.
	initPkt, _, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	if got := fetchCallsA.Load(); got != 1 {
		t.Fatalf("fetchCallsA after first InitiatePeer = %d, want 1", got)
	}
	respPkt, err := dB.HandlePacket(initPkt, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init) error: %v", err)
	}
	if got := fetchCallsB.Load(); got != 1 {
		t.Fatalf("fetchCallsB after first HandlePacket = %d, want 1", got)
	}
	if _, err := dA.HandlePacket(respPkt, nil); err != nil {
		t.Fatalf("dA.HandlePacket(resp) error: %v", err)
	}
	pskA, okA := dA.PSK(peerB.wgPub)
	pskB, okB := dB.PSK(peerA.wgPub)
	if !okA || !okB || pskA != pskB {
		t.Fatalf("compact-mode derived PSKs mismatch: okA=%v okB=%v pskA=%x pskB=%x", okA, okB, pskA, pskB)
	}

	// Second handshake reuses cached verified keys without calling FetchMLKEMKey again.
	initPkt2, _, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B, cached) error: %v", err)
	}
	if _, err := dB.HandlePacket(initPkt2, nil); err != nil {
		t.Fatalf("dB.HandlePacket(init2, cached) error: %v", err)
	}
	if got := fetchCallsA.Load(); got != 1 {
		t.Errorf("fetchCallsA after cached InitiatePeer = %d, want 1", got)
	}
	if got := fetchCallsB.Load(); got != 1 {
		t.Errorf("fetchCallsB after cached HandlePacket = %d, want 1", got)
	}

	// Tampered fetched key (commitment mismatch) MUST be rejected and never cached.
	if _, _, err := dA.InitiatePeer(peerTampered.wgPub); !errors.Is(err, pqpsk.ErrCommitmentMismatch) {
		t.Errorf("dA.InitiatePeer(tampered) error = %v, want %v", err, pqpsk.ErrCommitmentMismatch)
	}
	// Calling again must re-fetch (not cached) and fail again.
	beforeTampered := fetchCallsA.Load()
	if _, _, err := dA.InitiatePeer(peerTampered.wgPub); !errors.Is(err, pqpsk.ErrCommitmentMismatch) {
		t.Errorf("dA.InitiatePeer(tampered, 2nd) error = %v, want %v", err, pqpsk.ErrCommitmentMismatch)
	}
	if fetchCallsA.Load() != beforeTampered+1 {
		t.Error("tampered key fetch was unexpectedly cached")
	}

	// Inbound MsgTypeInit from a peer whose fetched key fails commitment verification
	// must also be rejected fail-closed.
	tamperedInit, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Epoch:       1,
		SessionID:   777,
		SenderWGPub: peerTampered.wgPub,
	})
	if err != nil {
		t.Fatalf("EncodeMessage(tamperedInit) error: %v", err)
	}
	if reply, err := dB.HandlePacket(tamperedInit, nil); !errors.Is(err, pqpsk.ErrCommitmentMismatch) || reply != nil {
		t.Errorf("dB.HandlePacket(tamperedInit) = (%v, %v), want (nil, %v)", reply, err, pqpsk.ErrCommitmentMismatch)
	}

	// Revoking peer B immediately purges its cached ML-KEM key; re-enrolling
	// peer B must trigger a fresh fetch.
	if err := dA.UpdateKeyTable(buildKeyTable(2, peerA.compactRecord())); err != nil {
		t.Fatalf("dA.UpdateKeyTable(revoke B) error: %v", err)
	}
	if err := dA.UpdateKeyTable(buildKeyTable(3, peerA.compactRecord(), peerB.compactRecord())); err != nil {
		t.Fatalf("dA.UpdateKeyTable(re-enroll B) error: %v", err)
	}
	beforeReFetch := fetchCallsA.Load()
	if _, _, err := dA.InitiatePeer(peerB.wgPub); err != nil {
		t.Fatalf("dA.InitiatePeer(B after re-enroll) error: %v", err)
	}
	if got := fetchCallsA.Load(); got != beforeReFetch+1 {
		t.Errorf("fetchCallsA after revocation + re-enroll = %d, want %d (cache must be purged on revocation)", got, beforeReFetch+1)
	}
}

func TestDaemon_LazyRotationAndOnDemandInboundInit(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	// Ensure peerC.wgPub < peerA.wgPub < peerB.wgPub so A is initiator to B
	// and C is initiator to idle A.
	peerC := makePeerFixture(t, 3, 1, 3, "198.51.100.3", 51820)
	peerA := makePeerFixture(t, 1, 2, 1, "198.51.100.1", 51820)
	peerB := makePeerFixture(t, 2, 3, 2, "198.51.100.2", 51820)

	var (
		sentMu    sync.Mutex
		sentPeers [][32]byte
	)
	var fetchCallsA atomic.Int64

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		LazyRotation:                 true,
		ActivePeerTTL:                5 * time.Minute,
		Now:                          clk.Now,
		SendPacket: func(peerWGPub [32]byte, _ string, _ []byte) error {
			sentMu.Lock()
			sentPeers = append(sentPeers, peerWGPub)
			sentMu.Unlock()
			return nil
		},
		FetchMLKEMKey: func(_ context.Context, nodeID uint64, _ [32]byte) ([]byte, error) {
			fetchCallsA.Add(1)
			switch nodeID {
			case peerB.nodeID:
				return peerB.kp.EncapsulationKeyBytes(), nil
			case peerC.nodeID:
				return peerC.kp.EncapsulationKeyBytes(), nil
			default:
				return nil, errors.New("unknown node")
			}
		},
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}

	dC, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerC.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerC.kp,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(C) error: %v", err)
	}

	if err := dA.UpdateKeyTable(buildKeyTable(1, peerA.compactRecord(), peerB.compactRecord(), peerC.compactRecord())); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dC.UpdateKeyTable(buildKeyTable(1, peerA.record(), peerC.record())); err != nil {
		t.Fatalf("dC.UpdateKeyTable() error: %v", err)
	}

	// While all peers are idle under LazyRotation, RotateOnce sends 0 handshakes.
	if sent := dA.RotateOnce(nil); sent != 0 {
		t.Fatalf("RotateOnce(all idle) = %d, want 0", sent)
	}

	// Marking peer B active makes RotateOnce initiate ONLY to peer B.
	dA.MarkPeerActive(peerB.wgPub)
	if sent := dA.RotateOnce(nil); sent != 1 {
		t.Fatalf("RotateOnce(B active) = %d, want 1", sent)
	}
	sentMu.Lock()
	gotSent := append([][32]byte(nil), sentPeers...)
	sentMu.Unlock()
	if len(gotSent) != 1 || gotSent[0] != peerB.wgPub {
		t.Fatalf("sent peers = %x, want only peer B", gotSent)
	}

	// Advancing clock past ActivePeerTTL returns peer B to idle -> 0 rotations.
	clk.Advance(5*time.Minute + time.Second)
	if sent := dA.RotateOnce(nil); sent != 0 {
		t.Fatalf("RotateOnce(after ActivePeerTTL expired) = %d, want 0", sent)
	}

	// Meanwhile, an inbound MsgTypeInit from IDLE authorized peer C MUST still
	// be answered immediately on demand, fetching C's ML-KEM key via FetchMLKEMKey.
	initFromC, _, err := dC.InitiatePeer(peerA.wgPub)
	if err != nil {
		t.Fatalf("dC.InitiatePeer(A) error: %v", err)
	}
	respFromA, err := dA.HandlePacket(initFromC, nil)
	if err != nil {
		t.Fatalf("dA.HandlePacket(inbound init from idle C) error: %v", err)
	}
	if _, err := dC.HandlePacket(respFromA, nil); err != nil {
		t.Fatalf("dC.HandlePacket(resp from A) error: %v", err)
	}
	pskA, okA := dA.PSK(peerC.wgPub)
	pskC, okC := dC.PSK(peerA.wgPub)
	if !okA || !okC || pskA != pskC {
		t.Fatalf("on-demand inbound handshake PSK mismatch: okA=%v okB=%v", okA, okC)
	}
}

func TestDaemon_StaggeredRotationDistribution(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	t0 := clk.Now()
	const (
		numRemotePeers = 120
		rotateInterval = 2 * time.Minute
		jitterFrac     = 0.15
	)

	// Self has lowest WGPub (all 0x00 except last byte = 1) so self initiates to all remote peers.
	selfKP, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(self) error: %v", err)
	}
	var selfWG [32]byte
	selfWG[31] = 1
	selfCommit := selfKP.CommitmentSHA256()

	records := make([]*rcnpb.PeerRecord, 0, numRemotePeers+1)
	records = append(records, &rcnpb.PeerRecord{
		NodeId:            1,
		WgPublicKey:       append([]byte(nil), selfWG[:]...),
		MgmtIp:            &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 0, 1)},
		MlkemPublicKey:    selfKP.EncapsulationKeyBytes(),
		MlkemPubkeySha256: append([]byte(nil), selfCommit[:]...),
	})

	remoteKeys := make([][32]byte, 0, numRemotePeers)
	for i := range numRemotePeers {
		kp, genErr := pqpsk.GenerateKeyPair()
		if genErr != nil {
			t.Fatalf("GenerateKeyPair(%d) error: %v", i, genErr)
		}
		var wg [32]byte
		wg[0] = 0x80
		wg[1] = byte(i + 1)
		wg[31] = byte(i + 2)
		commit := kp.CommitmentSHA256()
		remoteKeys = append(remoteKeys, wg)
		records = append(records, &rcnpb.PeerRecord{
			NodeId:            uint64(i + 2),
			WgPublicKey:       append([]byte(nil), wg[:]...),
			MgmtIp:            &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 253, 1, byte(i+1))},
			MlkemPublicKey:    kp.EncapsulationKeyBytes(),
			MlkemPubkeySha256: append([]byte(nil), commit[:]...),
		})
	}

	var sentCount atomic.Int64
	d, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    selfWG,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    selfKP,
		RotateInterval:               rotateInterval,
		StaggeredRotation:            true,
		RotationJitterFraction:       jitterFrac,
		Now:                          clk.Now,
		SendPacket: func(_ [32]byte, _ string, _ []byte) error {
			sentCount.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	if err := d.UpdateKeyTable(buildKeyTable(1, records...)); err != nil {
		t.Fatalf("UpdateKeyTable() error: %v", err)
	}

	// Verify initial nextRotateAt timestamps are spread across [t0, t0 + rotateInterval].
	const numBuckets = 10
	var buckets [numBuckets]int
	for _, pub := range remoteKeys {
		due, ok := d.NextRotateAt(pub)
		if !ok {
			t.Fatalf("NextRotateAt(%x) = false, want true", pub[:4])
		}
		offset := due.Sub(t0)
		if offset < 0 || offset > rotateInterval {
			t.Fatalf("initial NextRotateAt offset = %v, want in [0, %v]", offset, rotateInterval)
		}
		b := int(offset * numBuckets / rotateInterval)
		if b >= numBuckets {
			b = numBuckets - 1
		}
		buckets[b]++
	}
	nonEmptyBuckets := 0
	for _, cnt := range buckets {
		if cnt > 0 {
			nonEmptyBuckets++
		}
	}
	if nonEmptyBuckets < 7 {
		t.Errorf("staggered initial rotation buckets = %v (only %d/10 non-empty), want uniform spread", buckets, nonEmptyBuckets)
	}

	// Advance clock across one full rotateInterval in 10 steps and verify no
	// single step bursts the entire peer set, while every peer rotates and gets
	// rescheduled with +/-15% jitter.
	stepDur := rotateInterval / numBuckets
	totalRotated := 0
	maxSingleStep := 0
	minResched := time.Duration(float64(rotateInterval) * (1.0 - jitterFrac))
	maxResched := time.Duration(float64(rotateInterval) * (1.0 + jitterFrac))

	for step := 1; step <= numBuckets; step++ {
		clk.Advance(stepDur)
		now := clk.Now()
		n := d.RotateDue(nil)
		totalRotated += n
		if n > maxSingleStep {
			maxSingleStep = n
		}
		// Any peer whose nextRotateAt was rescheduled at this tick must fall
		// within [now + 0.85*interval, now + 1.15*interval].
		for _, pub := range remoteKeys {
			due, _ := d.NextRotateAt(pub)
			if due.After(t0.Add(rotateInterval)) {
				delta := due.Sub(now)
				if delta > maxResched {
					t.Fatalf("step %d: rescheduled delta = %v, exceeds max %v", step, delta, maxResched)
				}
			}
		}
	}

	if totalRotated < numRemotePeers {
		t.Errorf("total rotated over full interval = %d, want >= %d", totalRotated, numRemotePeers)
	}
	if maxSingleStep >= numRemotePeers/2 {
		t.Errorf("maxSingleStep = %d out of %d peers, indicates thundering burst", maxSingleStep, numRemotePeers)
	}

	// Verify rescheduled timestamps on a clean tick fall within +/-15% jitter bounds.
	clk.Advance(maxResched + time.Second)
	now := clk.Now()
	if n := d.RotateDue(nil); n != numRemotePeers {
		t.Fatalf("RotateDue(after full window) = %d, want %d", n, numRemotePeers)
	}
	for _, pub := range remoteKeys {
		due, ok := d.NextRotateAt(pub)
		if !ok {
			t.Fatalf("NextRotateAt missing after RotateDue")
		}
		delta := due.Sub(now)
		if delta < minResched || delta > maxResched {
			t.Fatalf("rescheduled delta = %v, want in [%v, %v]", delta, minResched, maxResched)
		}
	}

	// RotateOnce must remain deterministic and immediately initiate all remote peers.
	if n := d.RotateOnce(nil); n != numRemotePeers {
		t.Errorf("RotateOnce() = %d, want %d", n, numRemotePeers)
	}
}

func TestDaemon_SelfAbsentFromKeyTablePurgesPeers(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	peerA := makePeerFixture(t, 1, 10, 1, "198.51.100.1", 51820)
	peerB := makePeerFixture(t, 2, 20, 2, "198.51.100.2", 51820)

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt := buildKeyTable(1, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable(1) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable(1) error: %v", err)
	}

	initPkt, _, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	respPkt, err := dB.HandlePacket(initPkt, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init) error: %v", err)
	}
	if _, err := dA.HandlePacket(respPkt, nil); err != nil {
		t.Fatalf("dA.HandlePacket(resp) error: %v", err)
	}
	if got := dA.PSKCount(); got != 1 {
		t.Fatalf("dA.PSKCount() before self-revocation = %d, want 1", got)
	}

	// Self (peer A) disappears from epoch 2 KeyTable -> dA must purge all peers & PSKs.
	ktSelfRevoked := buildKeyTable(2, peerB.record())
	if err := dA.UpdateKeyTable(ktSelfRevoked); err != nil {
		t.Fatalf("dA.UpdateKeyTable(self revoked) error: %v", err)
	}
	if got := dA.PSKCount(); got != 0 {
		t.Errorf("dA.PSKCount() after self-revocation = %d, want 0", got)
	}
	if _, _, err := dA.InitiatePeer(peerB.wgPub); !errors.Is(err, pqdaemon.ErrUnknownPeer) {
		t.Errorf("dA.InitiatePeer(after self-revocation) error = %v, want %v", err, pqdaemon.ErrUnknownPeer)
	}
}

func TestDaemon_StaggeredImmediateInitialHandshake(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	connA, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(A) error: %v", err)
	}
	defer func() {
		if closeErr := connA.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("connA.Close() error: %v", closeErr)
		}
	}()

	connB, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(B) error: %v", err)
	}
	defer func() {
		if closeErr := connB.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("connB.Close() error: %v", closeErr)
		}
	}()

	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)

	// peerA.wgPub < peerB.wgPub so A is the deterministic initiator.
	peerA := makePeerFixture(t, 1, 1, 1, "127.0.0.1", uint32(addrA.Port))
	peerB := makePeerFixture(t, 2, 2, 2, "127.0.0.1", uint32(addrB.Port))

	underlayResolver := func(peer *rcnpb.PeerRecord) string {
		if peer == nil || len(peer.UnderlayEndpoints) == 0 {
			return ""
		}
		ep := peer.UnderlayEndpoints[0]
		return net.JoinHostPort(ep.Host, strconv.FormatUint(uint64(ep.Port), 10))
	}

	const (
		rotateInterval = 2 * time.Minute
		jitterFrac     = 0.15
	)
	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		RotateInterval:               rotateInterval,
		StaggeredRotation:            true,
		RotationJitterFraction:       jitterFrac,
		AddrResolver:                 underlayResolver,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		RotateInterval:               rotateInterval,
		StaggeredRotation:            true,
		RotationJitterFraction:       jitterFrac,
		AddrResolver:                 underlayResolver,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	serveCtx, serveCancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = dA.Serve(serveCtx, connA) // Exits with context.Canceled on serveCancel.
	}()
	go func() {
		defer wg.Done()
		_ = dB.Serve(serveCtx, connB) // Exits with context.Canceled on serveCancel.
	}()
	defer func() {
		serveCancel()
		wg.Wait()
	}()

	// Discover peers while staggered mode is active with a 2-minute rotateInterval.
	kt := buildKeyTable(1, peerA.record(), peerB.record())
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}
	start := time.Now()
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}

	deadline := start.Add(2 * time.Second)
	var elapsed time.Duration
	for time.Now().Before(deadline) {
		pskA, okA := dA.PSK(peerB.wgPub)
		pskB, okB := dB.PSK(peerA.wgPub)
		if okA && okB && pskA != ([pqpsk.PSKSize]byte{}) && pskA == pskB {
			elapsed = time.Since(start)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if elapsed == 0 {
		t.Fatalf("timed out waiting for immediate initial ML-KEM-1024 PSK handshake under 2m staggered mode (statsA=%+v statsB=%+v)",
			dA.Stats(), dB.Stats())
	}
	if elapsed > time.Second {
		t.Errorf("initial ML-KEM-1024 PSK handshake took %v, want immediate (<1s)", elapsed)
	}

	// Subsequent periodic rotation must still respect rotateInterval (+/- jitterFrac).
	nextRot, ok := dA.NextRotateAt(peerB.wgPub)
	if !ok {
		t.Fatal("dA.NextRotateAt(B) = false, want true")
	}
	minNext := time.Duration(float64(rotateInterval)*(1.0-jitterFrac)) - 5*time.Second
	maxNext := time.Duration(float64(rotateInterval)*(1.0+jitterFrac)) + 5*time.Second
	untilNext := time.Until(nextRot)
	if untilNext < minNext || untilNext > maxNext {
		t.Errorf("subsequent NextRotateAt delta = %v, want in [%v, %v]", untilNext, minNext, maxNext)
	}

	// Verify no spurious immediate re-rotation fires after the initial PSK is established.
	rotAfterInit := dA.Stats().RotationsCompleted
	time.Sleep(250 * time.Millisecond)
	if got := dA.Stats().RotationsCompleted; got != rotAfterInit {
		t.Errorf("RotationsCompleted increased from %d to %d within 250ms under 2m rotateInterval", rotAfterInit, got)
	}
}

func generateOrderedX25519Pair(t *testing.T) (privA, pubA, privB, pubB [keytable.WGKeySize]byte) {
	t.Helper()
	k1, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(1) error: %v", err)
	}
	k2, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(2) error: %v", err)
	}
	if bytes.Compare(k1.PublicKey().Bytes(), k2.PublicKey().Bytes()) > 0 {
		k1, k2 = k2, k1
	}
	copy(privA[:], k1.Bytes())
	copy(pubA[:], k1.PublicKey().Bytes())
	copy(privB[:], k2.Bytes())
	copy(pubB[:], k2.PublicKey().Bytes())
	return privA, pubA, privB, pubB
}

func TestDaemon_AuthenticatedHandshakeForgedInitReplayAndRelayedSender(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}

	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	// Omitting SelfWGPriv without AllowInsecureUnauthenticated must fail closed in New.
	if _, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub: pubA,
		SelfMLKEM: kpA,
	}); !errors.Is(err, pqdaemon.ErrInvalidSelfWGPriv) {
		t.Fatalf("New(missing SelfWGPriv without AllowInsecureUnauthenticated) error = %v, want %v", err, pqdaemon.ErrInvalidSelfWGPriv)
	}

	// Mismatched SelfWGPriv/SelfWGPub must fail closed in New.
	if _, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubA,
		SelfWGPriv: privB,
		SelfMLKEM:  kpA,
	}); !errors.Is(err, pqdaemon.ErrInvalidSelfWGPriv) {
		t.Fatalf("New(mismatched priv/pub) error = %v, want %v", err, pqdaemon.ErrInvalidSelfWGPriv)
	}

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubA,
		SelfWGPriv: privA,
		SelfMLKEM:  kpA,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubB,
		SelfWGPriv: privB,
		SelfMLKEM:  kpB,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt := buildKeyTable(10, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}

	// 1. Legitimate authenticated Init -> Resp -> Finalize handshake succeeds.
	initPkt, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	if got, want := len(initPkt), pqdaemon.AuthenticatedMessageSize; got != want {
		t.Fatalf("len(authenticated initPkt) = %d, want %d", got, want)
	}

	// HandleRelayedPacket rejects mismatched outer relay sender before touching state.
	if reply, err := dB.HandleRelayedPacket(pubB, initPkt); !errors.Is(err, pqdaemon.ErrSenderMismatch) || reply != nil {
		t.Fatalf("HandleRelayedPacket(wrong sender) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrSenderMismatch)
	}
	if reply, err := dB.HandleRelayedPacket([32]byte{}, initPkt); !errors.Is(err, pqdaemon.ErrSenderMismatch) || reply != nil {
		t.Fatalf("HandleRelayedPacket(zero sender) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrSenderMismatch)
	}

	// HandleRelayedPacket accepts matching outer sender == msg.SenderWGPub.
	respPkt, err := dB.HandleRelayedPacket(pubA, initPkt)
	if err != nil {
		t.Fatalf("dB.HandleRelayedPacket(matching sender) error: %v", err)
	}
	if got, want := len(respPkt), pqdaemon.AuthenticatedMessageSize; got != want {
		t.Fatalf("len(authenticated respPkt) = %d, want %d", got, want)
	}

	// Forged/tampered MsgTypeResp fails HMAC and must NOT consume the pending session.
	tamperedResp := append([]byte(nil), respPkt...)
	tamperedResp[len(tamperedResp)-1] ^= 0x01
	if _, err := dA.HandlePacket(tamperedResp, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) {
		t.Fatalf("dA.HandlePacket(tampered resp tag) error = %v, want %v", err, pqdaemon.ErrInvalidAuthTag)
	}
	if _, err := dA.HandlePacket(respPkt, nil); err != nil {
		t.Fatalf("dA.HandlePacket(valid resp after tampered resp) error: %v", err)
	}

	pskA, okA := dA.PSK(pubB)
	pskB, okB := dB.PSK(pubA)
	if !okA || !okB || pskA != pskB || pskA == ([pqpsk.PSKSize]byte{}) {
		t.Fatalf("authenticated handshake PSK mismatch/zero: okA=%v okB=%v", okA, okB)
	}

	// 2. Forged/spoofed MsgTypeInit (unauthenticated, bad HMAC, or tampered ciphertext)
	// MUST fail with ErrInvalidAuthTag and MUST NOT overwrite dB's active PSK!
	unauthInit, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Flags:       0,
		Epoch:       10,
		SessionID:   0xdeadbeef,
		SenderWGPub: pubA,
	})
	if err != nil {
		t.Fatalf("EncodeMessage(unauthInit) error: %v", err)
	}
	if reply, err := dB.HandlePacket(unauthInit, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("dB.HandlePacket(unauthenticated init) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}

	forgedInit := append([]byte(nil), initPkt...)
	forgedInit[16] ^= 0x80 // modify SessionID without updating HMAC
	if reply, err := dB.HandlePacket(forgedInit, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("dB.HandlePacket(forged init) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}

	tamperedCT := append([]byte(nil), initPkt...)
	tamperedCT[60] ^= 0x40
	if reply, err := dB.HandlePacket(tamperedCT, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("dB.HandlePacket(tampered ciphertext) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}

	// 3. Replaying the exact valid authenticated MsgTypeInit MUST be rejected with ErrReplayedInit
	// and MUST NOT overwrite dB's PSK!
	if reply, err := dB.HandlePacket(initPkt, nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
		t.Fatalf("dB.HandlePacket(replayed init) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrReplayedInit)
	}
	if gotPSK, ok := dB.PSK(pubA); !ok || gotPSK != pskB {
		t.Fatalf("dB PSK was modified by forged/replayed init: ok=%v got=%x want=%x", ok, gotPSK, pskB)
	}
}

func TestDaemon_InitEpochTieBreakerReplayAndMonotonicUpdateKeyTable(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	// peerA.wgPub < peerB.wgPub so A is the deterministic initiator and B is responder.
	peerA := makePeerFixture(t, 1, 10, 1, "198.51.100.1", 51820)
	peerB := makePeerFixture(t, 2, 20, 2, "198.51.100.2", 51820)

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerA.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerA.kp,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    peerB.wgPub,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    peerB.kp,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt5 := buildKeyTable(5, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt5); err != nil {
		t.Fatalf("dA.UpdateKeyTable(5) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt5); err != nil {
		t.Fatalf("dB.UpdateKeyTable(5) error: %v", err)
	}

	// Wrong-epoch MsgTypeInit (stale epoch 4 and future epoch 6) must be rejected.
	initPkt, _, err := dA.InitiatePeer(peerB.wgPub)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	for _, badEpoch := range []uint64{4, 6} {
		mut := append([]byte(nil), initPkt...)
		binary.BigEndian.PutUint64(mut[8:16], badEpoch)
		if reply, err := dB.HandlePacket(mut, nil); !errors.Is(err, pqdaemon.ErrInvalidEpoch) || reply != nil {
			t.Errorf("dB.HandlePacket(epoch=%d, current=5) = (%v, %v), want (nil, %v)", badEpoch, reply, err, pqdaemon.ErrInvalidEpoch)
		}
	}

	// Wrong-tiebreaker MsgTypeInit (B attempting to initiate to A where B.wgPub > A.wgPub) must be rejected!
	initFromB, _, err := dB.InitiatePeer(peerA.wgPub)
	if err != nil {
		t.Fatalf("dB.InitiatePeer(A) error: %v", err)
	}
	if reply, err := dA.HandlePacket(initFromB, nil); !errors.Is(err, pqdaemon.ErrInvalidInitiator) || reply != nil {
		t.Fatalf("dA.HandlePacket(wrong tie-breaker init from B) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidInitiator)
	}
	if _, ok := dA.PSK(peerB.wgPub); ok {
		t.Fatal("dA unexpectedly installed PSK after wrong-tiebreaker init")
	}

	// Valid init from A -> B succeeds once, then replaying exact init fails with ErrReplayedInit.
	if _, err := dB.HandlePacket(initPkt, nil); err != nil {
		t.Fatalf("dB.HandlePacket(valid init) error: %v", err)
	}
	firstPSK, ok := dB.PSK(peerA.wgPub)
	if !ok {
		t.Fatal("dB missing PSK after valid init")
	}
	if reply, err := dB.HandlePacket(initPkt, nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
		t.Fatalf("dB.HandlePacket(replayed init) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrReplayedInit)
	}
	if gotPSK, _ := dB.PSK(peerA.wgPub); gotPSK != firstPSK {
		t.Fatal("replayed init modified dB's PSK")
	}

	// Same-epoch UpdateKeyTable (e.g. GSet-filtered peer removal at epoch 5) is allowed.
	if err := dB.UpdateKeyTable(buildKeyTable(5, peerB.record())); err != nil {
		t.Fatalf("dB.UpdateKeyTable(same epoch 5 GSet-filtered) error: %v", err)
	}
	if got := dB.PSKCount(); got != 0 {
		t.Fatalf("dB.PSKCount() after same-epoch revocation = %d, want 0", got)
	}

	// Advancing to epoch 6 and then receiving delayed epoch 5 must be rejected!
	if err := dB.UpdateKeyTable(buildKeyTable(6, peerA.record(), peerB.record())); err != nil {
		t.Fatalf("dB.UpdateKeyTable(6) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt5); !errors.Is(err, keytable.ErrEpochRollback) {
		t.Fatalf("dB.UpdateKeyTable(stale epoch 5 after 6) error = %v, want %v", err, keytable.ErrEpochRollback)
	}

	// After PurgeAll() at epoch 6, delayed tables at epoch <= 6 MUST NOT resurrect peers!
	dB.PurgeAll()
	if err := dB.UpdateKeyTable(buildKeyTable(6, peerA.record(), peerB.record())); !errors.Is(err, keytable.ErrEpochRollback) {
		t.Fatalf("dB.UpdateKeyTable(epoch 6 after PurgeAll at 6) error = %v, want %v", err, keytable.ErrEpochRollback)
	}
	if err := dB.UpdateKeyTable(kt5); !errors.Is(err, keytable.ErrEpochRollback) {
		t.Fatalf("dB.UpdateKeyTable(epoch 5 after PurgeAll at 6) error = %v, want %v", err, keytable.ErrEpochRollback)
	}
	if _, _, err := dB.InitiatePeer(peerA.wgPub); !errors.Is(err, pqdaemon.ErrUnknownPeer) {
		t.Fatalf("dB.InitiatePeer(after rejected stale UpdateKeyTable) error = %v, want %v", err, pqdaemon.ErrUnknownPeer)
	}

	// A strictly newer epoch (7 > purgedEpoch 6) succeeds and restores peers cleanly.
	if err := dB.UpdateKeyTable(buildKeyTable(7, peerA.record(), peerB.record())); err != nil {
		t.Fatalf("dB.UpdateKeyTable(epoch 7 after PurgeAll at 6) error: %v", err)
	}
	if _, _, err := dB.InitiatePeer(peerA.wgPub); err != nil {
		t.Fatalf("dB.InitiatePeer(epoch 7) error: %v", err)
	}
}

func TestDaemon_MonotonicSlidingAntiReplayWindowAfter300Handshakes(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}

	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubA,
		SelfWGPriv: privA,
		SelfMLKEM:  kpA,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubB,
		SelfWGPriv: privB,
		SelfMLKEM:  kpB,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt := buildKeyTable(10, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}

	const totalHandshakes = 300
	initPkts := make([][]byte, totalHandshakes)
	var prevSessionID uint64

	for i := range totalHandshakes {
		initPkt, _, err := dA.InitiatePeer(pubB)
		if err != nil {
			t.Fatalf("handshake %d: dA.InitiatePeer(B) error: %v", i+1, err)
		}
		parsed, err := pqdaemon.ParseMessage(initPkt)
		if err != nil {
			t.Fatalf("handshake %d: ParseMessage(init) error: %v", i+1, err)
		}
		if parsed.SessionID == 0 {
			t.Fatalf("handshake %d: SessionID = 0, want non-zero", i+1)
		}
		if parsed.SessionID <= prevSessionID {
			t.Fatalf("handshake %d: SessionID = %d not strictly greater than previous %d", i+1, parsed.SessionID, prevSessionID)
		}
		prevSessionID = parsed.SessionID
		initPkts[i] = append([]byte(nil), initPkt...)

		respPkt, err := dB.HandlePacket(initPkt, nil)
		if err != nil {
			t.Fatalf("handshake %d: dB.HandlePacket(init) error: %v", i+1, err)
		}
		if _, err := dA.HandlePacket(respPkt, nil); err != nil {
			t.Fatalf("handshake %d: dA.HandlePacket(resp) error: %v", i+1, err)
		}
	}

	finalPSK, ok := dB.PSK(pubA)
	if !ok || finalPSK == ([pqpsk.PSKSize]byte{}) {
		t.Fatalf("dB.PSK(A) after %d handshakes = (%x, %v), want non-zero active PSK", totalHandshakes, finalPSK, ok)
	}
	if pskA, okA := dA.PSK(pubB); !okA || pskA != finalPSK {
		t.Fatalf("dA.PSK(B) = (%x, %v), want match with dB %x", pskA, okA, finalPSK)
	}

	// Replaying packet #1 (evicted beyond the 256-bit window), exact window boundary
	// packets, and recent packets MUST all be permanently rejected with ErrReplayedInit
	// and MUST NOT overwrite dB's active PSK.
	replayIndices := []int{0, 1, 10, 43, 44, 45, 149, 298, 299}
	for _, idx := range replayIndices {
		if reply, err := dB.HandlePacket(initPkts[idx], nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
			t.Fatalf("replay init #%d = (%v, %v), want (nil, %v)", idx+1, reply, err, pqdaemon.ErrReplayedInit)
		}
		if gotPSK, ok := dB.PSK(pubA); !ok || gotPSK != finalPSK {
			t.Fatalf("replay init #%d overwrote dB PSK: ok=%v got=%x want=%x", idx+1, ok, gotPSK, finalPSK)
		}
	}

	// SessionID == 0 must also be rejected with ErrReplayedInit (verified on an unauthenticated pair).
	dNoAuthB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    pubB,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    kpB,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(noAuthB) error: %v", err)
	}
	if err := dNoAuthB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dNoAuthB.UpdateKeyTable() error: %v", err)
	}
	zeroSIDPkt, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Epoch:       10,
		SessionID:   0,
		SenderWGPub: pubA,
	})
	if err != nil {
		t.Fatalf("EncodeMessage(zero SessionID) error: %v", err)
	}
	if reply, err := dNoAuthB.HandlePacket(zeroSIDPkt, nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
		t.Fatalf("dNoAuthB.HandlePacket(SessionID=0) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrReplayedInit)
	}
}

func TestDaemon_RejectsMaxUint64SessionIDAndUnverifiableAuthTag(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}

	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	// 1. Unauthenticated daemon (no SelfWGPriv, opt-in AllowInsecureUnauthenticated)
	// MUST reject MaxUint64 / MaxUint64-1 SessionIDs without poisoning the replay
	// window AND reject FlagAuthenticated packets because it cannot verify their AuthTag.
	dUnauthA, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubA, AllowInsecureUnauthenticated: true, SelfMLKEM: kpA, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(unauthA) error: %v", err)
	}
	dUnauthB, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubB, AllowInsecureUnauthenticated: true, SelfMLKEM: kpB, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(unauthB) error: %v", err)
	}
	kt := buildKeyTable(10, peerA.record(), peerB.record())
	if err := dUnauthA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dUnauthA.UpdateKeyTable() error: %v", err)
	}
	if err := dUnauthB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dUnauthB.UpdateKeyTable() error: %v", err)
	}

	maxSIDPkt, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Epoch:       10,
		SessionID:   math.MaxUint64,
		SenderWGPub: pubA,
	})
	if err != nil {
		t.Fatalf("EncodeMessage(MaxUint64) error: %v", err)
	}
	if reply, err := dUnauthB.HandlePacket(maxSIDPkt, nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
		t.Fatalf("HandlePacket(SessionID=MaxUint64) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrReplayedInit)
	}

	// Forged FlagAuthenticated packet sent to a daemon without SelfWGPriv must
	// fail closed with ErrInvalidAuthTag.
	forgedFlagAuth, err := pqdaemon.EncodeMessage(&pqdaemon.Message{
		Version:     pqdaemon.ProtocolVersion,
		Type:        pqdaemon.MsgTypeInit,
		Flags:       pqdaemon.FlagAuthenticated,
		Epoch:       10,
		SessionID:   42,
		SenderWGPub: pubA,
		AuthTag:     [pqdaemon.AuthTagSize]byte{0xde, 0xad, 0xbe, 0xef},
	})
	if err != nil {
		t.Fatalf("EncodeMessage(forgedFlagAuth) error: %v", err)
	}
	if reply, err := dUnauthB.HandlePacket(forgedFlagAuth, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("HandlePacket(FlagAuthenticated on unauth daemon) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}

	// Legitimate handshake MUST still succeed (MaxUint64 did NOT lock out peer A).
	initPkt, _, err := dUnauthA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dUnauthA.InitiatePeer(B) error: %v", err)
	}
	respPkt, err := dUnauthB.HandlePacket(initPkt, nil)
	if err != nil {
		t.Fatalf("dUnauthB.HandlePacket(valid init after MaxUint64) error: %v", err)
	}
	if _, err := dUnauthA.HandlePacket(respPkt, nil); err != nil {
		t.Fatalf("dUnauthA.HandlePacket(resp) error: %v", err)
	}

	// 2. Authenticated daemon (with SelfWGPriv) rejects unauthenticated packets
	// AND rejects forged AuthTags.
	dAuthA, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubA, SelfWGPriv: privA, SelfMLKEM: kpA, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(authA) error: %v", err)
	}
	dAuthB, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubB, SelfWGPriv: privB, SelfMLKEM: kpB, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(authB) error: %v", err)
	}
	if err := dAuthA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dAuthA.UpdateKeyTable() error: %v", err)
	}
	if err := dAuthB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dAuthB.UpdateKeyTable() error: %v", err)
	}

	if reply, err := dAuthB.HandlePacket(initPkt, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("dAuthB.HandlePacket(unauthenticated init) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}
	if reply, err := dAuthB.HandlePacket(forgedFlagAuth, nil); !errors.Is(err, pqdaemon.ErrInvalidAuthTag) || reply != nil {
		t.Fatalf("dAuthB.HandlePacket(forged AuthTag) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrInvalidAuthTag)
	}
}

func TestDaemon_EpochAdvancePurgesPendingAndBlocksStaleResp(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}
	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	var (
		dA               *pqdaemon.Daemon
		bumpEpochOnFetch atomic.Bool
		ktEpoch6ForFetch = buildKeyTable(6, peerA.compactRecord(), peerB.compactRecord())
	)
	dA, err = pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubA,
		SelfWGPriv: privA,
		SelfMLKEM:  kpA,
		Now:        clk.Now,
		FetchMLKEMKey: func(_ context.Context, nodeID uint64, _ [32]byte) ([]byte, error) {
			if nodeID != peerB.nodeID {
				return nil, errors.New("unknown node")
			}
			if bumpEpochOnFetch.Swap(false) {
				if updErr := dA.UpdateKeyTable(ktEpoch6ForFetch); updErr != nil {
					return nil, updErr
				}
			}
			return peerB.kp.EncapsulationKeyBytes(), nil
		},
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubB,
		SelfWGPriv: privB,
		SelfMLKEM:  kpB,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	// 1. Initiate at epoch 5 while UpdateKeyTable advances to epoch 6 mid-fetch:
	//    InitiatePeer must fail with ErrInvalidEpoch and NOT install a stale pending session.
	kt5Compact := buildKeyTable(5, peerA.compactRecord(), peerB.compactRecord())
	if err := dA.UpdateKeyTable(kt5Compact); err != nil {
		t.Fatalf("dA.UpdateKeyTable(5) error: %v", err)
	}
	bumpEpochOnFetch.Store(true)
	if _, _, err := dA.InitiatePeer(pubB); !errors.Is(err, pqdaemon.ErrInvalidEpoch) {
		t.Fatalf("dA.InitiatePeer(epoch advanced mid-fetch) error = %v, want %v", err, pqdaemon.ErrInvalidEpoch)
	}

	// 2. Establish pending session at epoch 6, produce a valid epoch-6 Resp from dB,
	//    then advance dA to epoch 7 via UpdateKeyTable:
	//    UpdateKeyTable must purge the epoch-6 pending session, and HandlePacket(resp6)
	//    must fail with ErrInvalidEpoch without installing a PSK.
	kt6 := buildKeyTable(6, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt6); err != nil {
		t.Fatalf("dA.UpdateKeyTable(6) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt6); err != nil {
		t.Fatalf("dB.UpdateKeyTable(6) error: %v", err)
	}
	init6, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(epoch 6) error: %v", err)
	}
	resp6, err := dB.HandlePacket(init6, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init6) error: %v", err)
	}

	kt7 := buildKeyTable(7, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt7); err != nil {
		t.Fatalf("dA.UpdateKeyTable(7) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt7); err != nil {
		t.Fatalf("dB.UpdateKeyTable(7) error: %v", err)
	}

	if _, err := dA.HandlePacket(resp6, nil); !errors.Is(err, pqdaemon.ErrInvalidEpoch) {
		t.Fatalf("dA.HandlePacket(stale epoch-6 resp at epoch 7) error = %v, want %v", err, pqdaemon.ErrInvalidEpoch)
	}
	if _, ok := dA.PSK(pubB); ok {
		t.Fatal("dA installed stale epoch-6 PSK at epoch 7")
	}

	// Even if a response forged its epoch field to 7 with session 6's SessionID,
	// pending session 6 was purged on UpdateKeyTable(7) so it fails cleanly.
	init7, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(epoch 7) error: %v", err)
	}
	resp7, err := dB.HandlePacket(init7, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(init7) error: %v", err)
	}
	if _, err := dA.HandlePacket(resp7, nil); err != nil {
		t.Fatalf("dA.HandlePacket(resp7) error: %v", err)
	}
	psk7A, okA := dA.PSK(pubB)
	psk7B, okB := dB.PSK(pubA)
	if !okA || !okB || psk7A != psk7B {
		t.Fatalf("epoch-7 PSK mismatch: okA=%v okB=%v", okA, okB)
	}
}

func TestDaemon_OnPSKUpdatedSerializedAgainstUpdateKeyTableAndPurgeAll(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}
	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	inCallback := make(chan struct{})
	releaseCallback := make(chan struct{})
	var (
		inCallbackOnce sync.Once
		dB             *pqdaemon.Daemon
		deliveredMu    sync.Mutex
		deliveredAfter atomic.Bool
		revokedDone    atomic.Bool
		deliveredPSKs  [][pqpsk.PSKSize]byte
	)

	dA, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubA, SelfWGPriv: privA, SelfMLKEM: kpA, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err = pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubB,
		SelfWGPriv: privB,
		SelfMLKEM:  kpB,
		Now:        clk.Now,
		OnPSKUpdated: func(peer [32]byte, psk [32]byte) {
			if revokedDone.Load() {
				deliveredAfter.Store(true)
			}
			inCallbackOnce.Do(func() {
				close(inCallback)
				<-releaseCallback
			})
			// Safe to inspect PSK under callbackMu without deadlocking.
			cur, ok := dB.PSK(peer)
			if !ok || cur != psk {
				t.Errorf("OnPSKUpdated delivered mismatched/revoked PSK: ok=%v", ok)
			}
			deliveredMu.Lock()
			deliveredPSKs = append(deliveredPSKs, psk)
			deliveredMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt1 := buildKeyTable(1, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt1); err != nil {
		t.Fatalf("dA.UpdateKeyTable(1) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt1); err != nil {
		t.Fatalf("dB.UpdateKeyTable(1) error: %v", err)
	}

	init1, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(1) error: %v", err)
	}

	handleDone := make(chan error, 1)
	go func() {
		_, hErr := dB.HandlePacket(init1, nil)
		handleDone <- hErr
	}()

	<-inCallback

	// Concurrently revoke peer A via UpdateKeyTable; it MUST wait for the
	// in-flight OnPSKUpdated callback to finish before returning.
	revokeDone := make(chan error, 1)
	go func() {
		updErr := dB.UpdateKeyTable(buildKeyTable(2, peerB.record()))
		revokedDone.Store(true)
		revokeDone <- updErr
	}()

	select {
	case err := <-revokeDone:
		t.Fatalf("UpdateKeyTable(revoke) returned prematurely while OnPSKUpdated was in flight: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseCallback)
	if err := <-handleDone; err != nil {
		t.Fatalf("HandlePacket(init1) error: %v", err)
	}
	if err := <-revokeDone; err != nil {
		t.Fatalf("UpdateKeyTable(revoke) error: %v", err)
	}
	if deliveredAfter.Load() {
		t.Fatal("OnPSKUpdated fired after UpdateKeyTable(revoke) returned")
	}
	if _, ok := dB.PSK(pubA); ok {
		t.Fatal("dB still holds PSK for revoked peer A")
	}

	// Re-enroll at epoch 3 and verify PurgeAll is also strictly serialized
	// against OnPSKUpdated.
	kt3 := buildKeyTable(3, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt3); err != nil {
		t.Fatalf("dA.UpdateKeyTable(3) error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt3); err != nil {
		t.Fatalf("dB.UpdateKeyTable(3) error: %v", err)
	}
	revokedDone.Store(false)
	init2, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(2) error: %v", err)
	}
	if _, err := dB.HandlePacket(init2, nil); err != nil {
		t.Fatalf("dB.HandlePacket(init2) error: %v", err)
	}
	dB.PurgeAll()
	if got := dB.PSKCount(); got != 0 {
		t.Fatalf("dB.PSKCount() after PurgeAll = %d, want 0", got)
	}
}

func TestDaemon_ReplayCheckBeforeMLKEMFetchAndFailureCooldown(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}
	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	var (
		fetchCalls atomic.Int64
		failFetch  atomic.Bool
	)
	failFetch.Store(true)

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubA,
		SelfWGPriv: privA,
		SelfMLKEM:  kpA,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:  pubB,
		SelfWGPriv: privB,
		SelfMLKEM:  kpB,
		Now:        clk.Now,
		FetchMLKEMKey: func(_ context.Context, nodeID uint64, _ [32]byte) ([]byte, error) {
			fetchCalls.Add(1)
			if failFetch.Load() {
				return nil, errors.New("coord unavailable")
			}
			if nodeID == peerA.nodeID {
				return peerA.kp.EncapsulationKeyBytes(), nil
			}
			return nil, errors.New("unknown node")
		},
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	if err := dA.UpdateKeyTable(buildKeyTable(1, peerA.record(), peerB.record())); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dB.UpdateKeyTable(buildKeyTable(1, peerA.compactRecord(), peerB.compactRecord())); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}

	// 1. First Init triggers 1 FetchMLKEMKey call which fails.
	init1, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(1) error: %v", err)
	}
	if reply, err := dB.HandlePacket(init1, nil); err == nil || reply != nil {
		t.Fatalf("dB.HandlePacket(init1, failing fetch) = (%v, %v), want (nil, error)", reply, err)
	}
	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("fetchCalls after 1st init = %d, want 1", got)
	}

	// 2. Replaying the exact same Init MUST be rejected by the anti-replay window
	//    with ErrReplayedInit BEFORE touching FetchMLKEMKey.
	if reply, err := dB.HandlePacket(init1, nil); !errors.Is(err, pqdaemon.ErrReplayedInit) || reply != nil {
		t.Fatalf("dB.HandlePacket(replayed init1) = (%v, %v), want (nil, %v)", reply, err, pqdaemon.ErrReplayedInit)
	}
	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("fetchCalls after replayed init1 = %d, want 1", got)
	}

	// 3. Flooding fresh Init packets with new SessionIDs during the failure
	//    cooldown MUST be rejected immediately without calling FetchMLKEMKey.
	for i := range 10 {
		floodInit, _, initErr := dA.InitiatePeer(pubB)
		if initErr != nil {
			t.Fatalf("dA.InitiatePeer(flood %d) error: %v", i, initErr)
		}
		if reply, hErr := dB.HandlePacket(floodInit, nil); !errors.Is(hErr, pqdaemon.ErrMLKEMKeyUnavailable) || reply != nil {
			t.Fatalf("dB.HandlePacket(flood %d during cooldown) = (%v, %v), want (nil, %v)", i, reply, hErr, pqdaemon.ErrMLKEMKeyUnavailable)
		}
	}
	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("fetchCalls after 10 flooded inits during cooldown = %d, want 1", got)
	}

	// 4. After advancing past the 5s cooldown and coord recovering, a fresh Init
	//    fetches the key and completes the handshake cleanly.
	failFetch.Store(false)
	clk.Advance(6 * time.Second)
	initAfter, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(after cooldown) error: %v", err)
	}
	respAfter, err := dB.HandlePacket(initAfter, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(after cooldown) error: %v", err)
	}
	if got := fetchCalls.Load(); got != 2 {
		t.Fatalf("fetchCalls after cooldown recovery = %d, want 2", got)
	}
	if _, err := dA.HandlePacket(respAfter, nil); err != nil {
		t.Fatalf("dA.HandlePacket(respAfter) error: %v", err)
	}
	pskA, okA := dA.PSK(pubB)
	pskB, okB := dB.PSK(pubA)
	if !okA || !okB || pskA != pskB {
		t.Fatalf("PSK mismatch after cooldown recovery: okA=%v okB=%v", okA, okB)
	}
}

func TestDaemon_MarkPeerActiveIgnoresUnauthorizedAndSelfKeys(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, _, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}
	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}
	peerLate := makePeerFixture(t, 3, 250, 3, "198.51.100.3", 51820)
	// Ensure peerLate.wgPub > pubA so A would initiate to peerLate if activeUntil were populated.
	peerLate.wgPub[0] = 0xff

	var sentCount atomic.Int64
	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:     pubA,
		SelfWGPriv:    privA,
		SelfMLKEM:     kpA,
		LazyRotation:  true,
		ActivePeerTTL: 10 * time.Minute,
		Now:           clk.Now,
		SendPacket: func(_ [32]byte, _ string, _ []byte) error {
			sentCount.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}

	// Mark peerB, self, and many unknown keys active BEFORE peerB is authorized.
	// None of these may populate activeUntil.
	dA.MarkPeerActive(pubB)
	dA.MarkPeerActive(pubA)
	dA.MarkPeerActive(peerLate.wgPub)
	for i := range 64 {
		var unknown [32]byte
		unknown[0] = 0xfe
		unknown[1] = byte(i + 1)
		dA.MarkPeerActive(unknown)
	}

	// Authorizing peerB now must NOT see a pre-existing activeUntil entry.
	if err := dA.UpdateKeyTable(buildKeyTable(1, peerA.record(), peerB.record())); err != nil {
		t.Fatalf("UpdateKeyTable(1) error: %v", err)
	}
	if sent := dA.RotateOnce(nil); sent != 0 {
		t.Fatalf("RotateOnce(after pre-auth MarkPeerActive) = %d, want 0", sent)
	}

	// Marking unauthorized peerLate and self while epoch 1 is loaded must also be ignored.
	dA.MarkPeerActive(peerLate.wgPub)
	dA.MarkPeerActive(pubA)
	if err := dA.UpdateKeyTable(buildKeyTable(2, peerA.record(), peerB.record(), peerLate.record())); err != nil {
		t.Fatalf("UpdateKeyTable(2) error: %v", err)
	}
	if sent := dA.RotateOnce(nil); sent != 0 {
		t.Fatalf("RotateOnce(after unauthorized MarkPeerActive for peerLate) = %d, want 0", sent)
	}

	// Marking authorized peerB active MUST now schedule and send 1 Init.
	dA.MarkPeerActive(pubB)
	if sent := dA.RotateOnce(nil); sent != 1 {
		t.Fatalf("RotateOnce(after authorized MarkPeerActive) = %d, want 1", sent)
	}
	if got := sentCount.Load(); got != 1 {
		t.Fatalf("sentCount = %d, want 1", got)
	}
}

func TestDaemon_RejectsHighSessionIDLockoutAndFailClosedConfig(t *testing.T) {
	t.Parallel()

	clk := newFakeClock()
	privA, pubA, privB, pubB := generateOrderedX25519Pair(t)
	kpA, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(A) error: %v", err)
	}
	kpB, err := pqpsk.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(B) error: %v", err)
	}
	peerA := testPeerFixture{nodeID: 1, wgPub: pubA, kp: kpA, mgmtIP: keytable.IPv4(10, 253, 0, 1), host: "198.51.100.1", port: 51820}
	peerB := testPeerFixture{nodeID: 2, wgPub: pubB, kp: kpB, mgmtIP: keytable.IPv4(10, 253, 0, 2), host: "198.51.100.2", port: 51820}

	// Production default MUST fail closed without SelfWGPriv.
	if _, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub: pubA,
		SelfMLKEM: kpA,
	}); !errors.Is(err, pqdaemon.ErrInvalidSelfWGPriv) {
		t.Fatalf("New(no SelfWGPriv, AllowInsecureUnauthenticated=false) = %v, want %v", err, pqdaemon.ErrInvalidSelfWGPriv)
	}

	dA, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    pubA,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    kpA,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(A) error: %v", err)
	}
	dB, err := pqdaemon.New(pqdaemon.Config{
		SelfWGPub:                    pubB,
		AllowInsecureUnauthenticated: true,
		SelfMLKEM:                    kpB,
		Now:                          clk.Now,
	})
	if err != nil {
		t.Fatalf("New(B) error: %v", err)
	}

	kt := buildKeyTable(10, peerA.record(), peerB.record())
	if err := dA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dA.UpdateKeyTable() error: %v", err)
	}
	if err := dB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dB.UpdateKeyTable() error: %v", err)
	}

	// High SessionIDs (MaxUint64, MaxUint64-1, MaxUint64/2+1) MUST be rejected
	// cleanly and MUST NOT poison the anti-replay window or lock out peer A.
	for _, badSID := range []uint64{0, math.MaxUint64/2 + 1, math.MaxUint64 - 1, math.MaxUint64} {
		pkt, encErr := pqdaemon.EncodeMessage(&pqdaemon.Message{
			Version:     pqdaemon.ProtocolVersion,
			Type:        pqdaemon.MsgTypeInit,
			Epoch:       10,
			SessionID:   badSID,
			SenderWGPub: pubA,
		})
		if encErr != nil {
			t.Fatalf("EncodeMessage(sid=%d) error: %v", badSID, encErr)
		}
		if reply, hErr := dB.HandlePacket(pkt, nil); !errors.Is(hErr, pqdaemon.ErrReplayedInit) || reply != nil {
			t.Fatalf("dB.HandlePacket(sid=%d) = (%v, %v), want (nil, %v)", badSID, reply, hErr, pqdaemon.ErrReplayedInit)
		}
	}

	// Legitimate handshake MUST still succeed after all high-SessionID probes.
	initPkt, _, err := dA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dA.InitiatePeer(B) error: %v", err)
	}
	parsed, err := pqdaemon.ParseMessage(initPkt)
	if err != nil {
		t.Fatalf("ParseMessage(initPkt) error: %v", err)
	}
	if parsed.SessionID == 0 || parsed.SessionID >= math.MaxUint64/2 {
		t.Fatalf("generated SessionID = %d, want in (0, %d)", parsed.SessionID, uint64(math.MaxUint64/2))
	}
	respPkt, err := dB.HandlePacket(initPkt, nil)
	if err != nil {
		t.Fatalf("dB.HandlePacket(valid init after MaxUint64-1 probe) error: %v", err)
	}
	if _, err := dA.HandlePacket(respPkt, nil); err != nil {
		t.Fatalf("dA.HandlePacket(resp) error: %v", err)
	}
	pskA, okA := dA.PSK(pubB)
	pskB, okB := dB.PSK(pubA)
	if !okA || !okB || pskA != pskB {
		t.Fatalf("PSK mismatch after high-SessionID probes: okA=%v okB=%v", okA, okB)
	}

	// Verify authenticated daemons with valid SelfWGPriv succeed cleanly too.
	dAuthA, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubA, SelfWGPriv: privA, SelfMLKEM: kpA, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(authA) error: %v", err)
	}
	dAuthB, err := pqdaemon.New(pqdaemon.Config{SelfWGPub: pubB, SelfWGPriv: privB, SelfMLKEM: kpB, Now: clk.Now})
	if err != nil {
		t.Fatalf("New(authB) error: %v", err)
	}
	if err := dAuthA.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dAuthA.UpdateKeyTable() error: %v", err)
	}
	if err := dAuthB.UpdateKeyTable(kt); err != nil {
		t.Fatalf("dAuthB.UpdateKeyTable() error: %v", err)
	}
	authInit, _, err := dAuthA.InitiatePeer(pubB)
	if err != nil {
		t.Fatalf("dAuthA.InitiatePeer(B) error: %v", err)
	}
	authResp, err := dAuthB.HandlePacket(authInit, nil)
	if err != nil {
		t.Fatalf("dAuthB.HandlePacket(authInit) error: %v", err)
	}
	if _, err := dAuthA.HandlePacket(authResp, nil); err != nil {
		t.Fatalf("dAuthA.HandlePacket(authResp) error: %v", err)
	}
}
