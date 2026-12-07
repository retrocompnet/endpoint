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

package wireguard

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"retrocomp.network/endpoint/db"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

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

func testPubKey(seed byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = seed + byte(i*7+1)
	}
	k[31] &= 0x7f
	return k
}

func makePeer(nodeID uint64, key [32]byte, mgmtIP uint32, clientIPs []uint32, underlays []*rcnpb.UnderlayEndpoint, region string) *rcnpb.PeerRecord {
	cips := make([]*rcnpb.Ipv4Address, 0, len(clientIPs))
	for _, ip := range clientIPs {
		cips = append(cips, &rcnpb.Ipv4Address{Address: ip})
	}
	return &rcnpb.PeerRecord{
		NodeId:            nodeID,
		WgPublicKey:       key[:],
		MgmtIp:            &rcnpb.Ipv4Address{Address: mgmtIP},
		ClientIps:         cips,
		UnderlayEndpoints: underlays,
		RelayRegion:       region,
	}
}

func openTestDB(t *testing.T) *db.Database {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(%q) error: %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})
	return database
}

func TestReconcile(t *testing.T) {
	t.Parallel()

	keyA := testPubKey(1)
	keyB := testPubKey(2)
	keyC := testPubKey(3)
	mgmtA := keytable.IPv4(10, 253, 0, 1)
	mgmtB := keytable.IPv4(10, 253, 0, 2)
	mgmtC := keytable.IPv4(10, 253, 0, 3)
	clientB1 := keytable.IPv4(10, 128, 0, 10)
	clientB2 := keytable.IPv4(10, 128, 0, 2)

	kt := &rcnpb.KeyTable{
		Epoch:         1,
		IssuedAtUnix:  1000,
		ExpiresAtUnix: 2000,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			makePeer(10, keyA, mgmtA, nil, []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.1", Port: 51820}}, "us-east"),
			makePeer(20, keyB, mgmtB, []uint32{clientB1, clientB2}, []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51821}}, "us-west"),
			makePeer(30, keyC, mgmtC, nil, []*rcnpb.UnderlayEndpoint{
				{Host: "2001:db8::3", Port: 51820},
			}, "eu-central"),
		},
	}

	got, err := Reconcile(kt, keyA)
	if err != nil {
		t.Fatalf("Reconcile() unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Reconcile() len = %d, want 2 (self excluded)", len(got))
	}

	// Deterministic ordering by NodeID ascending: node 20 before node 30.
	if got[0].NodeID != 20 || got[1].NodeID != 30 {
		t.Fatalf("Reconcile() NodeIDs = [%d, %d], want [20, 30]", got[0].NodeID, got[1].NodeID)
	}
	if got[0].PublicKey != keyB {
		t.Errorf("peer[0].PublicKey mismatch")
	}
	wantAllowedB := []uint32{mgmtB, clientB2, clientB1}
	if !slices.Equal(got[0].AllowedIPs, wantAllowedB) {
		t.Errorf("peer[0].AllowedIPs = %v, want %v", got[0].AllowedIPs, wantAllowedB)
	}
	wantEndpointsB := []string{"198.51.100.2:51821"}
	if !slices.Equal(got[0].Endpoints, wantEndpointsB) {
		t.Errorf("peer[0].Endpoints = %v, want %v", got[0].Endpoints, wantEndpointsB)
	}
	if got[0].RelayRegion != "us-west" {
		t.Errorf("peer[0].RelayRegion = %q, want %q", got[0].RelayRegion, "us-west")
	}
	wantEndpointsC := []string{"[2001:db8::3]:51820"}
	if !slices.Equal(got[1].Endpoints, wantEndpointsC) {
		t.Errorf("peer[1].Endpoints = %v, want %v", got[1].Endpoints, wantEndpointsC)
	}

	// Revoked peer removal: remove node 20 from the table and re-reconcile.
	ktAfterRevoke := &rcnpb.KeyTable{
		Epoch:         2,
		IssuedAtUnix:  1000,
		ExpiresAtUnix: 2000,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			kt.Peers[0], // node 10 (self)
			kt.Peers[2], // node 30
		},
	}
	gotAfterRevoke, err := Reconcile(ktAfterRevoke, keyA)
	if err != nil {
		t.Fatalf("Reconcile(after revoke) unexpected error: %v", err)
	}
	if len(gotAfterRevoke) != 1 || gotAfterRevoke[0].NodeID != 30 {
		t.Fatalf("Reconcile(after revoke) = %+v, want only node 30", gotAfterRevoke)
	}
}

func TestReconcile_InvalidKeyTables(t *testing.T) {
	t.Parallel()

	keyA := testPubKey(1)
	keyB := testPubKey(2)
	mgmtA := keytable.IPv4(10, 253, 0, 1)
	mgmtB := keytable.IPv4(10, 253, 0, 2)

	tests := []struct {
		name    string
		kt      *rcnpb.KeyTable
		wantErr error
	}{
		{
			name:    "nil_key_table",
			kt:      nil,
			wantErr: keytable.ErrNilKeyTable,
		},
		{
			name: "invalid_lease_bounds",
			kt: &rcnpb.KeyTable{
				IssuedAtUnix:  2000,
				ExpiresAtUnix: 1000,
			},
			wantErr: keytable.ErrInvalidLease,
		},
		{
			name: "overlapping_client_ip",
			kt: &rcnpb.KeyTable{
				IssuedAtUnix:  1000,
				ExpiresAtUnix: 2000,
				Peers: []*rcnpb.PeerRecord{
					makePeer(1, keyA, mgmtA, []uint32{keytable.IPv4(10, 128, 0, 1)}, nil, ""),
					makePeer(2, keyB, mgmtB, []uint32{keytable.IPv4(10, 128, 0, 1)}, nil, ""),
				},
			},
			wantErr: keytable.ErrOverlappingIP,
		},
		{
			name: "duplicate_wg_key",
			kt: &rcnpb.KeyTable{
				IssuedAtUnix:  1000,
				ExpiresAtUnix: 2000,
				Peers: []*rcnpb.PeerRecord{
					makePeer(1, keyA, mgmtA, nil, nil, ""),
					makePeer(2, keyA, mgmtB, nil, nil, ""),
				},
			},
			wantErr: keytable.ErrDuplicateWGKey,
		},
		{
			name: "unsorted_peers",
			kt: &rcnpb.KeyTable{
				IssuedAtUnix:  1000,
				ExpiresAtUnix: 2000,
				Peers: []*rcnpb.PeerRecord{
					makePeer(2, keyB, mgmtB, nil, nil, ""),
					makePeer(1, keyA, mgmtA, nil, nil, ""),
				},
			},
			wantErr: keytable.ErrUnsortedPeers,
		},
		{
			name: "invalid_mgmt_ip_subnet",
			kt: &rcnpb.KeyTable{
				IssuedAtUnix:  1000,
				ExpiresAtUnix: 2000,
				Peers: []*rcnpb.PeerRecord{
					makePeer(1, keyA, keytable.IPv4(10, 128, 0, 1), nil, nil, ""),
				},
			},
			wantErr: keytable.ErrInvalidMgmtIP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			peers, err := Reconcile(tt.kt, keyA)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Reconcile(%s) error = %v, want %v", tt.name, err, tt.wantErr)
			}
			if peers != nil {
				t.Errorf("Reconcile(%s) peers = %+v, want nil on error", tt.name, peers)
			}
		})
	}
}

func TestReconcile_GenerativeInvariants(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	for iter := range 100 {
		numPeers := 1 + rng.IntN(16)
		peers := make([]*rcnpb.PeerRecord, 0, numPeers)
		usedClientIPs := make(map[uint32]struct{})
		var selfKey [32]byte
		selfIdx := rng.IntN(numPeers)

		for i := range numPeers {
			nodeID := uint64(1 + i*3 + rng.IntN(3))
			var pk [32]byte
			for {
				for j := range pk {
					pk[j] = byte(rng.Uint32())
				}
				pk[31] &= 0x7f
				if keytable.ValidateWGPublicKey(pk[:]) == nil {
					break
				}
			}
			if i == selfIdx {
				selfKey = pk
			}
			mgmtIP := keytable.IPv4(10, 253, byte(iter), byte(i+1))
			nClients := rng.IntN(5)
			clientIPs := make([]uint32, 0, nClients)
			for len(clientIPs) < nClients {
				cip := keytable.IPv4(10, 128+byte(rng.IntN(64)), byte(rng.IntN(256)), byte(1+rng.IntN(254)))
				if _, exists := usedClientIPs[cip]; exists {
					continue
				}
				usedClientIPs[cip] = struct{}{}
				clientIPs = append(clientIPs, cip)
			}
			peers = append(peers, makePeer(nodeID, pk, mgmtIP, clientIPs, nil, "us-east"))
		}

		kt := &rcnpb.KeyTable{
			Epoch:         uint64(iter + 1),
			IssuedAtUnix:  1000,
			ExpiresAtUnix: 2000,
			SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
			Peers:         peers,
		}

		reconciled, err := Reconcile(kt, selfKey)
		if err != nil {
			t.Fatalf("seed=%d iter=%d: Reconcile() error: %v", seed, iter, err)
		}
		if len(reconciled) != numPeers-1 {
			t.Fatalf("seed=%d iter=%d: len(reconciled) = %d, want %d", seed, iter, len(reconciled), numPeers-1)
		}

		seenIPs := make(map[uint32]uint64)
		for i, p := range reconciled {
			if p.PublicKey == selfKey {
				t.Fatalf("seed=%d iter=%d: self key present in reconciled peers", seed, iter)
			}
			if i > 0 && reconciled[i-1].NodeID >= p.NodeID {
				t.Fatalf("seed=%d iter=%d: peers not strictly sorted by NodeID: %d >= %d", seed, iter, reconciled[i-1].NodeID, p.NodeID)
			}
			for _, ip := range p.AllowedIPs {
				if prevOwner, dup := seenIPs[ip]; dup {
					t.Fatalf("seed=%d iter=%d: overlapping AllowedIP %s between nodes %d and %d", seed, iter, keytable.FormatIPv4(ip), prevOwner, p.NodeID)
				}
				seenIPs[ip] = p.NodeID
			}
		}
	}
}

func TestMemoryBackend(t *testing.T) {
	t.Parallel()

	b := NewMemoryBackend()

	pub1, err := b.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(1) error: %v", err)
	}
	if pub1 == ([32]byte{}) {
		t.Fatal("EnsureKeyPair(1) returned all-zero key")
	}
	// Verify returned bytes are a valid X25519 public key.
	if _, err := ecdh.X25519().NewPublicKey(pub1[:]); err != nil {
		t.Fatalf("EnsureKeyPair(1) produced invalid X25519 public key: %v", err)
	}
	pub2, err := b.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(2) error: %v", err)
	}
	if pub1 != pub2 {
		t.Fatalf("EnsureKeyPair() not idempotent: %x != %x", pub1, pub2)
	}

	peerKey := testPubKey(9)
	input := []PeerConfig{{
		NodeID:      42,
		PublicKey:   peerKey,
		AllowedIPs:  []uint32{keytable.IPv4(10, 253, 0, 42)},
		Endpoints:   []string{"198.51.100.42:51820"},
		RelayRegion: "us-east",
	}}
	if err := b.ApplyPeers(input); err != nil {
		t.Fatalf("ApplyPeers() error: %v", err)
	}
	// Mutate caller slice to verify defensive cloning.
	input[0].AllowedIPs[0] = 0
	input[0].Endpoints[0] = "mutated"

	if got := b.ApplyCount(); got != 1 {
		t.Errorf("ApplyCount() = %d, want 1", got)
	}
	peers := b.Peers()
	if len(peers) != 1 || peers[0].AllowedIPs[0] != keytable.IPv4(10, 253, 0, 42) || peers[0].Endpoints[0] != "198.51.100.42:51820" {
		t.Fatalf("Peers() = %+v, defensive copy broken", peers)
	}
	found, ok := b.PeerByKey(peerKey)
	if !ok || found.NodeID != 42 {
		t.Fatalf("PeerByKey() = (%+v, %v), want NodeID 42", found, ok)
	}
	if _, ok := b.PeerByKey(testPubKey(99)); ok {
		t.Error("PeerByKey(unknown) = true, want false")
	}

	if err := b.EnsureInterface(keytable.IPv4(10, 253, 0, 1)); err != nil {
		t.Fatalf("EnsureInterface() error: %v", err)
	}
	if got := b.InterfaceMgmtIP(); got != keytable.IPv4(10, 253, 0, 1) {
		t.Errorf("InterfaceMgmtIP() = %s, want 10.253.0.1", keytable.FormatIPv4(got))
	}
	if got := b.EnsureInterfaceCount(); got != 1 {
		t.Errorf("EnsureInterfaceCount() = %d, want 1", got)
	}

	if err := b.PurgeAllPeers(); err != nil {
		t.Fatalf("PurgeAllPeers() error: %v", err)
	}
	if got := b.PurgeCount(); got != 1 {
		t.Errorf("PurgeCount() = %d, want 1", got)
	}
	if got := b.Peers(); len(got) != 0 {
		t.Errorf("Peers() after PurgeAllPeers = %+v, want empty", got)
	}
}

func TestRenderWGConfig(t *testing.T) {
	t.Parallel()

	keyB := testPubKey(2)
	keyC := testPubKey(3)
	keyBB64 := base64.StdEncoding.EncodeToString(keyB[:])
	keyCB64 := base64.StdEncoding.EncodeToString(keyC[:])
	const privB64 = "cHJpdmF0ZS1rZXktdGVzdC1wbGFjZWhvbGRlcg=="

	peers := []PeerConfig{
		{
			NodeID:           20,
			PublicKey:        keyC,
			AllowedIPs:       []uint32{keytable.IPv4(10, 253, 0, 20)},
			RelayRegion:      "eu-central",
			KeepaliveSeconds: 0,
		},
		{
			NodeID:           10,
			PublicKey:        keyB,
			AllowedIPs:       []uint32{keytable.IPv4(10, 253, 0, 10), keytable.IPv4(10, 128, 0, 1)},
			Endpoints:        []string{"198.51.100.10:51820", "198.51.100.11:51820"},
			RelayRegion:      "us-east",
			KeepaliveSeconds: DefaultPersistentKeepaliveSeconds,
		},
	}

	got := RenderWGConfig(privB64, DefaultListenPort, peers)
	want := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + privB64,
		"ListenPort = 51820",
		"",
		"[Peer]",
		"PublicKey = " + keyBB64,
		"Endpoint = 198.51.100.10:51820",
		"AllowedIPs = 10.253.0.10/32, 10.128.0.1/32",
		"PersistentKeepalive = 25",
		"",
		"[Peer]",
		"PublicKey = " + keyCB64,
		"AllowedIPs = 10.253.0.20/32",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("RenderWGConfig() mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	emptyCfg := RenderWGConfig(privB64, DefaultListenPort, nil)
	wantEmpty := "[Interface]\nPrivateKey = " + privB64 + "\nListenPort = 51820\n"
	if emptyCfg != wantEmpty {
		t.Fatalf("RenderWGConfig(empty, 51820) = %q, want %q", emptyCfg, wantEmpty)
	}

	noPortCfg := RenderWGConfig(privB64, 0, nil)
	wantNoPort := "[Interface]\nPrivateKey = " + privB64 + "\n"
	if noPortCfg != wantNoPort {
		t.Fatalf("RenderWGConfig(empty, 0) = %q, want %q", noPortCfg, wantNoPort)
	}
}

func TestWGCommandBackend_KeyPersistenceAndApply(t *testing.T) {
	t.Parallel()

	database := openTestDB(t)

	if _, err := NewWGCommandBackend("", database); err == nil {
		t.Error("NewWGCommandBackend(empty iface) = nil error, want error")
	}
	if _, err := NewWGCommandBackend("wg0", nil); err == nil {
		t.Error("NewWGCommandBackend(nil db) = nil error, want error")
	}

	backend, err := NewWGCommandBackend("wg0", database)
	if err != nil {
		t.Fatalf("NewWGCommandBackend() error: %v", err)
	}

	pub1, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(first) error: %v", err)
	}
	privB64 := database.GetKeyString(PrivateKeySettingKey)
	pubB64 := database.GetKeyString(PublicKeySettingKey)
	if privB64 == "" || pubB64 == "" {
		t.Fatalf("SQLite missing keys after EnsureKeyPair: priv=%q pub=%q", privB64, pubB64)
	}
	if got := base64.StdEncoding.EncodeToString(pub1[:]); got != pubB64 {
		t.Fatalf("SQLite wg0.public_key = %q, want %q", pubB64, got)
	}

	// Verify stored private key derives the exact same public key.
	privRaw, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		t.Fatalf("decode persisted private key: %v", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privRaw)
	if err != nil {
		t.Fatalf("parse persisted X25519 private key: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(privKey.PublicKey().Bytes()); got != pubB64 {
		t.Fatalf("derived pubkey = %q, want %q", got, pubB64)
	}

	// Simulate restart with a new WGCommandBackend backed by the same SQLite DB.
	backend2, err := NewWGCommandBackend("wg0", database)
	if err != nil {
		t.Fatalf("NewWGCommandBackend(restart) error: %v", err)
	}
	pub2, err := backend2.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(restart) error: %v", err)
	}
	if pub2 != pub1 {
		t.Fatalf("EnsureKeyPair(restart) = %x, want %x", pub2, pub1)
	}

	// Intercept runSyncConf to test ApplyPeers and PurgeAllPeers without root/netlink.
	var appliedConfigs []string
	backend2.runSyncConf = func(iface, cfg string) error {
		if iface != "wg0" {
			t.Errorf("runSyncConf iface = %q, want %q", iface, "wg0")
		}
		appliedConfigs = append(appliedConfigs, cfg)
		return nil
	}

	peerKey := testPubKey(55)
	if err := backend2.ApplyPeers([]PeerConfig{{
		NodeID:     7,
		PublicKey:  peerKey,
		AllowedIPs: []uint32{keytable.IPv4(10, 253, 0, 7)},
		Endpoints:  []string{"198.51.100.7:51820"},
	}}); err != nil {
		t.Fatalf("ApplyPeers() error: %v", err)
	}
	if err := backend2.PurgeAllPeers(); err != nil {
		t.Fatalf("PurgeAllPeers() error: %v", err)
	}

	if len(appliedConfigs) != 2 {
		t.Fatalf("len(appliedConfigs) = %d, want 2", len(appliedConfigs))
	}
	if !strings.Contains(appliedConfigs[0], "ListenPort = 51820\n") {
		t.Errorf("ApplyPeers config missing default ListenPort = 51820:\n%s", appliedConfigs[0])
	}
	if !strings.Contains(appliedConfigs[0], "[Peer]") || !strings.Contains(appliedConfigs[0], "10.253.0.7/32") {
		t.Errorf("ApplyPeers config missing peer details:\n%s", appliedConfigs[0])
	}
	if strings.Contains(appliedConfigs[1], "[Peer]") {
		t.Errorf("PurgeAllPeers config still contains [Peer]:\n%s", appliedConfigs[1])
	}
	if !strings.Contains(appliedConfigs[1], "ListenPort = 51820\n") {
		t.Errorf("PurgeAllPeers config missing ListenPort = 51820:\n%s", appliedConfigs[1])
	}

	backend2.SetListenPort(51999)
	if err := backend2.PurgeAllPeers(); err != nil {
		t.Fatalf("PurgeAllPeers(custom port) error: %v", err)
	}
	if !strings.Contains(appliedConfigs[2], "ListenPort = 51999\n") {
		t.Errorf("ApplyPeers after SetListenPort(51999) missing ListenPort = 51999:\n%s", appliedConfigs[2])
	}
}

func TestWGCommandBackend_ExecSyncConfTempFile(t *testing.T) {
	t.Parallel()

	database := openTestDB(t)
	backend, err := NewWGCommandBackend("wg0", database)
	if err != nil {
		t.Fatalf("NewWGCommandBackend() error: %v", err)
	}

	tmpDir := t.TempDir()
	capturePath := filepath.Join(tmpDir, "captured.conf")
	metaPath := filepath.Join(tmpDir, "meta.txt")
	fakeWG := filepath.Join(tmpDir, "fake-wg")

	script := strings.Join([]string{
		"#!/bin/sh",
		"set -e",
		`cmd="$1"; iface="$2"; cfg="$3"`,
		`perm=$(stat -c '%a' "$cfg")`,
		`printf '%s|%s|%s|%s\n' "$cmd" "$iface" "$cfg" "$perm" > ` + strconv.Quote(metaPath),
		`cp "$cfg" ` + strconv.Quote(capturePath),
		"",
	}, "\n")
	if err := os.WriteFile(fakeWG, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile(fake-wg) error: %v", err)
	}
	backend.wgBinary = fakeWG

	peerKey := testPubKey(77)
	if err := backend.ApplyPeers([]PeerConfig{{
		NodeID:     3,
		PublicKey:  peerKey,
		AllowedIPs: []uint32{keytable.IPv4(10, 253, 0, 3)},
	}}); err != nil {
		t.Fatalf("ApplyPeers(fake-wg) error: %v", err)
	}

	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("ReadFile(meta) error: %v", err)
	}
	parts := strings.Split(strings.TrimSpace(string(metaRaw)), "|")
	if len(parts) != 4 {
		t.Fatalf("unexpected fake-wg metadata %q", string(metaRaw))
	}
	if parts[0] != "syncconf" || parts[1] != "wg0" {
		t.Errorf("fake-wg args = (%q, %q), want (\"syncconf\", \"wg0\")", parts[0], parts[1])
	}
	if parts[3] != "600" {
		t.Errorf("temp config file mode = %q, want \"600\"", parts[3])
	}
	tmpCfgPath := parts[2]
	if _, err := os.Stat(tmpCfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temp config file %q still exists after execSyncConf (stat err=%v)", tmpCfgPath, err)
	}

	captured, err := os.ReadFile(capturePath)
	if err != nil {
		t.Fatalf("ReadFile(captured) error: %v", err)
	}
	if !strings.Contains(string(captured), "ListenPort = 51820\n") || !strings.Contains(string(captured), "10.253.0.3/32") {
		t.Errorf("captured wg syncconf file missing expected content:\n%s", string(captured))
	}
}

func TestWGCommandBackend_EnsureInterface(t *testing.T) {
	t.Parallel()

	mgmtIP := keytable.IPv4(10, 253, 1, 9)

	t.Run("fresh_interface_full_sequence", func(t *testing.T) {
		t.Parallel()
		database := openTestDB(t)
		backend, err := NewWGCommandBackend("wg0", database)
		if err != nil {
			t.Fatalf("NewWGCommandBackend() error: %v", err)
		}

		var calls [][]string
		backend.runIP = func(args ...string) error {
			calls = append(calls, append([]string(nil), args...))
			return nil
		}

		if err := backend.EnsureInterface(mgmtIP); err != nil {
			t.Fatalf("EnsureInterface() error: %v", err)
		}

		want := [][]string{
			{"link", "add", "wg0", "type", "wireguard"},
			{"addr", "replace", "10.253.1.9/32", "dev", "wg0"},
			{"link", "set", "up", "dev", "wg0"},
			{"route", "replace", "10.253.0.0/16", "dev", "wg0"},
			{"route", "replace", "10.128.0.0/10", "dev", "wg0"},
			{"route", "replace", "10.254.0.0/16", "dev", "wg0"},
		}
		if len(calls) != len(want) {
			t.Fatalf("EnsureInterface() called ip %d times (%v), want %d (%v)", len(calls), calls, len(want), want)
		}
		for i := range want {
			if !slices.Equal(calls[i], want[i]) {
				t.Errorf("ip call[%d] = %v, want %v", i, calls[i], want[i])
			}
		}
	})

	t.Run("idempotent_file_exists", func(t *testing.T) {
		t.Parallel()
		database := openTestDB(t)
		backend, err := NewWGCommandBackend("wg0", database)
		if err != nil {
			t.Fatalf("NewWGCommandBackend() error: %v", err)
		}

		var calls int
		backend.runIP = func(args ...string) error {
			calls++
			if len(args) >= 2 && args[0] == "link" && args[1] == "add" {
				return errors.New("ip link add wg0 type wireguard: exit status 2 (output: RTNETLINK answers: File exists)")
			}
			return nil
		}

		if err := backend.EnsureInterface(mgmtIP); err != nil {
			t.Fatalf("EnsureInterface(File exists) unexpected error: %v", err)
		}
		if calls != 6 {
			t.Errorf("EnsureInterface(File exists) ip call count = %d, want 6", calls)
		}
	})

	t.Run("link_add_other_error_fails", func(t *testing.T) {
		t.Parallel()
		database := openTestDB(t)
		backend, err := NewWGCommandBackend("wg0", database)
		if err != nil {
			t.Fatalf("NewWGCommandBackend() error: %v", err)
		}

		backend.runIP = func(args ...string) error {
			return errors.New("RTNETLINK answers: Operation not permitted")
		}
		if err := backend.EnsureInterface(mgmtIP); err == nil {
			t.Fatal("EnsureInterface(EPERM) = nil, want error")
		}
	})

	t.Run("non_mgmt_ip_skips_addr_replace", func(t *testing.T) {
		t.Parallel()
		database := openTestDB(t)
		backend, err := NewWGCommandBackend("wg0", database)
		if err != nil {
			t.Fatalf("NewWGCommandBackend() error: %v", err)
		}

		var calls [][]string
		backend.runIP = func(args ...string) error {
			calls = append(calls, append([]string(nil), args...))
			return nil
		}
		if err := backend.EnsureInterface(0); err != nil {
			t.Fatalf("EnsureInterface(0) error: %v", err)
		}
		if len(calls) != 5 {
			t.Fatalf("EnsureInterface(0) ip calls = %d (%v), want 5 (no addr replace)", len(calls), calls)
		}
	})
}

func TestReconcileSelfMgmtIP(t *testing.T) {
	t.Parallel()

	keyA := testPubKey(1)
	keyB := testPubKey(2)
	mgmtA := keytable.IPv4(10, 253, 0, 11)
	mgmtB := keytable.IPv4(10, 253, 0, 22)

	kt := &rcnpb.KeyTable{
		Peers: []*rcnpb.PeerRecord{
			makePeer(1, keyA, mgmtA, nil, nil, "us-east"),
			makePeer(2, keyB, mgmtB, nil, nil, "us-west"),
		},
	}

	got, ok := ReconcileSelfMgmtIP(kt, keyB)
	if !ok || got != mgmtB {
		t.Errorf("ReconcileSelfMgmtIP(keyB) = (%s, %v), want (%s, true)", keytable.FormatIPv4(got), ok, keytable.FormatIPv4(mgmtB))
	}
	if _, ok := ReconcileSelfMgmtIP(kt, testPubKey(99)); ok {
		t.Error("ReconcileSelfMgmtIP(unknown) = true, want false")
	}
	if _, ok := ReconcileSelfMgmtIP(nil, keyA); ok {
		t.Error("ReconcileSelfMgmtIP(nil) = true, want false")
	}
	if _, ok := ReconcileSelfMgmtIP(kt, [32]byte{}); ok {
		t.Error("ReconcileSelfMgmtIP(zero) = true, want false")
	}
}

func TestRenderWGConfig_PresharedKey(t *testing.T) {
	t.Parallel()

	keyB := testPubKey(2)
	keyC := testPubKey(3)
	psk := testPubKey(99)
	keyBB64 := base64.StdEncoding.EncodeToString(keyB[:])
	keyCB64 := base64.StdEncoding.EncodeToString(keyC[:])
	pskB64 := base64.StdEncoding.EncodeToString(psk[:])
	const privB64 = "cHJpdmF0ZS1rZXktdGVzdC1wbGFjZWhvbGRlcg=="

	peerWithPSK := PeerConfig{
		NodeID:           10,
		PublicKey:        keyB,
		PresharedKey:     psk,
		AllowedIPs:       []uint32{keytable.IPv4(10, 253, 0, 10)},
		KeepaliveSeconds: DefaultPersistentKeepaliveSeconds,
	}
	peerWithoutPSK := PeerConfig{
		NodeID:           20,
		PublicKey:        keyC,
		AllowedIPs:       []uint32{keytable.IPv4(10, 253, 0, 20)},
		KeepaliveSeconds: DefaultPersistentKeepaliveSeconds,
	}
	if !peerWithPSK.HasPresharedKey() {
		t.Error("peerWithPSK.HasPresharedKey() = false, want true")
	}
	if peerWithoutPSK.HasPresharedKey() {
		t.Error("peerWithoutPSK.HasPresharedKey() = true, want false")
	}

	got := RenderWGConfig(privB64, DefaultListenPort, []PeerConfig{peerWithoutPSK, peerWithPSK})
	want := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + privB64,
		"ListenPort = 51820",
		"",
		"[Peer]",
		"PublicKey = " + keyBB64,
		"PresharedKey = " + pskB64,
		"AllowedIPs = 10.253.0.10/32",
		"PersistentKeepalive = 25",
		"",
		"[Peer]",
		"PublicKey = " + keyCB64,
		"AllowedIPs = 10.253.0.20/32",
		"PersistentKeepalive = 25",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("RenderWGConfig() mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestEnsureMLKEMKeyPair_Persistence(t *testing.T) {
	t.Parallel()

	if _, err := EnsureMLKEMKeyPair(nil); err == nil {
		t.Error("EnsureMLKEMKeyPair(nil) = nil error, want error")
	}

	database := openTestDB(t)

	kp1, err := EnsureMLKEMKeyPair(database)
	if err != nil {
		t.Fatalf("EnsureMLKEMKeyPair(first) error: %v", err)
	}
	seedB64 := database.GetKeyString(MLKEMSeedSettingKey)
	fpB64 := database.GetKeyString(MLKEMFingerprintSettingKey)
	if seedB64 == "" || fpB64 == "" {
		t.Fatalf("SQLite missing ML-KEM keys: seed=%q fp=%q", seedB64, fpB64)
	}
	if fpB64 != kp1.FingerprintBase64() {
		t.Errorf("SQLite %s = %q, want %q", MLKEMFingerprintSettingKey, fpB64, kp1.FingerprintBase64())
	}

	// Reloading returns the exact same keypair.
	kp2, err := EnsureMLKEMKeyPair(database)
	if err != nil {
		t.Fatalf("EnsureMLKEMKeyPair(reload) error: %v", err)
	}
	if kp1.Seed() != kp2.Seed() || kp1.CommitmentSHA256() != kp2.CommitmentSHA256() {
		t.Fatal("EnsureMLKEMKeyPair(reload) did not return persisted keypair")
	}

	// Clearing only the fingerprint setting is self-healed on next EnsureMLKEMKeyPair.
	if err := database.PutKey(MLKEMFingerprintSettingKey, ""); err != nil {
		t.Fatalf("PutKey(clear fp) error: %v", err)
	}
	kp3, err := EnsureMLKEMKeyPair(database)
	if err != nil {
		t.Fatalf("EnsureMLKEMKeyPair(backfill fp) error: %v", err)
	}
	if kp3.CommitmentSHA256() != kp1.CommitmentSHA256() {
		t.Fatal("EnsureMLKEMKeyPair(backfill fp) keypair mismatch")
	}
	if got := database.GetKeyString(MLKEMFingerprintSettingKey); got != kp1.FingerprintBase64() {
		t.Errorf("backfilled %s = %q, want %q", MLKEMFingerprintSettingKey, got, kp1.FingerprintBase64())
	}

	// Corrupt stored seed must return an error.
	badDB := openTestDB(t)
	if err := badDB.PutKey(MLKEMSeedSettingKey, base64.StdEncoding.EncodeToString([]byte("too-short"))); err != nil {
		t.Fatalf("PutKey(bad seed) error: %v", err)
	}
	if _, err := EnsureMLKEMKeyPair(badDB); !errors.Is(err, pqpsk.ErrInvalidSeedLength) {
		t.Errorf("EnsureMLKEMKeyPair(short seed) error = %v, want %v", err, pqpsk.ErrInvalidSeedLength)
	}
}

func TestReconcileWithOptions_LazyAndEagerKeepalive(t *testing.T) {
	t.Parallel()

	keySelf := testPubKey(1)
	keyActive := testPubKey(2)
	keyIdle := testPubKey(3)
	const privB64 = "cHJpdmF0ZS1rZXktdGVzdC1wbGFjZWhvbGRlcg=="

	kt := &rcnpb.KeyTable{
		Epoch:         1,
		IssuedAtUnix:  1000,
		ExpiresAtUnix: 2000,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			makePeer(1, keySelf, keytable.IPv4(10, 253, 0, 1), nil, nil, "us-east"),
			makePeer(2, keyActive, keytable.IPv4(10, 253, 0, 2), nil, nil, "us-east"),
			makePeer(3, keyIdle, keytable.IPv4(10, 253, 0, 3), nil, nil, "us-west"),
		},
	}

	tests := []struct {
		name              string
		opts              ReconcileOptions
		wantActiveKA      uint16
		wantIdleKA        uint16
		wantRenderedKACnt int
		wantRenderedKAStr string
	}{
		{
			name:              "eager_default_keepalive",
			opts:              ReconcileOptions{},
			wantActiveKA:      DefaultPersistentKeepaliveSeconds,
			wantIdleKA:        DefaultPersistentKeepaliveSeconds,
			wantRenderedKACnt: 2,
			wantRenderedKAStr: "PersistentKeepalive = 25\n",
		},
		{
			name:              "eager_custom_keepalive",
			opts:              ReconcileOptions{KeepaliveSeconds: 15},
			wantActiveKA:      15,
			wantIdleKA:        15,
			wantRenderedKACnt: 2,
			wantRenderedKAStr: "PersistentKeepalive = 15\n",
		},
		{
			name: "lazy_only_active_peer",
			opts: ReconcileOptions{
				LazyKeepalive: true,
				ActivePeers:   map[[32]byte]bool{keyActive: true, keyIdle: false},
			},
			wantActiveKA:      DefaultPersistentKeepaliveSeconds,
			wantIdleKA:        0,
			wantRenderedKACnt: 1,
			wantRenderedKAStr: "PersistentKeepalive = 25\n",
		},
		{
			name:              "lazy_no_active_peers",
			opts:              ReconcileOptions{LazyKeepalive: true},
			wantActiveKA:      0,
			wantIdleKA:        0,
			wantRenderedKACnt: 0,
			wantRenderedKAStr: "PersistentKeepalive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := ReconcileWithOptions(kt, keySelf, tt.opts)
			if err != nil {
				t.Fatalf("ReconcileWithOptions(%s) error: %v", tt.name, err)
			}
			if len(got) != 2 {
				t.Fatalf("ReconcileWithOptions(%s) len = %d, want 2", tt.name, len(got))
			}
			if got[0].PublicKey != keyActive || got[1].PublicKey != keyIdle {
				t.Fatalf("ReconcileWithOptions(%s) unexpected peer ordering", tt.name)
			}
			if got[0].KeepaliveSeconds != tt.wantActiveKA {
				t.Errorf("active peer KeepaliveSeconds = %d, want %d", got[0].KeepaliveSeconds, tt.wantActiveKA)
			}
			if got[1].KeepaliveSeconds != tt.wantIdleKA {
				t.Errorf("idle peer KeepaliveSeconds = %d, want %d", got[1].KeepaliveSeconds, tt.wantIdleKA)
			}

			// ClonePeerConfigs must preserve KeepaliveSeconds.
			cloned := ClonePeerConfigs(got)
			if cloned[0].KeepaliveSeconds != tt.wantActiveKA || cloned[1].KeepaliveSeconds != tt.wantIdleKA {
				t.Errorf("ClonePeerConfigs() did not preserve KeepaliveSeconds: got (%d, %d)",
					cloned[0].KeepaliveSeconds, cloned[1].KeepaliveSeconds)
			}

			rendered := RenderWGConfig(privB64, DefaultListenPort, got)
			if cnt := strings.Count(rendered, tt.wantRenderedKAStr); cnt != tt.wantRenderedKACnt {
				t.Errorf("RenderWGConfig() occurrences of %q = %d, want %d\nrendered:\n%s",
					tt.wantRenderedKAStr, cnt, tt.wantRenderedKACnt, rendered)
			}
		})
	}
}

func TestMemoryBackend_PersistentKeyPair(t *testing.T) {
	t.Parallel()

	// Pure in-memory backends stay isolated and generate distinct keypairs.
	mem1 := NewMemoryBackend()
	mem2 := NewMemoryBackend()
	ephemeralPub1, err := mem1.EnsureKeyPair()
	if err != nil {
		t.Fatalf("mem1.EnsureKeyPair() error: %v", err)
	}
	ephemeralPub2, err := mem2.EnsureKeyPair()
	if err != nil {
		t.Fatalf("mem2.EnsureKeyPair() error: %v", err)
	}
	if ephemeralPub1 == ephemeralPub2 {
		t.Fatal("two pure in-memory MemoryBackends unexpectedly generated identical keys")
	}

	// Nil database falls back cleanly to pure in-memory behavior.
	nilDBBackend := NewPersistentMemoryBackend(nil)
	if nilPub, err := nilDBBackend.EnsureKeyPair(); err != nil || nilPub == ([32]byte{}) {
		t.Fatalf("NewPersistentMemoryBackend(nil).EnsureKeyPair() = (%x, %v), want non-zero key and nil error", nilPub, err)
	}

	// Persistent MemoryBackend stores X25519 keys in endpoint.db and reloads
	// the exact same identity after closing and reopening the database.
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	db1, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(1) error: %v", err)
	}

	b1 := NewPersistentMemoryBackend(db1)
	pub1, err := b1.EnsureKeyPair()
	if err != nil {
		_ = db1.Close() // Best-effort cleanup on setup failure.
		t.Fatalf("b1.EnsureKeyPair() error: %v", err)
	}
	if _, err := ecdh.X25519().NewPublicKey(pub1[:]); err != nil {
		_ = db1.Close() // Best-effort cleanup on setup failure.
		t.Fatalf("b1.EnsureKeyPair() returned invalid X25519 key: %v", err)
	}
	if got := db1.GetKeyString(PublicKeySettingKey); got != base64.StdEncoding.EncodeToString(pub1[:]) {
		_ = db1.Close() // Best-effort cleanup on setup failure.
		t.Fatalf("SQLite %s = %q, want %q", PublicKeySettingKey, got, base64.StdEncoding.EncodeToString(pub1[:]))
	}
	if got := db1.GetKeyString(PrivateKeySettingKey); len(got) != 44 {
		_ = db1.Close() // Best-effort cleanup on setup failure.
		t.Fatalf("SQLite %s len = %d, want 44", PrivateKeySettingKey, len(got))
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("db1.Close() error: %v", err)
	}

	db2, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(2) error: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := db2.Close(); closeErr != nil {
			t.Errorf("db2.Close() error: %v", closeErr)
		}
	})

	b2 := NewPersistentMemoryBackend(db2)
	pub2, err := b2.EnsureKeyPair()
	if err != nil {
		t.Fatalf("b2.EnsureKeyPair(restart) error: %v", err)
	}
	if pub2 != pub1 {
		t.Fatalf("EnsureKeyPair(restart) = %x, want persisted %x", pub2, pub1)
	}
}

func TestEndpointHostValidationAndINIInjectionDefense(t *testing.T) {
	t.Parallel()

	keyA := testPubKey(1)
	keyB := testPubKey(2)
	mgmtA := keytable.IPv4(10, 253, 0, 1)
	mgmtB := keytable.IPv4(10, 253, 0, 2)
	const privB64 = "cHJpdmF0ZS1rZXktdGVzdC1wbGFjZWhvbGRlcg=="

	badHosts := []string{
		"",
		"198.51.100.2\nAllowedIPs = 0.0.0.0/0",
		"198.51.100.2\r\n[Peer]",
		"198.51.100.2\x00evil",
		"198.51.100.2 ",
		"[2001:db8::2]",
		"fe80::1%eth0",
		"-bad.example.com",
		"bad..example.com",
		"host=injected",
	}
	for _, badHost := range badHosts {
		badKT := &rcnpb.KeyTable{
			Epoch:         1,
			IssuedAtUnix:  1000,
			ExpiresAtUnix: 2000,
			SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
			Peers: []*rcnpb.PeerRecord{
				makePeer(1, keyA, mgmtA, nil, nil, "us-east"),
				makePeer(2, keyB, mgmtB, nil, []*rcnpb.UnderlayEndpoint{{Host: badHost, Port: 51820}}, "us-west"),
			},
		}
		if _, err := Reconcile(badKT, keyA); !errors.Is(err, keytable.ErrInvalidUnderlay) {
			t.Errorf("Reconcile(bad host %q) error = %v, want %v", badHost, err, keytable.ErrInvalidUnderlay)
		}
	}

	kt := &rcnpb.KeyTable{
		Epoch:         1,
		IssuedAtUnix:  1000,
		ExpiresAtUnix: 2000,
		SuiteVersion:  rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1,
		Peers: []*rcnpb.PeerRecord{
			makePeer(1, keyA, mgmtA, nil, nil, "us-east"),
			makePeer(2, keyB, mgmtB, nil, []*rcnpb.UnderlayEndpoint{
				{Host: "peer-1.example.com", Port: 51820},
				{Host: "2001:db8::2", Port: 51821},
				{Host: "198.51.100.2", Port: 51822},
			}, "us-west"),
		},
	}

	got, err := Reconcile(kt, keyA)
	if err != nil {
		t.Fatalf("Reconcile() unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("Reconcile() len = %d, want 1", len(got))
	}
	wantEndpoints := []string{
		"peer-1.example.com:51820",
		"[2001:db8::2]:51821",
		"198.51.100.2:51822",
	}
	if !slices.Equal(got[0].Endpoints, wantEndpoints) {
		t.Fatalf("Reconcile() endpoints = %v, want %v", got[0].Endpoints, wantEndpoints)
	}

	// Defense in depth: RenderWGConfig must also drop crafted/injected Endpoint strings
	// even if constructed directly on PeerConfig without going through Reconcile.
	injectedPeers := []PeerConfig{
		{
			NodeID:     2,
			PublicKey:  keyB,
			AllowedIPs: []uint32{mgmtB},
			Endpoints: []string{
				"198.51.100.2:51820\nAllowedIPs = 0.0.0.0/0",
				"[fe80::1%eth0]:51820",
				"198.51.100.2:0",
				"bad host:51820",
				"valid.example.com:51820",
			},
		},
		{
			NodeID:     3,
			PublicKey:  testPubKey(3),
			AllowedIPs: []uint32{keytable.IPv4(10, 253, 0, 3)},
			Endpoints: []string{
				"198.51.100.3:51820\r\nPresharedKey = AAAA",
			},
		},
	}

	rendered := RenderWGConfig(privB64, DefaultListenPort, injectedPeers)
	if strings.Contains(rendered, "0.0.0.0/0") {
		t.Fatalf("RenderWGConfig leaked injected AllowedIPs:\n%s", rendered)
	}
	if strings.Contains(rendered, "PresharedKey") {
		t.Fatalf("RenderWGConfig leaked injected PresharedKey:\n%s", rendered)
	}
	if strings.Contains(rendered, "fe80::1") {
		t.Fatalf("RenderWGConfig emitted zoned IPv6 endpoint:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Endpoint = valid.example.com:51820\n") {
		t.Fatalf("RenderWGConfig did not emit fallback valid endpoint:\n%s", rendered)
	}
	if got := strings.Count(rendered, "Endpoint = "); got != 1 {
		t.Fatalf("RenderWGConfig Endpoint count = %d, want 1:\n%s", got, rendered)
	}
}

func TestBackendPrivateKeyAndClosedDBFailClosed(t *testing.T) {
	t.Parallel()

	// MemoryBackend.PrivateKey before and after EnsureKeyPair.
	mem := NewMemoryBackend()
	if priv, ok := mem.PrivateKey(); ok || priv != ([32]byte{}) {
		t.Fatalf("MemoryBackend.PrivateKey(before EnsureKeyPair) = (%x, %v), want (zero, false)", priv, ok)
	}
	memPub, err := mem.EnsureKeyPair()
	if err != nil {
		t.Fatalf("mem.EnsureKeyPair() error: %v", err)
	}
	memPriv, ok := mem.PrivateKey()
	if !ok || memPriv == ([32]byte{}) {
		t.Fatalf("MemoryBackend.PrivateKey(after EnsureKeyPair) = (%x, %v), want non-zero true", memPriv, ok)
	}
	parsedMemPriv, err := ecdh.X25519().NewPrivateKey(memPriv[:])
	if err != nil {
		t.Fatalf("parse MemoryBackend private key: %v", err)
	}
	if gotPub := parsedMemPriv.PublicKey().Bytes(); !slices.Equal(gotPub, memPub[:]) {
		t.Fatalf("MemoryBackend derived pubkey = %x, want %x", gotPub, memPub)
	}

	// WGCommandBackend.PrivateKey before and after EnsureKeyPair.
	database := openTestDB(t)
	wgBackend, err := NewWGCommandBackend("wg0", database)
	if err != nil {
		t.Fatalf("NewWGCommandBackend() error: %v", err)
	}
	if priv, ok := wgBackend.PrivateKey(); ok || priv != ([32]byte{}) {
		t.Fatalf("WGCommandBackend.PrivateKey(before EnsureKeyPair) = (%x, %v), want (zero, false)", priv, ok)
	}
	wgPub, err := wgBackend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("wgBackend.EnsureKeyPair() error: %v", err)
	}
	wgPriv, ok := wgBackend.PrivateKey()
	if !ok || wgPriv == ([32]byte{}) {
		t.Fatalf("WGCommandBackend.PrivateKey(after EnsureKeyPair) = (%x, %v), want non-zero true", wgPriv, ok)
	}
	parsedWGPriv, err := ecdh.X25519().NewPrivateKey(wgPriv[:])
	if err != nil {
		t.Fatalf("parse WGCommandBackend private key: %v", err)
	}
	if gotPub := parsedWGPriv.PublicKey().Bytes(); !slices.Equal(gotPub, wgPub[:]) {
		t.Fatalf("WGCommandBackend derived pubkey = %x, want %x", gotPub, wgPub)
	}

	// Closed DB must fail closed instead of silently regenerating keys.
	closedPath := filepath.Join(t.TempDir(), "closed.db")
	closedDB, err := db.New(closedPath)
	if err != nil {
		t.Fatalf("db.New(closed) error: %v", err)
	}
	if err := closedDB.Close(); err != nil {
		t.Fatalf("closedDB.Close() error: %v", err)
	}

	closedMem := NewPersistentMemoryBackend(closedDB)
	if _, err := closedMem.EnsureKeyPair(); err == nil {
		t.Error("NewPersistentMemoryBackend(closedDB).EnsureKeyPair() = nil error, want read failure")
	}
	closedWG, err := NewWGCommandBackend("wg0", closedDB)
	if err != nil {
		t.Fatalf("NewWGCommandBackend(closedDB) error: %v", err)
	}
	if _, err := closedWG.EnsureKeyPair(); err == nil {
		t.Error("WGCommandBackend(closedDB).EnsureKeyPair() = nil error, want read failure")
	}
	if _, err := EnsureMLKEMKeyPair(closedDB); err == nil {
		t.Error("EnsureMLKEMKeyPair(closedDB) = nil error, want read failure")
	}
}
