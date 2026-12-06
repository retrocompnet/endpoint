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

// Package wireguard reconciles verified RCN KeyTables into WireGuard peer
// configurations and applies them through pluggable backends.
package wireguard

import (
	"cmp"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"retrocomp.network/endpoint/db"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

const (
	// PrivateKeySettingKey is the SQLite Settings key storing the base64-encoded
	// 32-byte WireGuard Curve25519 static private key.
	PrivateKeySettingKey = "wg0.private_key"

	// PublicKeySettingKey is the SQLite Settings key storing the base64-encoded
	// 32-byte WireGuard Curve25519 static public key.
	PublicKeySettingKey = "wg0.public_key"

	// MLKEMSeedSettingKey is the SQLite Settings key storing the base64-encoded
	// 64-byte ML-KEM-1024 decapsulation seed.
	MLKEMSeedSettingKey = "pq.mlkem1024_seed"

	// MLKEMFingerprintSettingKey is the SQLite Settings key storing the 44-char
	// base64-encoded SHA-256 fingerprint of the ML-KEM-1024 encapsulation key.
	MLKEMFingerprintSettingKey = "pq.mlkem1024_sha256"

	defaultPersistentKeepaliveSeconds = 25
)

// PeerConfig holds the reconciled WireGuard configuration for a single remote peer.
type PeerConfig struct {
	NodeID       uint64
	PublicKey    [32]byte
	PresharedKey [32]byte
	AllowedIPs   []uint32
	Endpoints    []string
	RelayRegion  string
}

// HasPresharedKey reports whether p has a non-zero 32-byte WireGuard PresharedKey.
func (p PeerConfig) HasPresharedKey() bool {
	return p.PresharedKey != ([32]byte{})
}

// NATMapping binds an allocated overlay client IP to a local LAN host address.
type NATMapping struct {
	OverlayClientIP uint32
	LocalLANIP      string
}

// Backend applies reconciled WireGuard peer state and manages the local
// Curve25519 static keypair.
type Backend interface {
	// ApplyPeers atomically replaces the active peer set with peers.
	ApplyPeers(peers []PeerConfig) error
	// PurgeAllPeers removes all configured WireGuard peers fail-closed.
	PurgeAllPeers() error
	// EnsureKeyPair loads or generates the local X25519 keypair and returns its
	// 32-byte static public key.
	EnsureKeyPair() ([32]byte, error)
}

// NATBackend applies or purges overlay-to-LAN 1:1 NAT mappings.
type NATBackend interface {
	// ApplyMappings replaces the active NAT mappings with mappings.
	ApplyMappings(mappings []NATMapping) error
	// PurgeAllMappings removes all configured NAT mappings.
	PurgeAllMappings() error
}

// Reconcile validates kt via keytable.ValidateKeyTable, excludes the peer
// matching selfPubKey, and returns the remaining remote peers deterministically
// sorted by NodeID ascending.
func Reconcile(kt *rcnpb.KeyTable, selfPubKey [32]byte) ([]PeerConfig, error) {
	if err := keytable.ValidateKeyTable(kt); err != nil {
		return nil, err
	}

	peers := make([]PeerConfig, 0, len(kt.Peers))
	for _, p := range kt.Peers {
		var pubKey [32]byte
		copy(pubKey[:], p.WgPublicKey)
		if pubKey == selfPubKey {
			continue
		}

		allowed := make([]uint32, 0, 1+len(p.ClientIps))
		allowed = append(allowed, p.MgmtIp.Address)
		clientIPs := make([]uint32, 0, len(p.ClientIps))
		for _, cip := range p.ClientIps {
			clientIPs = append(clientIPs, cip.Address)
		}
		slices.Sort(clientIPs)
		allowed = append(allowed, clientIPs...)

		endpoints := make([]string, 0, len(p.UnderlayEndpoints))
		for _, ep := range p.UnderlayEndpoints {
			if ep == nil || ep.Host == "" || ep.Port == 0 || ep.Port > 65535 {
				continue
			}
			endpoints = append(endpoints, net.JoinHostPort(ep.Host, strconv.FormatUint(uint64(ep.Port), 10)))
		}

		peers = append(peers, PeerConfig{
			NodeID:      p.NodeId,
			PublicKey:   pubKey,
			AllowedIPs:  allowed,
			Endpoints:   endpoints,
			RelayRegion: p.RelayRegion,
		})
	}

	slices.SortFunc(peers, func(a, b PeerConfig) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})
	return peers, nil
}

// ClonePeerConfigs returns a deep copy of peers so callers cannot alias
// backing AllowedIPs or Endpoints slices.
func ClonePeerConfigs(peers []PeerConfig) []PeerConfig {
	if len(peers) == 0 {
		return nil
	}
	out := make([]PeerConfig, len(peers))
	for i, p := range peers {
		out[i] = clonePeerConfig(p)
	}
	return out
}

func clonePeerConfig(p PeerConfig) PeerConfig {
	return PeerConfig{
		NodeID:       p.NodeID,
		PublicKey:    p.PublicKey,
		PresharedKey: p.PresharedKey,
		AllowedIPs:   append([]uint32(nil), p.AllowedIPs...),
		Endpoints:    append([]string(nil), p.Endpoints...),
		RelayRegion:  p.RelayRegion,
	}
}

var _ Backend = (*MemoryBackend)(nil)

// MemoryBackend is a concurrency-safe in-memory Backend implementation backed
// by real crypto/ecdh X25519 key generation. The zero value is ready for use.
type MemoryBackend struct {
	mu         sync.RWMutex
	hasKey     bool
	privKey    *ecdh.PrivateKey
	pubKey     [32]byte
	peers      []PeerConfig
	applyCount int
	purgeCount int
}

// NewMemoryBackend returns an initialized MemoryBackend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{}
}

// EnsureKeyPair generates a real X25519 keypair on first call and returns the
// cached 32-byte public key on subsequent calls.
func (b *MemoryBackend) EnsureKeyPair() ([32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.hasKey {
		return b.pubKey, nil
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return [32]byte{}, fmt.Errorf("generate X25519 keypair: %w", err)
	}
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())
	b.privKey = priv
	b.pubKey = pub
	b.hasKey = true
	return pub, nil
}

// ApplyPeers replaces the stored peer table with a deep copy of peers and
// increments the apply counter.
func (b *MemoryBackend) ApplyPeers(peers []PeerConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.peers = ClonePeerConfigs(peers)
	b.applyCount++
	return nil
}

// PurgeAllPeers clears all stored peers and increments the purge counter.
func (b *MemoryBackend) PurgeAllPeers() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.peers = nil
	b.purgeCount++
	return nil
}

// Peers returns a deep copy of the currently applied peers.
func (b *MemoryBackend) Peers() []PeerConfig {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return ClonePeerConfigs(b.peers)
}

// PeerByKey looks up a currently applied peer by its 32-byte WireGuard public key.
func (b *MemoryBackend) PeerByKey(pubKey [32]byte) (PeerConfig, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	for _, p := range b.peers {
		if p.PublicKey == pubKey {
			return clonePeerConfig(p), true
		}
	}
	return PeerConfig{}, false
}

// ApplyCount returns the number of ApplyPeers calls completed so far.
func (b *MemoryBackend) ApplyCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.applyCount
}

// PurgeCount returns the number of PurgeAllPeers calls completed so far.
func (b *MemoryBackend) PurgeCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.purgeCount
}

var _ Backend = (*WGCommandBackend)(nil)

// WGCommandBackend is the production WireGuard backend for Alpine rcn-os
// endpoints. It persists the local X25519 keypair in SQLite and synchronizes
// kernel peer state via `wg syncconf <iface> /dev/stdin`.
type WGCommandBackend struct {
	iface       string
	db          *db.Database
	wgBinary    string
	runSyncConf func(iface, config string) error

	mu sync.Mutex
}

// NewWGCommandBackend constructs a WGCommandBackend managing iface and storing
// keys in database.
func NewWGCommandBackend(iface string, database *db.Database) (*WGCommandBackend, error) {
	if iface == "" {
		return nil, errors.New("wireguard: interface name is required")
	}
	if database == nil {
		return nil, errors.New("wireguard: database is required")
	}
	b := &WGCommandBackend{
		iface:    iface,
		db:       database,
		wgBinary: "wg",
	}
	b.runSyncConf = b.execSyncConf
	return b, nil
}

// EnsureKeyPair loads the base64-encoded X25519 private key from SQLite or
// generates and persists a new keypair under wg0.private_key and wg0.public_key.
func (b *WGCommandBackend) EnsureKeyPair() ([32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	_, pubKey, err := b.ensureKeyPairLocked()
	return pubKey, err
}

func (b *WGCommandBackend) ensureKeyPairLocked() (string, [32]byte, error) {
	privB64 := strings.TrimSpace(b.db.GetKeyString(PrivateKeySettingKey))
	if privB64 != "" {
		privBytes, err := base64.StdEncoding.DecodeString(privB64)
		if err != nil {
			return "", [32]byte{}, fmt.Errorf("decode stored private key: %w", err)
		}
		priv, err := ecdh.X25519().NewPrivateKey(privBytes)
		if err != nil {
			return "", [32]byte{}, fmt.Errorf("parse stored X25519 private key: %w", err)
		}
		var pub [32]byte
		copy(pub[:], priv.PublicKey().Bytes())
		wantPubB64 := base64.StdEncoding.EncodeToString(pub[:])
		if strings.TrimSpace(b.db.GetKeyString(PublicKeySettingKey)) != wantPubB64 {
			if err := b.db.PutKey(PublicKeySettingKey, wantPubB64); err != nil {
				return "", [32]byte{}, fmt.Errorf("persist public key: %w", err)
			}
		}
		return privB64, pub, nil
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", [32]byte{}, fmt.Errorf("generate X25519 keypair: %w", err)
	}
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())

	privB64 = base64.StdEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.StdEncoding.EncodeToString(pub[:])
	if err := b.db.PutKey(PrivateKeySettingKey, privB64); err != nil {
		return "", [32]byte{}, fmt.Errorf("persist private key: %w", err)
	}
	if err := b.db.PutKey(PublicKeySettingKey, pubB64); err != nil {
		return "", [32]byte{}, fmt.Errorf("persist public key: %w", err)
	}
	return privB64, pub, nil
}

// ApplyPeers renders a `wg syncconf` INI configuration for peers and applies it
// atomically to the configured WireGuard interface.
func (b *WGCommandBackend) ApplyPeers(peers []PeerConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	privB64, _, err := b.ensureKeyPairLocked()
	if err != nil {
		return err
	}
	cfg := RenderWGConfig(privB64, peers)
	return b.runSyncConf(b.iface, cfg)
}

// PurgeAllPeers removes all remote peers from the WireGuard interface by
// applying an empty peer configuration.
func (b *WGCommandBackend) PurgeAllPeers() error {
	return b.ApplyPeers(nil)
}

func (b *WGCommandBackend) execSyncConf(iface, config string) error {
	cmd := exec.Command(b.wgBinary, "syncconf", iface, "/dev/stdin")
	cmd.Stdin = strings.NewReader(config)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg syncconf %s: %w (output: %s)", iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderWGConfig renders a standard WireGuard `wg syncconf` INI configuration
// containing the local PrivateKey and one [Peer] section per peer, with every
// AllowedIP formatted as an explicit /32 CIDR.
func RenderWGConfig(privKeyB64 string, peers []PeerConfig) string {
	sorted := ClonePeerConfigs(peers)
	slices.SortFunc(sorted, func(a, b PeerConfig) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})

	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = ")
	sb.WriteString(privKeyB64)
	sb.WriteByte('\n')

	for _, p := range sorted {
		sb.WriteString("\n[Peer]\n")
		sb.WriteString("PublicKey = ")
		sb.WriteString(base64.StdEncoding.EncodeToString(p.PublicKey[:]))
		sb.WriteByte('\n')
		if p.HasPresharedKey() {
			sb.WriteString("PresharedKey = ")
			sb.WriteString(base64.StdEncoding.EncodeToString(p.PresharedKey[:]))
			sb.WriteByte('\n')
		}
		if len(p.Endpoints) > 0 {
			sb.WriteString("Endpoint = ")
			sb.WriteString(p.Endpoints[0])
			sb.WriteByte('\n')
		}
		if len(p.AllowedIPs) > 0 {
			sb.WriteString("AllowedIPs = ")
			for i, ip := range p.AllowedIPs {
				if i > 0 {
					sb.WriteString(", ")
				}
				sb.WriteString(keytable.FormatIPv4(ip))
				sb.WriteString("/32")
			}
			sb.WriteByte('\n')
		}
		sb.WriteString("PersistentKeepalive = ")
		sb.WriteString(strconv.Itoa(defaultPersistentKeepaliveSeconds))
		sb.WriteByte('\n')
	}

	return sb.String()
}

// EnsureMLKEMKeyPair loads the base64-encoded 64-byte ML-KEM-1024 seed from
// database under pq.mlkem1024_seed, or generates and persists a new keypair.
// It also ensures the 44-character base64 SHA-256 fingerprint is stored under
// pq.mlkem1024_sha256 for display on the dashboard and status API.
func EnsureMLKEMKeyPair(database *db.Database) (*pqpsk.KeyPair, error) {
	if database == nil {
		return nil, errors.New("wireguard: database is required")
	}

	seedB64 := strings.TrimSpace(database.GetKeyString(MLKEMSeedSettingKey))
	if seedB64 != "" {
		seedRaw, err := base64.StdEncoding.DecodeString(seedB64)
		if err != nil {
			return nil, fmt.Errorf("decode stored ML-KEM-1024 seed: %w", err)
		}
		kp, err := pqpsk.NewKeyPairFromSeed(seedRaw)
		if err != nil {
			return nil, fmt.Errorf("parse stored ML-KEM-1024 seed: %w", err)
		}
		wantFP := kp.FingerprintBase64()
		if strings.TrimSpace(database.GetKeyString(MLKEMFingerprintSettingKey)) != wantFP {
			if err := database.PutKey(MLKEMFingerprintSettingKey, wantFP); err != nil {
				return nil, fmt.Errorf("persist ML-KEM-1024 fingerprint: %w", err)
			}
		}
		return kp, nil
	}

	kp, err := pqpsk.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-1024 keypair: %w", err)
	}
	seed := kp.Seed()
	if err := database.PutKey(MLKEMSeedSettingKey, base64.StdEncoding.EncodeToString(seed[:])); err != nil {
		return nil, fmt.Errorf("persist ML-KEM-1024 seed: %w", err)
	}
	if err := database.PutKey(MLKEMFingerprintSettingKey, kp.FingerprintBase64()); err != nil {
		return nil, fmt.Errorf("persist ML-KEM-1024 fingerprint: %w", err)
	}
	return kp, nil
}
