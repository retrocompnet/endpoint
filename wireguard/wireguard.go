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
	"net/netip"
	"os"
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

	// DefaultListenPort is the default fixed UDP listen port for the local
	// WireGuard interface (wg0).
	DefaultListenPort uint16 = 51820

	// DefaultPersistentKeepaliveSeconds is the default WireGuard
	// PersistentKeepalive interval applied to peers that require keepalives.
	DefaultPersistentKeepaliveSeconds uint16 = 25
)

var overlayRouteSubnets = []string{
	"10.253.0.0/16",
	"10.128.0.0/10",
	"10.254.0.0/16",
}

// PeerConfig holds the reconciled WireGuard configuration for a single remote peer.
type PeerConfig struct {
	NodeID           uint64
	PublicKey        [32]byte
	PresharedKey     [32]byte
	AllowedIPs       []uint32
	Endpoints        []string
	RelayRegion      string
	KeepaliveSeconds uint16
}

// ReconcileOptions controls per-peer WireGuard reconciliation behavior.
type ReconcileOptions struct {
	// LazyKeepalive enables PersistentKeepalive only for peers present and true
	// in ActivePeers, leaving idle peers at 0 to eliminate idle keepalive traffic.
	LazyKeepalive bool
	// ActivePeers identifies peers currently considered active when LazyKeepalive
	// is true.
	ActivePeers map[[32]byte]bool
	// KeepaliveSeconds overrides DefaultPersistentKeepaliveSeconds (25) for peers
	// that receive a keepalive. Zero uses DefaultPersistentKeepaliveSeconds.
	KeepaliveSeconds uint16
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
	// EnsureInterface idempotently creates the WireGuard interface, assigns
	// mgmtIP/32 (when valid), brings the link up, and installs overlay routes.
	EnsureInterface(mgmtIP uint32) error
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
// sorted by NodeID ascending with eager DefaultPersistentKeepaliveSeconds.
func Reconcile(kt *rcnpb.KeyTable, selfPubKey [32]byte) ([]PeerConfig, error) {
	return ReconcileWithOptions(kt, selfPubKey, ReconcileOptions{})
}

// ReconcileWithOptions validates kt via keytable.ValidateKeyTable, excludes the
// peer matching selfPubKey, configures per-peer KeepaliveSeconds according to
// opts, and returns the remaining remote peers deterministically sorted by
// NodeID ascending.
func ReconcileWithOptions(kt *rcnpb.KeyTable, selfPubKey [32]byte, opts ReconcileOptions) ([]PeerConfig, error) {
	if err := keytable.ValidateKeyTable(kt); err != nil {
		return nil, err
	}

	keepalive := opts.KeepaliveSeconds
	if keepalive == 0 {
		keepalive = DefaultPersistentKeepaliveSeconds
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
			if ep == nil || !isValidEndpointHost(ep.Host) || ep.Port == 0 || ep.Port > 65535 {
				return nil, fmt.Errorf("%w: node %d", keytable.ErrInvalidUnderlay, p.NodeId)
			}
			endpoints = append(endpoints, net.JoinHostPort(ep.Host, strconv.FormatUint(uint64(ep.Port), 10)))
		}

		var peerKeepalive uint16
		if !opts.LazyKeepalive || opts.ActivePeers[pubKey] {
			peerKeepalive = keepalive
		}

		peers = append(peers, PeerConfig{
			NodeID:           p.NodeId,
			PublicKey:        pubKey,
			AllowedIPs:       allowed,
			Endpoints:        endpoints,
			RelayRegion:      p.RelayRegion,
			KeepaliveSeconds: peerKeepalive,
		})
	}

	slices.SortFunc(peers, func(a, b PeerConfig) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})
	return peers, nil
}

// ReconcileSelfMgmtIP extracts the local endpoint's management IPv4 address
// (10.253.0.0/16) from kt by matching selfPubKey.
func ReconcileSelfMgmtIP(kt *rcnpb.KeyTable, selfPubKey [32]byte) (uint32, bool) {
	if kt == nil || selfPubKey == ([32]byte{}) {
		return 0, false
	}
	for _, p := range kt.Peers {
		if p == nil || len(p.WgPublicKey) != keytable.WGKeySize || p.MgmtIp == nil {
			continue
		}
		var pub [32]byte
		copy(pub[:], p.WgPublicKey)
		if pub == selfPubKey && keytable.IsMgmtIP(p.MgmtIp.Address) {
			return p.MgmtIp.Address, true
		}
	}
	return 0, false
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
		NodeID:           p.NodeID,
		PublicKey:        p.PublicKey,
		PresharedKey:     p.PresharedKey,
		AllowedIPs:       append([]uint32(nil), p.AllowedIPs...),
		Endpoints:        append([]string(nil), p.Endpoints...),
		RelayRegion:      p.RelayRegion,
		KeepaliveSeconds: p.KeepaliveSeconds,
	}
}

var _ Backend = (*MemoryBackend)(nil)

// MemoryBackend is a concurrency-safe in-memory Backend implementation backed
// by real crypto/ecdh X25519 key generation. The zero value is ready for use.
// When constructed via NewPersistentMemoryBackend with a non-nil database,
// EnsureKeyPair persists and reloads the local X25519 keypair across restarts.
type MemoryBackend struct {
	db                   *db.Database
	mu                   sync.RWMutex
	hasKey               bool
	privKey              *ecdh.PrivateKey
	pubKey               [32]byte
	peers                []PeerConfig
	mgmtIP               uint32
	applyCount           int
	purgeCount           int
	ensureInterfaceCount int
}

// NewMemoryBackend returns an initialized pure in-memory MemoryBackend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{}
}

// NewPersistentMemoryBackend returns a MemoryBackend that persists its local
// X25519 keypair in database under PrivateKeySettingKey and PublicKeySettingKey
// so restarts retain their WireGuard identity. If database is nil, it behaves
// identically to NewMemoryBackend.
func NewPersistentMemoryBackend(database *db.Database) *MemoryBackend {
	return &MemoryBackend{db: database}
}

// EnsureKeyPair loads or generates a real X25519 keypair on first call and
// returns the cached 32-byte public key on subsequent calls. When backed by a
// database, the keypair is persisted under wg0.private_key and wg0.public_key.
func (b *MemoryBackend) EnsureKeyPair() ([32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.hasKey {
		return b.pubKey, nil
	}
	if b.db != nil {
		priv, _, pub, err := ensureKeyPairInDB(b.db)
		if err != nil {
			return [32]byte{}, err
		}
		b.privKey = priv
		b.pubKey = pub
		b.hasKey = true
		return pub, nil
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

// PrivateKey returns the loaded 32-byte X25519 static private key and true
// after EnsureKeyPair has succeeded, or the zero key and false before then.
func (b *MemoryBackend) PrivateKey() ([32]byte, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if !b.hasKey || b.privKey == nil {
		return [32]byte{}, false
	}
	var priv [32]byte
	copy(priv[:], b.privKey.Bytes())
	return priv, true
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

// EnsureInterface records mgmtIP and increments the interface-ensure counter.
func (b *MemoryBackend) EnsureInterface(mgmtIP uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.mgmtIP = mgmtIP
	b.ensureInterfaceCount++
	return nil
}

// InterfaceMgmtIP returns the most recent management IP passed to EnsureInterface.
func (b *MemoryBackend) InterfaceMgmtIP() uint32 {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.mgmtIP
}

// EnsureInterfaceCount returns the number of EnsureInterface calls completed so far.
func (b *MemoryBackend) EnsureInterfaceCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return b.ensureInterfaceCount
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
// endpoints. It persists the local X25519 keypair in SQLite, provisions the
// kernel interface via `ip`, and synchronizes peer state via `wg syncconf`
// using a mode-0600 temporary configuration file.
type WGCommandBackend struct {
	iface       string
	db          *db.Database
	wgBinary    string
	ipBinary    string
	runSyncConf func(iface, config string) error
	runIP       func(args ...string) error

	mu         sync.Mutex
	listenPort uint16
	hasKey     bool
	privKey    [32]byte
}

// NewWGCommandBackend constructs a WGCommandBackend managing iface and storing
// keys in database. The WireGuard UDP listen port defaults to DefaultListenPort.
func NewWGCommandBackend(iface string, database *db.Database) (*WGCommandBackend, error) {
	if iface == "" {
		return nil, errors.New("wireguard: interface name is required")
	}
	if database == nil {
		return nil, errors.New("wireguard: database is required")
	}
	b := &WGCommandBackend{
		iface:      iface,
		db:         database,
		wgBinary:   "wg",
		ipBinary:   "ip",
		listenPort: DefaultListenPort,
	}
	b.runSyncConf = b.execSyncConf
	b.runIP = b.execIP
	return b, nil
}

// SetListenPort configures the UDP ListenPort emitted in `[Interface]` during
// ApplyPeers. A zero port omits ListenPort from the rendered configuration.
func (b *WGCommandBackend) SetListenPort(port uint16) {
	b.mu.Lock()
	b.listenPort = port
	b.mu.Unlock()
}

// EnsureInterface idempotently creates the kernel WireGuard interface, assigns
// mgmtIP/32 (when mgmtIP lies in 10.253.0.0/16), brings the link up, and
// installs routes for all three RCN overlay subnets.
func (b *WGCommandBackend) EnsureInterface(mgmtIP uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.runIP("link", "add", b.iface, "type", "wireguard"); err != nil {
		if !isFileExistsError(err) {
			return fmt.Errorf("create wireguard interface %s: %w", b.iface, err)
		}
	}
	if keytable.IsMgmtIP(mgmtIP) {
		cidr := keytable.FormatIPv4(mgmtIP) + "/32"
		if err := b.runIP("addr", "replace", cidr, "dev", b.iface); err != nil {
			return fmt.Errorf("assign management IP %s on %s: %w", cidr, b.iface, err)
		}
	}
	if err := b.runIP("link", "set", "up", "dev", b.iface); err != nil {
		return fmt.Errorf("bring up interface %s: %w", b.iface, err)
	}
	for _, subnet := range overlayRouteSubnets {
		if err := b.runIP("route", "replace", subnet, "dev", b.iface); err != nil {
			return fmt.Errorf("install route %s on %s: %w", subnet, b.iface, err)
		}
	}
	return nil
}

func isFileExistsError(err error) bool {
	if errors.Is(err, os.ErrExist) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "file exists")
}

func (b *WGCommandBackend) execIP(args ...string) error {
	cmd := exec.Command(b.ipBinary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w (output: %s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnsureKeyPair loads the base64-encoded X25519 private key from SQLite or
// generates and persists a new keypair under wg0.private_key and wg0.public_key.
func (b *WGCommandBackend) EnsureKeyPair() ([32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	_, pubKey, err := b.ensureKeyPairLocked()
	return pubKey, err
}

// PrivateKey returns the loaded 32-byte X25519 static private key and true
// after EnsureKeyPair has succeeded, or the zero key and false before then.
func (b *WGCommandBackend) PrivateKey() ([32]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.hasKey {
		return [32]byte{}, false
	}
	return b.privKey, true
}

func (b *WGCommandBackend) ensureKeyPairLocked() (string, [32]byte, error) {
	priv, privB64, pub, err := ensureKeyPairInDB(b.db)
	if err != nil {
		return "", [32]byte{}, err
	}
	copy(b.privKey[:], priv.Bytes())
	b.hasKey = true
	return privB64, pub, nil
}

func ensureKeyPairInDB(database *db.Database) (*ecdh.PrivateKey, string, [32]byte, error) {
	rawPriv, _, err := database.GetKeyStringStrict(PrivateKeySettingKey)
	if err != nil {
		return nil, "", [32]byte{}, fmt.Errorf("read stored private key: %w", err)
	}
	privB64 := strings.TrimSpace(rawPriv)
	if privB64 != "" {
		privBytes, err := base64.StdEncoding.DecodeString(privB64)
		if err != nil {
			return nil, "", [32]byte{}, fmt.Errorf("decode stored private key: %w", err)
		}
		priv, err := ecdh.X25519().NewPrivateKey(privBytes)
		if err != nil {
			return nil, "", [32]byte{}, fmt.Errorf("parse stored X25519 private key: %w", err)
		}
		var pub [32]byte
		copy(pub[:], priv.PublicKey().Bytes())
		wantPubB64 := base64.StdEncoding.EncodeToString(pub[:])
		storedPub, _, err := database.GetKeyStringStrict(PublicKeySettingKey)
		if err != nil {
			return nil, "", [32]byte{}, fmt.Errorf("read stored public key: %w", err)
		}
		if strings.TrimSpace(storedPub) != wantPubB64 {
			if err := database.PutKey(PublicKeySettingKey, wantPubB64); err != nil {
				return nil, "", [32]byte{}, fmt.Errorf("persist public key: %w", err)
			}
		}
		return priv, privB64, pub, nil
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", [32]byte{}, fmt.Errorf("generate X25519 keypair: %w", err)
	}
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())

	privB64 = base64.StdEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.StdEncoding.EncodeToString(pub[:])
	if err := database.PutKey(PrivateKeySettingKey, privB64); err != nil {
		return nil, "", [32]byte{}, fmt.Errorf("persist private key: %w", err)
	}
	if err := database.PutKey(PublicKeySettingKey, pubB64); err != nil {
		return nil, "", [32]byte{}, fmt.Errorf("persist public key: %w", err)
	}
	return priv, privB64, pub, nil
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
	cfg := RenderWGConfig(privB64, b.listenPort, peers)
	return b.runSyncConf(b.iface, cfg)
}

// PurgeAllPeers removes all remote peers from the WireGuard interface by
// applying an empty peer configuration.
func (b *WGCommandBackend) PurgeAllPeers() error {
	return b.ApplyPeers(nil)
}

func (b *WGCommandBackend) execSyncConf(iface, config string) error {
	tmpFile, err := os.CreateTemp("", "rcn-wg-*.conf")
	if err != nil {
		return fmt.Errorf("create temp wg config: %w", err)
	}
	tmpName := tmpFile.Name()
	defer func() {
		// Overwrite key material with zeros before unlinking the temp file.
		if f, openErr := os.OpenFile(tmpName, os.O_WRONLY, 0); openErr == nil {
			if len(config) > 0 {
				_, _ = f.Write(make([]byte, len(config))) // Best-effort zeroing before unlink.
			}
			_ = f.Close() // Best-effort close before unlink.
		}
		_ = os.Remove(tmpName) // Best-effort cleanup of temp file.
	}()

	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = tmpFile.Close() // Best-effort close on chmod failure.
		return fmt.Errorf("chmod temp wg config: %w", err)
	}
	if _, err := tmpFile.WriteString(config); err != nil {
		_ = tmpFile.Close() // Best-effort close on write failure.
		return fmt.Errorf("write temp wg config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp wg config: %w", err)
	}

	cmd := exec.Command(b.wgBinary, "syncconf", iface, tmpName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg syncconf %s: %w (output: %s)", iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderWGConfig renders a standard WireGuard `wg syncconf` INI configuration
// containing the local PrivateKey, optional ListenPort (emitted whenever
// listenPort > 0), and one [Peer] section per peer, with every AllowedIP
// formatted as an explicit /32 CIDR.
func RenderWGConfig(privKeyB64 string, listenPort uint16, peers []PeerConfig) string {
	sorted := ClonePeerConfigs(peers)
	slices.SortFunc(sorted, func(a, b PeerConfig) int {
		return cmp.Compare(a.NodeID, b.NodeID)
	})

	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = ")
	sb.WriteString(privKeyB64)
	sb.WriteByte('\n')
	if listenPort > 0 {
		sb.WriteString("ListenPort = ")
		sb.WriteString(strconv.FormatUint(uint64(listenPort), 10))
		sb.WriteByte('\n')
	}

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
		for _, ep := range p.Endpoints {
			if isValidEndpointAddr(ep) {
				sb.WriteString("Endpoint = ")
				sb.WriteString(ep)
				sb.WriteByte('\n')
				break
			}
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
		if p.KeepaliveSeconds > 0 {
			sb.WriteString("PersistentKeepalive = ")
			sb.WriteString(strconv.FormatUint(uint64(p.KeepaliveSeconds), 10))
			sb.WriteByte('\n')
		}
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

	rawSeed, _, err := database.GetKeyStringStrict(MLKEMSeedSettingKey)
	if err != nil {
		return nil, fmt.Errorf("read stored ML-KEM-1024 seed: %w", err)
	}
	seedB64 := strings.TrimSpace(rawSeed)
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
		storedFP, _, err := database.GetKeyStringStrict(MLKEMFingerprintSettingKey)
		if err != nil {
			return nil, fmt.Errorf("read stored ML-KEM-1024 fingerprint: %w", err)
		}
		if strings.TrimSpace(storedFP) != wantFP {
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

// isValidEndpointHost reports whether host is a valid IPv4/IPv6 literal
// (without zone identifier) or a valid RFC-1123 ASCII hostname. Control
// characters, whitespace, brackets, and non-ASCII bytes are rejected to
// prevent INI injection into `wg syncconf`.
func isValidEndpointHost(host string) bool {
	if host == "" {
		return false
	}
	for i := range len(host) {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == '[' || c == ']' {
			return false
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return keytable.ValidateUnderlayHost(host) == nil
}

func isValidEndpointAddr(ep string) bool {
	if ep == "" {
		return false
	}
	for i := range len(ep) {
		c := ep[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return false
	}
	if !isValidEndpointHost(host) {
		return false
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portStr {
		return false
	}
	return true
}
