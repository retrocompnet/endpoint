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

package pqdaemon

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

const (
	// DefaultRotateInterval is the default period between pairwise ML-KEM-1024
	// WireGuard PresharedKey rotations.
	DefaultRotateInterval = 2 * time.Minute

	// DefaultPendingTTL is the default lifetime of an unacknowledged initiator
	// handshake session before it expires.
	DefaultPendingTTL = 30 * time.Second

	// DefaultPeerUDPPort is the default UDP port peers listen on for PQ PSK
	// handshakes when AddrResolver is not overridden.
	DefaultPeerUDPPort uint16 = 51821

	// DefaultActivePeerTTL is the default duration a peer stays active after
	// MarkPeerActive when LazyRotation is enabled.
	DefaultActivePeerTTL = 15 * time.Minute

	// DefaultRotationJitterFraction is the default +/- fractional jitter applied
	// when rescheduling per-peer staggered rotations.
	DefaultRotationJitterFraction = 0.15

	readDeadlineInterval   = 50 * time.Millisecond
	maxInitialRetryPeriod  = 100 * time.Millisecond
	initialRetryBase       = 200 * time.Millisecond
	maxInitialBackoff      = 10 * time.Second
	maxInitialBatch        = 8
	initialBurstStep       = 25 * time.Millisecond
	staggeredAutoThreshold = time.Second
	mlkemFetchTimeout      = 5 * time.Second
	mlkemFetchFailCooldown = 5 * time.Second
	udpReadBufferSize      = AuthenticatedMessageSize + 64
	authKeyDomain          = "rcn-pqpsk-auth-v1"
	replayWindowSize       = 256
	maxValidSessionID      = math.MaxUint64 / 2
)

// Daemon sentinel errors.
var (
	ErrInvalidSelfWGPub    = errors.New("pqdaemon: self WireGuard public key must be non-zero")
	ErrInvalidSelfWGPriv   = errors.New("pqdaemon: self WireGuard private key does not match public key")
	ErrUnknownPeer         = errors.New("pqdaemon: sender or target peer is not authorized")
	ErrInvalidEpoch        = errors.New("pqdaemon: epoch must match active key table epoch")
	ErrNoPendingSession    = errors.New("pqdaemon: no matching unexpired pending session")
	ErrMLKEMKeyUnavailable = errors.New("pqdaemon: peer ML-KEM public key is unavailable")
	ErrInvalidAuthTag      = errors.New("pqdaemon: invalid or missing message authentication tag")
	ErrInvalidInitiator    = errors.New("pqdaemon: sender is not the deterministic initiator for this peer pair")
	ErrReplayedInit        = errors.New("pqdaemon: replayed init session")
	ErrSenderMismatch      = errors.New("pqdaemon: relayed sender does not match packet SenderWGPub")
)

// PeerTarget holds the verified ML-KEM-1024 material and resolved UDP address
// for one authorized remote peer.
type PeerTarget struct {
	NodeID          uint64
	WGPublicKey     [keytable.WGKeySize]byte
	MLKEMPubKey     *mlkem.EncapsulationKey1024
	MLKEMCommitment [pqpsk.CommitmentSize]byte
	UDPAddr         string
}

// Config configures a Daemon instance.
type Config struct {
	SelfWGPub                    [keytable.WGKeySize]byte
	SelfWGPriv                   [keytable.WGKeySize]byte
	AllowInsecureUnauthenticated bool
	SelfMLKEM                    *pqpsk.KeyPair
	RotateInterval               time.Duration
	PendingTTL                   time.Duration
	PeerUDPPort                  uint16
	AddrResolver                 func(peer *rcnpb.PeerRecord) string
	SendPacket                   func(peerWGPub [keytable.WGKeySize]byte, directAddr string, pkt []byte) error
	OnPSKUpdated                 func(peerWGPub [keytable.WGKeySize]byte, psk [pqpsk.PSKSize]byte)
	Now                          func() time.Time
	FetchMLKEMKey                func(ctx context.Context, nodeID uint64, wgPub [32]byte) ([]byte, error)
	LazyRotation                 bool
	ActivePeerTTL                time.Duration
	StaggeredRotation            bool
	RotationJitterFraction       float64
}

type cachedMLKEMKey struct {
	commitment [pqpsk.CommitmentSize]byte
	ek         *mlkem.EncapsulationKey1024
}

type mlkemFetchFailure struct {
	commitment [pqpsk.CommitmentSize]byte
	retryAfter time.Time
	failures   int
	err        error
}

type installedSession struct {
	epoch     uint64
	sessionID uint64
}

// DaemonStats is a snapshot of packet and handshake counters observed by a Daemon.
type DaemonStats struct {
	InitsSent          uint64
	InitsHandled       uint64
	RespsHandled       uint64
	PacketsDropped     uint64
	RotationsCompleted uint64
}

type pendingSession struct {
	sessionID uint64
	epoch     uint64
	ss        []byte
	createdAt time.Time
	expiresAt time.Time
}

// peerReplayWindow implements a 256-bit RFC 6479 / WireGuard-style sliding
// monotonic anti-replay window per peer within each KeyTable epoch.
type peerReplayWindow struct {
	epoch        uint64
	maxSessionID uint64
	bitmap       [4]uint64
}

func (w *peerReplayWindow) canAccept(epoch, sessionID uint64) bool {
	if sessionID == 0 || sessionID > maxValidSessionID {
		return false
	}
	if w == nil || w.maxSessionID == 0 {
		return true
	}
	if epoch < w.epoch {
		return false
	}
	if epoch > w.epoch {
		return true
	}
	if sessionID > w.maxSessionID {
		return true
	}
	diff := w.maxSessionID - sessionID
	if diff >= replayWindowSize {
		return false
	}
	return (w.bitmap[diff/64] & (uint64(1) << (diff % 64))) == 0
}

func (w *peerReplayWindow) accept(epoch, sessionID uint64) bool {
	if !w.canAccept(epoch, sessionID) {
		return false
	}
	if w.maxSessionID == 0 || epoch > w.epoch {
		w.epoch = epoch
		w.maxSessionID = sessionID
		w.bitmap = [4]uint64{1, 0, 0, 0}
		return true
	}
	if sessionID > w.maxSessionID {
		shift := sessionID - w.maxSessionID
		if shift >= replayWindowSize {
			w.bitmap = [4]uint64{1, 0, 0, 0}
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			for i := len(w.bitmap) - 1; i >= 0; i-- {
				src := i - wordShift
				if src < 0 {
					w.bitmap[i] = 0
					continue
				}
				val := w.bitmap[src] << bitShift
				if bitShift > 0 && src-1 >= 0 {
					val |= w.bitmap[src-1] >> (64 - bitShift)
				}
				w.bitmap[i] = val
			}
			w.bitmap[0] |= 1
		}
		w.maxSessionID = sessionID
		return true
	}
	diff := w.maxSessionID - sessionID
	w.bitmap[diff/64] |= uint64(1) << (diff % 64)
	return true
}

// Daemon executes direct peer-to-peer ML-KEM-1024 WireGuard PresharedKey
// handshakes over UDP for peers authorized by the latest verified KeyTable.
// All exported methods are safe for concurrent use.
type Daemon struct {
	selfWGPub              [keytable.WGKeySize]byte
	selfWGPriv             *ecdh.PrivateKey
	selfMLKEM              *pqpsk.KeyPair
	selfCommit             [pqpsk.CommitmentSize]byte
	rotateInterval         time.Duration
	pendingTTL             time.Duration
	peerUDPPort            uint16
	addrResolver           func(peer *rcnpb.PeerRecord) string
	sendPacket             func(peerWGPub [keytable.WGKeySize]byte, directAddr string, pkt []byte) error
	onPSKUpdated           func(peerWGPub [keytable.WGKeySize]byte, psk [pqpsk.PSKSize]byte)
	now                    func() time.Time
	fetchMLKEMKey          func(ctx context.Context, nodeID uint64, wgPub [32]byte) ([]byte, error)
	lazyRotation           bool
	activePeerTTL          time.Duration
	staggeredRotation      bool
	rotationJitterFraction float64

	rotateWake chan struct{}

	// callbackMu serializes OnPSKUpdated deliveries against UpdateKeyTable and
	// PurgeAll so a revoked/purged peer's PSK or an out-of-order stale PSK can
	// never be delivered to WireGuard. Lock order: callbackMu -> mu.
	callbackMu sync.Mutex

	mu                   sync.RWMutex
	currentEpoch         uint64
	purgedEpoch          uint64
	peers                map[[keytable.WGKeySize]byte]*PeerTarget
	psks                 map[[keytable.WGKeySize]byte][pqpsk.PSKSize]byte
	pending              map[[keytable.WGKeySize]byte]*pendingSession
	seenInits            map[[keytable.WGKeySize]byte]*peerReplayWindow
	lastInstalledSession map[[keytable.WGKeySize]byte]installedSession
	mlkemCache           map[[keytable.WGKeySize]byte]cachedMLKEMKey
	mlkemFetchFail       map[[keytable.WGKeySize]byte]mlkemFetchFailure
	activeUntil          map[[keytable.WGKeySize]byte]time.Time
	nextRotateAt         map[[keytable.WGKeySize]byte]time.Time
	initialNextAt        map[[keytable.WGKeySize]byte]time.Time
	initialBackoff       map[[keytable.WGKeySize]byte]time.Duration

	lastSessionID      atomic.Uint64
	initsSent          atomic.Uint64
	initsHandled       atomic.Uint64
	respsHandled       atomic.Uint64
	packetsDropped     atomic.Uint64
	rotationsCompleted atomic.Uint64
}

// New constructs a Daemon from cfg, applying defaults for omitted durations,
// peer UDP port, address resolver, and clock.
func New(cfg Config) (*Daemon, error) {
	if cfg.SelfWGPub == ([keytable.WGKeySize]byte{}) {
		return nil, ErrInvalidSelfWGPub
	}
	if cfg.SelfMLKEM == nil {
		return nil, pqpsk.ErrNilKeyPair
	}
	if cfg.ActivePeerTTL < 0 {
		return nil, fmt.Errorf("pqdaemon: active peer TTL must be non-negative, got %v", cfg.ActivePeerTTL)
	}
	if cfg.RotationJitterFraction < 0 || cfg.RotationJitterFraction >= 1 {
		return nil, fmt.Errorf("pqdaemon: rotation jitter fraction must be in [0, 1), got %v", cfg.RotationJitterFraction)
	}

	var selfWGPriv *ecdh.PrivateKey
	if cfg.SelfWGPriv != ([keytable.WGKeySize]byte{}) {
		priv, err := ecdh.X25519().NewPrivateKey(cfg.SelfWGPriv[:])
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSelfWGPriv, err)
		}
		if !bytes.Equal(priv.PublicKey().Bytes(), cfg.SelfWGPub[:]) {
			return nil, ErrInvalidSelfWGPriv
		}
		selfWGPriv = priv
	} else if !cfg.AllowInsecureUnauthenticated {
		return nil, fmt.Errorf("%w: self WireGuard private key is required", ErrInvalidSelfWGPriv)
	}

	rotateInterval := cfg.RotateInterval
	if rotateInterval <= 0 {
		rotateInterval = DefaultRotateInterval
	}
	pendingTTL := cfg.PendingTTL
	if pendingTTL <= 0 {
		pendingTTL = DefaultPendingTTL
	}
	peerUDPPort := cfg.PeerUDPPort
	if peerUDPPort == 0 {
		peerUDPPort = DefaultPeerUDPPort
	}
	addrResolver := cfg.AddrResolver
	if addrResolver == nil {
		addrResolver = defaultAddrResolver(peerUDPPort)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	activePeerTTL := cfg.ActivePeerTTL
	if activePeerTTL == 0 {
		activePeerTTL = DefaultActivePeerTTL
	}
	jitterFrac := cfg.RotationJitterFraction
	if jitterFrac == 0 {
		jitterFrac = DefaultRotationJitterFraction
	}
	staggered := cfg.StaggeredRotation || rotateInterval >= staggeredAutoThreshold

	return &Daemon{
		selfWGPub:              cfg.SelfWGPub,
		selfWGPriv:             selfWGPriv,
		selfMLKEM:              cfg.SelfMLKEM,
		selfCommit:             cfg.SelfMLKEM.CommitmentSHA256(),
		rotateInterval:         rotateInterval,
		pendingTTL:             pendingTTL,
		peerUDPPort:            peerUDPPort,
		addrResolver:           addrResolver,
		sendPacket:             cfg.SendPacket,
		onPSKUpdated:           cfg.OnPSKUpdated,
		now:                    nowFn,
		fetchMLKEMKey:          cfg.FetchMLKEMKey,
		lazyRotation:           cfg.LazyRotation,
		activePeerTTL:          activePeerTTL,
		staggeredRotation:      staggered,
		rotationJitterFraction: jitterFrac,
		rotateWake:             make(chan struct{}, 1),
		peers:                  make(map[[keytable.WGKeySize]byte]*PeerTarget),
		psks:                   make(map[[keytable.WGKeySize]byte][pqpsk.PSKSize]byte),
		pending:                make(map[[keytable.WGKeySize]byte]*pendingSession),
		seenInits:              make(map[[keytable.WGKeySize]byte]*peerReplayWindow),
		lastInstalledSession:   make(map[[keytable.WGKeySize]byte]installedSession),
		mlkemCache:             make(map[[keytable.WGKeySize]byte]cachedMLKEMKey),
		mlkemFetchFail:         make(map[[keytable.WGKeySize]byte]mlkemFetchFailure),
		activeUntil:            make(map[[keytable.WGKeySize]byte]time.Time),
		nextRotateAt:           make(map[[keytable.WGKeySize]byte]time.Time),
		initialNextAt:          make(map[[keytable.WGKeySize]byte]time.Time),
		initialBackoff:         make(map[[keytable.WGKeySize]byte]time.Duration),
	}, nil
}

func defaultAddrResolver(port uint16) func(peer *rcnpb.PeerRecord) string {
	portStr := strconv.FormatUint(uint64(port), 10)
	return func(peer *rcnpb.PeerRecord) string {
		if peer == nil {
			return ""
		}
		for _, ep := range peer.UnderlayEndpoints {
			if ep != nil && ep.Host != "" {
				return net.JoinHostPort(ep.Host, portStr)
			}
		}
		if peer.MgmtIp != nil && peer.MgmtIp.Address != 0 {
			return net.JoinHostPort(keytable.FormatIPv4(peer.MgmtIp.Address), portStr)
		}
		return ""
	}
}

// UpdateKeyTable validates kt, updates the authorized peer map and current epoch,
// immediately deletes and zeroes PSKs, cached ML-KEM keys, and pending handshakes
// for any peer no longer authorized (or whose ML-KEM commitment changed), and
// wakes the rotation loop when eligible peers need scheduling or handshake.
func (d *Daemon) UpdateKeyTable(kt *rcnpb.KeyTable) error {
	if err := keytable.ValidateKeyTable(kt); err != nil {
		return fmt.Errorf("validate key table: %w", err)
	}

	nextPeers := make(map[[keytable.WGKeySize]byte]*PeerTarget, len(kt.Peers))
	selfPresent := false
	for _, p := range kt.Peers {
		var wgPub [keytable.WGKeySize]byte
		copy(wgPub[:], p.WgPublicKey)
		if wgPub == d.selfWGPub {
			selfPresent = true
			continue
		}
		if len(p.MlkemPubkeySha256) != pqpsk.CommitmentSize {
			continue
		}
		var commit [pqpsk.CommitmentSize]byte
		copy(commit[:], p.MlkemPubkeySha256)

		var ek *mlkem.EncapsulationKey1024
		switch {
		case len(p.MlkemPublicKey) == pqpsk.MLKEM1024PublicKeySize:
			verified, err := pqpsk.VerifyCommitment(p.MlkemPublicKey, commit)
			if err != nil {
				continue
			}
			ek = verified
		case p.MlkemKeyRegistered && len(p.MlkemPublicKey) == 0:
			// Compact broadcast peer: fetch and verify on demand via FetchMLKEMKey.
		default:
			continue
		}

		nextPeers[wgPub] = &PeerTarget{
			NodeID:          p.NodeId,
			WGPublicKey:     wgPub,
			MLKEMPubKey:     ek,
			MLKEMCommitment: commit,
			UDPAddr:         d.addrResolver(p),
		}
	}
	if !selfPresent {
		clear(nextPeers)
	}

	now := d.now()
	wallNow := time.Now()
	shouldWake := false
	d.callbackMu.Lock()
	d.mu.Lock()
	if kt.Epoch < d.currentEpoch || (d.purgedEpoch > 0 && kt.Epoch <= d.purgedEpoch) {
		minEpoch := max(d.currentEpoch, d.purgedEpoch)
		d.mu.Unlock()
		d.callbackMu.Unlock()
		return fmt.Errorf("%w: got %d, min allowed %d", keytable.ErrEpochRollback, kt.Epoch, minEpoch)
	}
	epochAdvanced := kt.Epoch > d.currentEpoch
	for wgPub, cached := range d.mlkemCache {
		next, stillAuthorized := nextPeers[wgPub]
		if !stillAuthorized || next.MLKEMCommitment != cached.commitment {
			delete(d.mlkemCache, wgPub)
		}
	}
	for wgPub, failed := range d.mlkemFetchFail {
		next, stillAuthorized := nextPeers[wgPub]
		if !stillAuthorized || next.MLKEMCommitment != failed.commitment {
			delete(d.mlkemFetchFail, wgPub)
		}
	}

	for wgPub, next := range nextPeers {
		if next.MLKEMPubKey == nil {
			if cached, ok := d.mlkemCache[wgPub]; ok && cached.commitment == next.MLKEMCommitment {
				next.MLKEMPubKey = cached.ek
			}
		}

		prev, existed := d.peers[wgPub]
		changed := !existed || prev.MLKEMCommitment != next.MLKEMCommitment || prev.UDPAddr != next.UDPAddr
		if d.staggeredRotation {
			if !existed || prev.MLKEMCommitment != next.MLKEMCommitment {
				d.nextRotateAt[wgPub] = now.Add(randomDurationIn(d.rotateInterval))
				d.initialNextAt[wgPub] = wallNow
				delete(d.initialBackoff, wgPub)
			} else if prev.UDPAddr != next.UDPAddr {
				if _, hasPSK := d.psks[wgPub]; !hasPSK {
					d.initialNextAt[wgPub] = wallNow
					delete(d.initialBackoff, wgPub)
				}
			}
		}
		if d.isPeerActiveLocked(wgPub, now) {
			if changed {
				shouldWake = true
			}
			if _, hasPSK := d.psks[wgPub]; !hasPSK {
				shouldWake = true
			}
		}
	}

	for wgPub := range d.psks {
		next, stillAuthorized := nextPeers[wgPub]
		prev := d.peers[wgPub]
		if !stillAuthorized || (prev != nil && prev.MLKEMCommitment != next.MLKEMCommitment) {
			d.psks[wgPub] = [pqpsk.PSKSize]byte{}
			delete(d.psks, wgPub)
		}
	}
	for wgPub, sess := range d.pending {
		next, stillAuthorized := nextPeers[wgPub]
		prev := d.peers[wgPub]
		if !stillAuthorized || (prev != nil && prev.MLKEMCommitment != next.MLKEMCommitment) || (epochAdvanced && sess.epoch != kt.Epoch) {
			clear(sess.ss)
			delete(d.pending, wgPub)
		}
	}
	for wgPub := range d.lastInstalledSession {
		next, stillAuthorized := nextPeers[wgPub]
		prev := d.peers[wgPub]
		if !stillAuthorized || (prev != nil && prev.MLKEMCommitment != next.MLKEMCommitment) {
			delete(d.lastInstalledSession, wgPub)
		}
	}
	for wgPub := range d.activeUntil {
		if _, stillAuthorized := nextPeers[wgPub]; !stillAuthorized {
			delete(d.activeUntil, wgPub)
		}
	}
	for wgPub := range d.nextRotateAt {
		if _, stillAuthorized := nextPeers[wgPub]; !stillAuthorized {
			delete(d.nextRotateAt, wgPub)
		}
	}
	for wgPub := range d.initialNextAt {
		if _, stillAuthorized := nextPeers[wgPub]; !stillAuthorized {
			delete(d.initialNextAt, wgPub)
		}
	}
	for wgPub := range d.initialBackoff {
		if _, stillAuthorized := nextPeers[wgPub]; !stillAuthorized {
			delete(d.initialBackoff, wgPub)
		}
	}
	for wgPub := range d.seenInits {
		if _, stillAuthorized := nextPeers[wgPub]; !stillAuthorized {
			delete(d.seenInits, wgPub)
		}
	}

	d.currentEpoch = kt.Epoch
	d.peers = nextPeers
	d.mu.Unlock()
	d.callbackMu.Unlock()

	if shouldWake {
		select {
		case d.rotateWake <- struct{}{}:
		default:
		}
	}
	return nil
}

// PurgeAll immediately clears and zeroes all active PSKs, pending handshakes,
// cached ML-KEM keys, active peer leases, rotation schedules, and authorized
// peers. Call this fail-closed when the active KeyTable lease expires.
func (d *Daemon) PurgeAll() {
	d.callbackMu.Lock()
	defer d.callbackMu.Unlock()

	d.mu.Lock()
	defer d.mu.Unlock()

	for wgPub := range d.psks {
		d.psks[wgPub] = [pqpsk.PSKSize]byte{}
		delete(d.psks, wgPub)
	}
	for wgPub, sess := range d.pending {
		clear(sess.ss)
		delete(d.pending, wgPub)
	}
	d.mlkemCache = make(map[[keytable.WGKeySize]byte]cachedMLKEMKey)
	d.mlkemFetchFail = make(map[[keytable.WGKeySize]byte]mlkemFetchFailure)
	d.activeUntil = make(map[[keytable.WGKeySize]byte]time.Time)
	d.nextRotateAt = make(map[[keytable.WGKeySize]byte]time.Time)
	d.initialNextAt = make(map[[keytable.WGKeySize]byte]time.Time)
	d.initialBackoff = make(map[[keytable.WGKeySize]byte]time.Duration)
	d.seenInits = make(map[[keytable.WGKeySize]byte]*peerReplayWindow)
	d.lastInstalledSession = make(map[[keytable.WGKeySize]byte]installedSession)
	d.peers = make(map[[keytable.WGKeySize]byte]*PeerTarget)
	if d.currentEpoch > d.purgedEpoch {
		d.purgedEpoch = d.currentEpoch
	}
	d.currentEpoch = 0
}

// MarkPeerActive marks peerWGPub as active for ActivePeerTTL when LazyRotation
// is enabled. If peerWGPub is already authorized and has no active PSK yet,
// MarkPeerActive wakes the rotation loop so a handshake can start promptly.
func (d *Daemon) MarkPeerActive(peerWGPub [keytable.WGKeySize]byte) {
	now := d.now()
	wallNow := time.Now()
	shouldWake := false

	d.mu.Lock()
	if _, authorized := d.peers[peerWGPub]; authorized {
		d.activeUntil[peerWGPub] = now.Add(d.activePeerTTL)
		if _, hasPSK := d.psks[peerWGPub]; !hasPSK {
			if d.staggeredRotation {
				d.nextRotateAt[peerWGPub] = now
				d.initialNextAt[peerWGPub] = wallNow
				delete(d.initialBackoff, peerWGPub)
			}
			shouldWake = true
		}
	}
	d.mu.Unlock()

	if shouldWake {
		select {
		case d.rotateWake <- struct{}{}:
		default:
		}
	}
}

// NextRotateAt returns the currently scheduled staggered rotation time for
// peerWGPub, if one has been assigned.
func (d *Daemon) NextRotateAt(peerWGPub [keytable.WGKeySize]byte) (time.Time, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	t, ok := d.nextRotateAt[peerWGPub]
	return t, ok
}

func (d *Daemon) isPeerActiveLocked(wgPub [keytable.WGKeySize]byte, now time.Time) bool {
	if !d.lazyRotation {
		return true
	}
	exp, ok := d.activeUntil[wgPub]
	return ok && !now.After(exp)
}

func (d *Daemon) resolvePeerMLKEMKey(
	ctx context.Context,
	peerWGPub [keytable.WGKeySize]byte,
	nodeID uint64,
	commit [pqpsk.CommitmentSize]byte,
	existing *mlkem.EncapsulationKey1024,
	minFailuresForCooldown int,
) (*mlkem.EncapsulationKey1024, error) {
	if existing != nil {
		return existing, nil
	}

	now := d.now()
	d.mu.RLock()
	if cached, ok := d.mlkemCache[peerWGPub]; ok && cached.commitment == commit && cached.ek != nil {
		d.mu.RUnlock()
		return cached.ek, nil
	}
	if minFailuresForCooldown > 0 {
		if failed, ok := d.mlkemFetchFail[peerWGPub]; ok &&
			failed.commitment == commit &&
			failed.failures >= minFailuresForCooldown &&
			now.Before(failed.retryAfter) {
			d.mu.RUnlock()
			if failed.err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMLKEMKeyUnavailable, failed.err)
			}
			return nil, ErrMLKEMKeyUnavailable
		}
	}
	d.mu.RUnlock()

	if d.fetchMLKEMKey == nil {
		return nil, ErrMLKEMKeyUnavailable
	}

	fetchCtx, cancel := context.WithTimeout(ctx, mlkemFetchTimeout)
	defer cancel()

	recordFailure := func(fetchErr error) {
		failNow := d.now()
		d.mu.Lock()
		curPeer, stillAuthorized := d.peers[peerWGPub]
		if stillAuthorized && curPeer.MLKEMCommitment == commit {
			failures := 1
			if prev, ok := d.mlkemFetchFail[peerWGPub]; ok && prev.commitment == commit {
				failures = prev.failures + 1
			}
			d.mlkemFetchFail[peerWGPub] = mlkemFetchFailure{
				commitment: commit,
				retryAfter: failNow.Add(mlkemFetchFailCooldown),
				failures:   failures,
				err:        fetchErr,
			}
		}
		d.mu.Unlock()
	}

	raw, err := d.fetchMLKEMKey(fetchCtx, nodeID, peerWGPub)
	if err != nil {
		fetchErr := fmt.Errorf("fetch ML-KEM key for node %d: %w", nodeID, err)
		recordFailure(fetchErr)
		return nil, fetchErr
	}
	ek, err := pqpsk.VerifyCommitment(raw, commit)
	if err != nil {
		verifyErr := fmt.Errorf("verify fetched ML-KEM key for node %d: %w", nodeID, err)
		recordFailure(verifyErr)
		return nil, verifyErr
	}

	d.mu.Lock()
	curPeer, stillAuthorized := d.peers[peerWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != commit {
		d.mu.Unlock()
		return nil, ErrUnknownPeer
	}
	delete(d.mlkemFetchFail, peerWGPub)
	d.mlkemCache[peerWGPub] = cachedMLKEMKey{
		commitment: commit,
		ek:         ek,
	}
	curPeer.MLKEMPubKey = ek
	d.mu.Unlock()
	return ek, nil
}

func derivePeerAuthKey(selfPriv *ecdh.PrivateKey, peerWGPub [keytable.WGKeySize]byte) ([sha256.Size]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerWGPub[:])
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("parse peer X25519 public key: %w", err)
	}
	shared, err := selfPriv.ECDH(pub)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("compute X25519 shared secret: %w", err)
	}
	defer clear(shared)

	h := sha256.New()
	_, _ = h.Write([]byte(authKeyDomain))
	_, _ = h.Write(shared)
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key, nil
}

func computeAuthTag(authKey [sha256.Size]byte, body []byte) [AuthTagSize]byte {
	mac := hmac.New(sha256.New, authKey[:])
	_, _ = mac.Write(body)
	var tag [AuthTagSize]byte
	mac.Sum(tag[:0])
	return tag
}

func (d *Daemon) encodeMessageForPeer(msg *Message, peerWGPub [keytable.WGKeySize]byte) ([]byte, error) {
	if d.selfWGPriv == nil {
		return EncodeMessage(msg)
	}
	authKey, err := derivePeerAuthKey(d.selfWGPriv, peerWGPub)
	if err != nil {
		return nil, err
	}
	defer func() { authKey = [sha256.Size]byte{} }()

	msg.Flags = FlagAuthenticated
	pkt, err := EncodeMessage(msg)
	if err != nil {
		return nil, err
	}
	tag := computeAuthTag(authKey, pkt[:MessageSize])
	msg.AuthTag = tag
	copy(pkt[MessageSize:AuthenticatedMessageSize], tag[:])
	return pkt, nil
}

func (d *Daemon) verifyPacketAuth(pkt []byte, msg *Message) error {
	if d.selfWGPriv == nil {
		// Fail closed if a packet claims authentication when we have no private
		// key configured to verify its AuthTag.
		if msg.Flags&FlagAuthenticated != 0 {
			return ErrInvalidAuthTag
		}
		return nil
	}
	if msg.Flags&FlagAuthenticated == 0 || len(pkt) != AuthenticatedMessageSize {
		return ErrInvalidAuthTag
	}
	authKey, err := derivePeerAuthKey(d.selfWGPriv, msg.SenderWGPub)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAuthTag, err)
	}
	defer func() { authKey = [sha256.Size]byte{} }()

	expected := computeAuthTag(authKey, pkt[:MessageSize])
	if !hmac.Equal(msg.AuthTag[:], expected[:]) {
		return ErrInvalidAuthTag
	}
	return nil
}

func (d *Daemon) notifyPSKUpdated(peerWGPub [keytable.WGKeySize]byte, psk [pqpsk.PSKSize]byte) {
	if d.onPSKUpdated == nil {
		return
	}
	d.callbackMu.Lock()
	defer d.callbackMu.Unlock()

	d.mu.RLock()
	_, authorized := d.peers[peerWGPub]
	curPSK, hasPSK := d.psks[peerWGPub]
	d.mu.RUnlock()
	if !authorized || !hasPSK || curPSK != psk {
		return
	}
	d.onPSKUpdated(peerWGPub, psk)
}

// HandleRelayedPacket verifies that the authenticated relay envelope sender
// matches the inner PQ PSK message's SenderWGPub before processing raw via
// HandlePacket.
func (d *Daemon) HandleRelayedPacket(sender [keytable.WGKeySize]byte, raw []byte) ([]byte, error) {
	msg, err := ParseMessage(raw)
	if err != nil {
		d.packetsDropped.Add(1)
		return nil, err
	}
	if sender == ([keytable.WGKeySize]byte{}) || msg.SenderWGPub != sender {
		d.packetsDropped.Add(1)
		return nil, ErrSenderMismatch
	}
	return d.HandlePacket(raw, nil)
}

// HandlePacket parses and processes a single incoming PQ PSK UDP datagram.
// Invalid, unauthorized, unauthenticated (when SelfWGPriv is configured),
// wrong-epoch, wrong-initiator, replayed, or expired datagrams are dropped
// cleanly with a non-nil error and nil reply.
func (d *Daemon) HandlePacket(pkt []byte, from net.Addr) ([]byte, error) {
	return d.handlePacket(context.Background(), pkt, from)
}

func (d *Daemon) handlePacket(ctx context.Context, pkt []byte, _ net.Addr) ([]byte, error) {
	msg, err := ParseMessage(pkt)
	if err != nil {
		d.packetsDropped.Add(1)
		return nil, err
	}
	if msg.Epoch == 0 {
		d.packetsDropped.Add(1)
		return nil, ErrInvalidEpoch
	}

	d.mu.RLock()
	peer, ok := d.peers[msg.SenderWGPub]
	currentEpoch := d.currentEpoch
	var (
		peerNodeID uint64
		peerEK     *mlkem.EncapsulationKey1024
		peerCommit [pqpsk.CommitmentSize]byte
	)
	if ok {
		peerNodeID = peer.NodeID
		peerEK = peer.MLKEMPubKey
		peerCommit = peer.MLKEMCommitment
	}
	d.mu.RUnlock()

	if !ok || msg.SenderWGPub == d.selfWGPub {
		d.packetsDropped.Add(1)
		return nil, ErrUnknownPeer
	}

	if err := d.verifyPacketAuth(pkt, msg); err != nil {
		d.packetsDropped.Add(1)
		return nil, err
	}

	if msg.Epoch != currentEpoch {
		d.packetsDropped.Add(1)
		return nil, ErrInvalidEpoch
	}

	selfID := pqpsk.PeerIdentity{
		WGPublicKey:     d.selfWGPub,
		MLKEMCommitment: d.selfCommit,
	}
	peerID := pqpsk.PeerIdentity{
		WGPublicKey:     msg.SenderWGPub,
		MLKEMCommitment: peerCommit,
	}

	switch msg.Type {
	case MsgTypeInit:
		return d.handleInit(ctx, msg, peerNodeID, peerEK, peerCommit, selfID, peerID)
	case MsgTypeResp:
		return nil, d.handleResp(msg, selfID, peerID)
	default:
		d.packetsDropped.Add(1)
		return nil, ErrInvalidMessageType
	}
}

func (d *Daemon) handleInit(
	ctx context.Context,
	msg *Message,
	peerNodeID uint64,
	peerEK *mlkem.EncapsulationKey1024,
	peerCommit [pqpsk.CommitmentSize]byte,
	selfID, peerID pqpsk.PeerIdentity,
) ([]byte, error) {
	if bytes.Compare(msg.SenderWGPub[:], d.selfWGPub[:]) >= 0 {
		d.packetsDropped.Add(1)
		return nil, ErrInvalidInitiator
	}
	if msg.SessionID == 0 || msg.SessionID > maxValidSessionID {
		d.packetsDropped.Add(1)
		return nil, ErrReplayedInit
	}

	// Enforce and commit the anti-replay window BEFORE any on-demand ML-KEM
	// key fetch or KEM work so replayed Init packets can never trigger repeated
	// GetPeerMLKEMKey RPCs or stall the UDP receive loop.
	d.mu.Lock()
	curPeer, stillAuthorized := d.peers[msg.SenderWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != peerCommit {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return nil, ErrUnknownPeer
	}
	if msg.Epoch != d.currentEpoch {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return nil, ErrInvalidEpoch
	}
	if peerEK == nil {
		if curPeer.MLKEMPubKey != nil {
			peerEK = curPeer.MLKEMPubKey
		} else if cached, ok := d.mlkemCache[msg.SenderWGPub]; ok && cached.commitment == peerCommit {
			peerEK = cached.ek
		}
	}
	win := d.seenInits[msg.SenderWGPub]
	if win == nil {
		win = &peerReplayWindow{}
		d.seenInits[msg.SenderWGPub] = win
	}
	if !win.accept(msg.Epoch, msg.SessionID) {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return nil, ErrReplayedInit
	}
	d.mu.Unlock()

	if peerEK == nil {
		var resolveErr error
		peerEK, resolveErr = d.resolvePeerMLKEMKey(ctx, msg.SenderWGPub, peerNodeID, peerCommit, nil, 1)
		if resolveErr != nil {
			d.packetsDropped.Add(1)
			return nil, resolveErr
		}
	}

	respCT, psk, err := pqpsk.Respond(d.selfMLKEM, peerEK, msg.Ciphertext[:], selfID, peerID, msg.Epoch)
	if err != nil {
		d.packetsDropped.Add(1)
		return nil, err
	}

	respMsg := &Message{
		Version:     ProtocolVersion,
		Type:        MsgTypeResp,
		Flags:       0,
		Epoch:       msg.Epoch,
		SessionID:   msg.SessionID,
		SenderWGPub: d.selfWGPub,
	}
	copy(respMsg.Ciphertext[:], respCT)

	reply, err := d.encodeMessageForPeer(respMsg, msg.SenderWGPub)
	if err != nil {
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return nil, err
	}

	d.mu.Lock()
	curPeer, stillAuthorized = d.peers[msg.SenderWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != peerID.MLKEMCommitment {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return nil, ErrUnknownPeer
	}
	if msg.Epoch != d.currentEpoch {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return nil, ErrInvalidEpoch
	}
	if prev, ok := d.lastInstalledSession[msg.SenderWGPub]; ok &&
		(msg.Epoch < prev.epoch || (msg.Epoch == prev.epoch && msg.SessionID <= prev.sessionID)) {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return nil, ErrReplayedInit
	}
	d.psks[msg.SenderWGPub] = psk
	d.lastInstalledSession[msg.SenderWGPub] = installedSession{
		epoch:     msg.Epoch,
		sessionID: msg.SessionID,
	}
	delete(d.initialNextAt, msg.SenderWGPub)
	delete(d.initialBackoff, msg.SenderWGPub)
	d.mu.Unlock()

	d.initsHandled.Add(1)
	d.rotationsCompleted.Add(1)
	d.notifyPSKUpdated(msg.SenderWGPub, psk)
	return reply, nil
}

func (d *Daemon) handleResp(msg *Message, selfID, peerID pqpsk.PeerIdentity) error {
	now := d.now()

	d.mu.Lock()
	curPeer, stillAuthorized := d.peers[msg.SenderWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != peerID.MLKEMCommitment {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return ErrUnknownPeer
	}
	if msg.Epoch != d.currentEpoch {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return ErrInvalidEpoch
	}
	sess, hasPending := d.pending[msg.SenderWGPub]
	if !hasPending {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return ErrNoPendingSession
	}
	if now.After(sess.expiresAt) {
		clear(sess.ss)
		delete(d.pending, msg.SenderWGPub)
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return ErrNoPendingSession
	}
	if sess.sessionID != msg.SessionID || sess.epoch != msg.Epoch {
		d.mu.Unlock()
		d.packetsDropped.Add(1)
		return ErrNoPendingSession
	}

	// Consume the pending session immediately to enforce single-use anti-replay.
	ss := append([]byte(nil), sess.ss...)
	clear(sess.ss)
	delete(d.pending, msg.SenderWGPub)
	d.mu.Unlock()

	defer clear(ss)

	psk, err := pqpsk.Finalize(d.selfMLKEM, ss, msg.Ciphertext[:], selfID, peerID, msg.Epoch)
	if err != nil {
		d.packetsDropped.Add(1)
		return err
	}

	d.mu.Lock()
	curPeer, stillAuthorized = d.peers[msg.SenderWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != peerID.MLKEMCommitment {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return ErrUnknownPeer
	}
	if msg.Epoch != d.currentEpoch {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return ErrInvalidEpoch
	}
	if prev, ok := d.lastInstalledSession[msg.SenderWGPub]; ok &&
		(msg.Epoch < prev.epoch || (msg.Epoch == prev.epoch && msg.SessionID <= prev.sessionID)) {
		d.mu.Unlock()
		psk = [pqpsk.PSKSize]byte{}
		d.packetsDropped.Add(1)
		return ErrNoPendingSession
	}
	_, hadPSK := d.psks[msg.SenderWGPub]
	d.psks[msg.SenderWGPub] = psk
	d.lastInstalledSession[msg.SenderWGPub] = installedSession{
		epoch:     msg.Epoch,
		sessionID: msg.SessionID,
	}
	delete(d.initialNextAt, msg.SenderWGPub)
	delete(d.initialBackoff, msg.SenderWGPub)
	if !hadPSK && d.staggeredRotation {
		// Schedule the first periodic rotation a full jittered rotateInterval
		// after initial PSK establishment so we never double-rotate immediately.
		d.nextRotateAt[msg.SenderWGPub] = now.Add(jitteredDuration(d.rotateInterval, d.rotationJitterFraction))
	}
	d.mu.Unlock()

	d.respsHandled.Add(1)
	d.rotationsCompleted.Add(1)
	d.notifyPSKUpdated(msg.SenderWGPub, psk)
	return nil
}

// nextSessionID returns a strictly monotonic non-zero session ID seeded from
// the daemon clock so Init packets within an epoch (and across restarts) always
// advance the responder's sliding anti-replay window.
func (d *Daemon) nextSessionID() uint64 {
	var nowNS uint64
	if ns := d.now().UnixNano(); ns > 0 {
		nowNS = uint64(ns)
	}
	if nowNS >= maxValidSessionID {
		nowNS = 0
	}
	for {
		last := d.lastSessionID.Load()
		next := last + 1
		if nowNS > next {
			next = nowNS
		}
		if next == 0 || next >= maxValidSessionID {
			next = 1
		}
		if d.lastSessionID.CompareAndSwap(last, next) {
			return next
		}
	}
}

// InitiatePeer starts a new ML-KEM-1024 PSK handshake toward peerWGPub, recording
// a bounded single-slot pending session for the peer and returning the encoded
// MsgTypeInit datagram and resolved peer UDP address.
func (d *Daemon) InitiatePeer(peerWGPub [keytable.WGKeySize]byte) ([]byte, string, error) {
	d.mu.RLock()
	peer, ok := d.peers[peerWGPub]
	epoch := d.currentEpoch
	var (
		peerNodeID uint64
		peerEK     *mlkem.EncapsulationKey1024
		peerCommit [pqpsk.CommitmentSize]byte
		dstAddr    string
	)
	if ok {
		peerNodeID = peer.NodeID
		peerEK = peer.MLKEMPubKey
		peerCommit = peer.MLKEMCommitment
		dstAddr = peer.UDPAddr
	}
	d.mu.RUnlock()

	if !ok {
		return nil, "", ErrUnknownPeer
	}
	if epoch == 0 {
		return nil, "", ErrInvalidEpoch
	}

	if peerEK == nil {
		var resolveErr error
		peerEK, resolveErr = d.resolvePeerMLKEMKey(context.Background(), peerWGPub, peerNodeID, peerCommit, nil, 2)
		if resolveErr != nil {
			return nil, "", resolveErr
		}
	}

	sessionID := d.nextSessionID()

	ss, ct, err := pqpsk.Initiate(peerEK)
	if err != nil {
		return nil, "", err
	}

	initMsg := &Message{
		Version:     ProtocolVersion,
		Type:        MsgTypeInit,
		Flags:       0,
		Epoch:       epoch,
		SessionID:   sessionID,
		SenderWGPub: d.selfWGPub,
	}
	copy(initMsg.Ciphertext[:], ct)

	pkt, err := d.encodeMessageForPeer(initMsg, peerWGPub)
	if err != nil {
		clear(ss)
		return nil, "", err
	}

	now := d.now()
	d.mu.Lock()
	curPeer, stillAuthorized := d.peers[peerWGPub]
	if !stillAuthorized || curPeer.MLKEMCommitment != peerCommit {
		d.mu.Unlock()
		clear(ss)
		return nil, "", ErrUnknownPeer
	}
	if epoch != d.currentEpoch {
		d.mu.Unlock()
		clear(ss)
		return nil, "", ErrInvalidEpoch
	}
	if prev := d.pending[peerWGPub]; prev != nil {
		clear(prev.ss)
	}
	d.pending[peerWGPub] = &pendingSession{
		sessionID: sessionID,
		epoch:     epoch,
		ss:        ss,
		createdAt: now,
		expiresAt: now.Add(d.pendingTTL),
	}
	d.mu.Unlock()

	return pkt, dstAddr, nil
}

// RotateOnce initiates a fresh ML-KEM-1024 PSK handshake over conn for every
// eligible authorized peer where bytes.Compare(selfWGPub[:], peerWGPub[:]) < 0
// (deterministic initiator tie-breaking), returning the number of datagrams sent.
// When LazyRotation is enabled, only peers marked active within ActivePeerTTL
// are initiated. RotateOnce ignores staggered nextRotateAt timers so unit tests
// can drive rotations deterministically.
func (d *Daemon) RotateOnce(conn net.PacketConn) int {
	return d.rotatePeers(conn, false, false)
}

// RotateDue initiates a fresh ML-KEM-1024 PSK handshake over conn for every
// eligible authorized peer whose staggered nextRotateAt timestamp has arrived,
// rescheduling each due peer with +/-RotationJitterFraction jitter.
func (d *Daemon) RotateDue(conn net.PacketConn) int {
	return d.rotatePeers(conn, false, true)
}

func (d *Daemon) rotatePeers(conn net.PacketConn, onlyMissingPSK, onlyDue bool) int {
	if conn == nil && d.sendPacket == nil {
		return 0
	}

	now := d.now()
	retryCooldown := min(d.rotateInterval, maxInitialRetryPeriod)

	d.mu.Lock()
	targets := make([][keytable.WGKeySize]byte, 0, len(d.peers))
	for wgPub := range d.peers {
		if bytes.Compare(d.selfWGPub[:], wgPub[:]) >= 0 {
			continue
		}
		if !d.isPeerActiveLocked(wgPub, now) {
			continue
		}
		if onlyDue {
			dueAt, hasDue := d.nextRotateAt[wgPub]
			if hasDue && dueAt.After(now) {
				continue
			}
			d.nextRotateAt[wgPub] = now.Add(jitteredDuration(d.rotateInterval, d.rotationJitterFraction))
		}
		if onlyMissingPSK {
			if _, hasPSK := d.psks[wgPub]; hasPSK {
				continue
			}
			if sess := d.pending[wgPub]; sess != nil && now.Sub(sess.createdAt) < retryCooldown {
				continue
			}
		}
		targets = append(targets, wgPub)
	}
	d.mu.Unlock()

	return d.sendInitTargets(conn, targets)
}

func (d *Daemon) sendInitTargets(conn net.PacketConn, targets [][keytable.WGKeySize]byte) int {
	slices.SortFunc(targets, func(a, b [keytable.WGKeySize]byte) int {
		return bytes.Compare(a[:], b[:])
	})

	sent := 0
	for _, wgPub := range targets {
		pkt, dstAddr, err := d.InitiatePeer(wgPub)
		if err != nil {
			continue
		}
		if d.sendPacket != nil {
			if sendErr := d.sendPacket(wgPub, dstAddr, pkt); sendErr != nil {
				continue
			}
			d.initsSent.Add(1)
			sent++
			continue
		}
		if dstAddr == "" {
			continue
		}
		udpAddr, err := net.ResolveUDPAddr("udp", dstAddr)
		if err != nil {
			continue
		}
		if _, err := conn.WriteTo(pkt, udpAddr); err != nil {
			continue
		}
		d.initsSent.Add(1)
		sent++
	}
	return sent
}

// initiateInitialPeers immediately drives initial ML-KEM-1024 handshakes for
// active initiator-eligible peers that do not yet have an established PSK,
// bypassing the periodic staggered rotation slot while pacing large bursts and
// backing off retries for unreachable peers.
func (d *Daemon) initiateInitialPeers(conn net.PacketConn) int {
	if conn == nil && d.sendPacket == nil {
		return 0
	}

	now := d.now()
	wallNow := time.Now()

	d.mu.Lock()
	due := make([][keytable.WGKeySize]byte, 0, len(d.peers))
	for wgPub := range d.peers {
		if bytes.Compare(d.selfWGPub[:], wgPub[:]) >= 0 {
			continue
		}
		if !d.isPeerActiveLocked(wgPub, now) {
			continue
		}
		if _, hasPSK := d.psks[wgPub]; hasPSK {
			delete(d.initialNextAt, wgPub)
			delete(d.initialBackoff, wgPub)
			continue
		}
		dueAt, ok := d.initialNextAt[wgPub]
		if ok && wallNow.Before(dueAt) {
			continue
		}
		due = append(due, wgPub)
	}

	slices.SortFunc(due, func(a, b [keytable.WGKeySize]byte) int {
		return bytes.Compare(a[:], b[:])
	})

	if len(due) > maxInitialBatch {
		for idx, wgPub := range due[maxInitialBatch:] {
			chunk := 1 + idx/maxInitialBatch
			d.initialNextAt[wgPub] = wallNow.Add(time.Duration(chunk) * initialBurstStep)
		}
		due = due[:maxInitialBatch]
	}

	maxBackoff := min(d.rotateInterval, maxInitialBackoff)
	baseBackoff := min(d.rotateInterval, initialRetryBase)
	for _, wgPub := range due {
		backoff := d.initialBackoff[wgPub]
		if backoff <= 0 {
			backoff = baseBackoff
		} else {
			backoff = min(backoff*2, maxBackoff)
		}
		if backoff < time.Millisecond {
			backoff = time.Millisecond
		}
		d.initialBackoff[wgPub] = backoff
		d.initialNextAt[wgPub] = wallNow.Add(backoff)
		// If this peer's random periodic stagger slot already arrived (e.g., 0ms
		// offset), push it out so RotateDue on the same loop iteration does not
		// send a duplicate Init datagram back-to-back.
		if nextRot, ok := d.nextRotateAt[wgPub]; !ok || !nextRot.After(now) {
			d.nextRotateAt[wgPub] = now.Add(jitteredDuration(d.rotateInterval, d.rotationJitterFraction))
		}
	}
	d.mu.Unlock()

	if len(due) == 0 {
		return 0
	}
	return d.sendInitTargets(conn, due)
}

func (d *Daemon) nextInitialDelay() (time.Duration, bool) {
	now := d.now()
	wallNow := time.Now()

	d.mu.RLock()
	defer d.mu.RUnlock()

	var (
		hasEarliest bool
		earliest    time.Time
	)
	for wgPub := range d.peers {
		if bytes.Compare(d.selfWGPub[:], wgPub[:]) >= 0 {
			continue
		}
		if !d.isPeerActiveLocked(wgPub, now) {
			continue
		}
		if _, hasPSK := d.psks[wgPub]; hasPSK {
			continue
		}
		dueAt, ok := d.initialNextAt[wgPub]
		if !ok {
			return 0, true
		}
		if !hasEarliest || dueAt.Before(earliest) {
			earliest = dueAt
			hasEarliest = true
		}
	}
	if !hasEarliest {
		return 0, false
	}
	delay := earliest.Sub(wallNow)
	if delay < time.Millisecond {
		return time.Millisecond, true
	}
	return delay, true
}

// Serve runs the UDP receive loop and periodic PSK rotation loop on conn until
// ctx is canceled.
func (d *Daemon) Serve(ctx context.Context, conn net.PacketConn) error {
	if conn == nil {
		return errors.New("pqdaemon: packet connection is required")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		d.runRotator(ctx, conn)
	}()

	buf := make([]byte, udpReadBufferSize)
	for ctx.Err() == nil {
		if err := conn.SetReadDeadline(time.Now().Add(readDeadlineInterval)); err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
		}
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}

		reply, handleErr := d.handlePacket(ctx, buf[:n], from)
		if handleErr != nil || len(reply) == 0 {
			continue
		}
		// Best-effort UDP reply; dropped datagrams are retried on the next tick.
		_, _ = conn.WriteTo(reply, from)
	}

	wg.Wait()
	return ctx.Err()
}

func (d *Daemon) runRotator(ctx context.Context, conn net.PacketConn) {
	if d.staggeredRotation {
		d.runStaggeredRotator(ctx, conn)
		return
	}

	rotateTicker := time.NewTicker(d.rotateInterval)
	defer rotateTicker.Stop()

	retryPeriod := min(d.rotateInterval, maxInitialRetryPeriod)
	retryTicker := time.NewTicker(retryPeriod)
	defer retryTicker.Stop()

	// Initiate immediately for any peers already loaded before Serve started.
	d.RotateOnce(conn)

	for {
		select {
		case <-ctx.Done():
			return
		case <-rotateTicker.C:
			d.RotateOnce(conn)
		case <-d.rotateWake:
			d.RotateOnce(conn)
		case <-retryTicker.C:
			d.rotatePeers(conn, true, false)
		}
	}
}

func (d *Daemon) runStaggeredRotator(ctx context.Context, conn net.PacketConn) {
	for ctx.Err() == nil {
		d.initiateInitialPeers(conn)
		d.RotateDue(conn)

		wait := d.nextStaggerDelay()
		if initWait, hasInit := d.nextInitialDelay(); hasInit && initWait < wait {
			wait = initWait
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-d.rotateWake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (d *Daemon) nextStaggerDelay() time.Duration {
	now := d.now()
	d.mu.RLock()
	defer d.mu.RUnlock()

	var (
		hasEarliest bool
		earliest    time.Time
	)
	for wgPub := range d.peers {
		if bytes.Compare(d.selfWGPub[:], wgPub[:]) >= 0 {
			continue
		}
		if !d.isPeerActiveLocked(wgPub, now) {
			continue
		}
		dueAt, ok := d.nextRotateAt[wgPub]
		if !ok {
			return 0
		}
		if !hasEarliest || dueAt.Before(earliest) {
			earliest = dueAt
			hasEarliest = true
		}
	}
	if !hasEarliest {
		return min(d.rotateInterval, time.Second)
	}
	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		return time.Millisecond
	}
	return delay
}

func randomDurationIn(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	return time.Duration(mathrand.Int64N(int64(maxDur) + 1))
}

func jitteredDuration(base time.Duration, frac float64) time.Duration {
	if base <= 0 || frac <= 0 {
		return base
	}
	factor := (1.0 - frac) + 2.0*frac*mathrand.Float64()
	d := time.Duration(float64(base) * factor)
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

// ListenAndServe binds a UDP socket at listenAddr and serves until ctx is canceled.
func (d *Daemon) ListenAndServe(ctx context.Context, listenAddr string) error {
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen PQ UDP %q: %w", listenAddr, err)
	}
	serveErr := d.Serve(ctx, conn)
	closeErr := conn.Close()
	if serveErr != nil {
		return serveErr
	}
	if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return fmt.Errorf("close PQ UDP listener: %w", closeErr)
	}
	return nil
}

// PSK returns the currently active 32-byte WireGuard PresharedKey for peerWGPub,
// if one has been negotiated.
func (d *Daemon) PSK(peerWGPub [keytable.WGKeySize]byte) ([pqpsk.PSKSize]byte, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	psk, ok := d.psks[peerWGPub]
	return psk, ok
}

// PSKCount returns the number of authorized peers with an active negotiated PSK.
func (d *Daemon) PSKCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return len(d.psks)
}

// Stats returns a snapshot of the daemon's packet and handshake counters.
func (d *Daemon) Stats() DaemonStats {
	return DaemonStats{
		InitsSent:          d.initsSent.Load(),
		InitsHandled:       d.initsHandled.Load(),
		RespsHandled:       d.respsHandled.Load(),
		PacketsDropped:     d.packetsDropped.Load(),
		RotationsCompleted: d.rotationsCompleted.Load(),
	}
}
