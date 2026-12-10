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

// Package syncer streams signed KeyTables from the RCN coordination service,
// verifies them fail-closed against pinned authority keys and durable anti-rollback
// epoch state, reconciles peers into a wireguard.Backend, and enforces bounded
// revocation via a lease-expiry watchdog.
package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/crdt"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/pkg/pqpsk"
)

const (
	// LastSeenEpochSettingKey is the SQLite Settings key persisting the highest
	// verified KeyTable epoch across restarts to prevent rollback attacks.
	LastSeenEpochSettingKey = "coord.last_seen_epoch"

	// RevocationGSetSettingKey is the SQLite Settings key persisting verified
	// out-of-band CRDT revocation certificates across restarts.
	RevocationGSetSettingKey = "coord.revocation_gset_json"

	// DefaultWatchdogInterval is the default frequency at which the background
	// lease-expiry watchdog checks whether the current KeyTable lease has expired.
	DefaultWatchdogInterval = 5 * time.Second

	// DefaultBackoffBase is the default initial base delay for full-jitter
	// truncated exponential reconnect backoff.
	DefaultBackoffBase = 200 * time.Millisecond

	// DefaultBackoffMax is the default maximum delay cap for full-jitter
	// truncated exponential reconnect backoff.
	DefaultBackoffMax = 30 * time.Second

	// MaxLeaseDuration caps the nominal KeyTable lease duration enforced against
	// the local monotonic clock so an RTC-less endpoint cannot accept an
	// unbounded monotonic lease.
	MaxLeaseDuration = 48 * time.Hour

	mlkemRegisterTimeout = 5 * time.Second
)

// FullJitterBackoff returns a full-jitter truncated exponential backoff delay
// uniformly distributed in [0, min(maxDelay, base*2^attempt)).
func FullJitterBackoff(base, maxDelay time.Duration, attempt int) time.Duration {
	if base <= 0 {
		base = DefaultBackoffBase
	}
	if maxDelay <= 0 {
		maxDelay = DefaultBackoffMax
	}
	if maxDelay < base {
		maxDelay = base
	}
	if attempt < 0 {
		attempt = 0
	}

	capDelay := base
	for range attempt {
		if capDelay >= maxDelay/2 {
			capDelay = maxDelay
			break
		}
		capDelay *= 2
	}
	if capDelay <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(capDelay)))
}

// Sentinel errors returned by package syncer.
var (
	// ErrPeerNotActive is returned by SetPeerPSK when the target peer is not
	// present in the currently reconciled active peer set.
	ErrPeerNotActive = errors.New("syncer: peer is not active in current key table")
)

// SyncStatus is an immutable snapshot of a Syncer's live synchronization state.
type SyncStatus struct {
	Epoch             uint64
	PeerCount         int
	PSKPeerCount      int
	ExpiresAt         time.Time
	LeaseExpired      bool
	Connected         bool
	LastError         string
	Peers             []wireguard.PeerConfig
	DeltasApplied     uint64
	FullTablesApplied uint64
}

// Config configures a Syncer instance.
type Config struct {
	Client            rcnpb.CoordinationClient
	Verifier          *keytable.Verifier
	Backend           wireguard.Backend
	DB                *db.Database
	SelfPubKey        [32]byte
	SelfMLKEM         *pqpsk.KeyPair
	Now               func() time.Time
	MonoNow           func() time.Duration
	WatchdogInterval  time.Duration
	OnKeyTableApplied func(kt *rcnpb.KeyTable)
	OnApplyFailed     func()
	OnLeaseExpired    func()
	OnSelfRevoked     func()
	EndpointOverride  func(peer wireguard.PeerConfig) []string
	Logger            *slog.Logger
	UseDeltaSync      bool
	PSKApplyDebounce  time.Duration
	LazyKeepalive     bool
	BackoffBase       time.Duration
	BackoffMax        time.Duration
}

// Syncer maintains fail-closed KeyTable synchronization between a Coordination
// gRPC service and a local wireguard.Backend. All exported methods are safe for
// concurrent use.
type Syncer struct {
	client            rcnpb.CoordinationClient
	verifier          *keytable.Verifier
	backend           wireguard.Backend
	db                *db.Database
	selfPubKey        [32]byte
	selfMLKEM         *pqpsk.KeyPair
	now               func() time.Time
	monoNow           func() time.Duration
	watchdogInterval  time.Duration
	onKeyTableApplied func(kt *rcnpb.KeyTable)
	onApplyFailed     func()
	onLeaseExpired    func()
	onSelfRevoked     func()
	endpointOverride  func(peer wireguard.PeerConfig) []string
	logger            *slog.Logger
	useDeltaSync      bool
	pskApplyDebounce  time.Duration
	lazyKeepalive     bool
	backoffBase       time.Duration
	backoffMax        time.Duration
	revocations       *crdt.RevocationGSet

	// callbackMu serializes downstream callbacks (OnKeyTableApplied,
	// OnSelfRevoked, OnLeaseExpired) with their triggering state transitions so
	// an older callback can never execute after a newer table apply, revocation,
	// or lease-expiry purge. Lock order:
	// callbackMu -> pqd.callbackMu -> applyMu -> applyFailedMu -> wgBridge.mu -> mu.
	callbackMu sync.Mutex

	// applyFailedMu serializes OnApplyFailed callbacks against both each other
	// and applyVerifiedTableLocked's applyEndpointOverrides -> ApplyPeers -> mu
	// commit critical section so a concurrent failing SetPeerPSK/ReapplyPeers/
	// MarkPeerActive cannot invoke OnApplyFailed (e.g. wgBridge.PruneUnauthorized)
	// between endpoint-override allocation and s.peerSet commit. invokeOnApplyFailed
	// acquires only applyFailedMu (never callbackMu, pqd.callbackMu, or applyMu)
	// so failing SetPeerPSK calls from pqdaemon.OnPSKUpdated cannot ABBA-deadlock
	// with callbackMu.
	applyFailedMu sync.Mutex

	// applyMu serializes table verification/application, interface setup, PSK
	// updates, debounce scheduling, persistence, and lease expiry purges so
	// backend and database updates are strictly ordered.
	applyMu                     sync.Mutex
	coldStartPending            bool
	unpersistedSelfRevokedEpoch uint64
	unpersistedSelfRevokedTable *rcnpb.KeyTable
	unpersistedRevocations      bool
	pendingRevocationPurge      bool
	ensuredMgmtIP               uint32
	currentTable                *rcnpb.KeyTable
	pskDirty                    bool
	debounceGen                 uint64
	debounceTimer               *time.Timer
	debounceDone                chan struct{}
	debounceWG                  sync.WaitGroup
	closed                      bool

	// mu protects the in-memory status snapshot fields, peerPSKs, activePeers,
	// epochNotify, and ML-KEM auto-registration state.
	mu                  sync.RWMutex
	lastSeenEpoch       uint64
	notifiedEpoch       uint64
	expiresAt           time.Time
	acceptedMono        time.Duration
	leaseDuration       time.Duration
	leaseExpired        bool
	connected           bool
	lastErr             string
	basePeers           []wireguard.PeerConfig
	peers               []wireguard.PeerConfig
	peerSet             map[[32]byte]struct{}
	peerPSKs            map[[32]byte][32]byte
	activePeers         map[[32]byte]bool
	deltasApplied       uint64
	fullTablesApplied   uint64
	epochNotify         chan struct{}
	mlkemRegistered     bool
	mlkemRegistering    bool
	mlkemLastCommitment [pqpsk.CommitmentSize]byte
	mlkemRegDone        chan struct{}
}

// New constructs a Syncer from cfg. If cfg.DB is non-nil, the previously
// persisted coord.last_seen_epoch is loaded immediately so restarts enforce
// strict anti-rollback monotonicity.
func New(cfg Config) (*Syncer, error) {
	if cfg.Verifier == nil {
		return nil, errors.New("syncer: verifier is required")
	}
	if cfg.Backend == nil {
		return nil, errors.New("syncer: backend is required")
	}
	if cfg.PSKApplyDebounce < 0 {
		return nil, fmt.Errorf("syncer: PSK apply debounce must be non-negative, got %v", cfg.PSKApplyDebounce)
	}
	if cfg.BackoffBase < 0 {
		return nil, fmt.Errorf("syncer: backoff base must be non-negative, got %v", cfg.BackoffBase)
	}
	if cfg.BackoffMax < 0 {
		return nil, fmt.Errorf("syncer: backoff max must be non-negative, got %v", cfg.BackoffMax)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	monoNowFn := cfg.MonoNow
	if monoNowFn == nil {
		start := time.Now()
		monoNowFn = func() time.Duration { return time.Since(start) }
	}
	watchdog := cfg.WatchdogInterval
	if watchdog <= 0 {
		watchdog = DefaultWatchdogInterval
	}
	backoffBase := cfg.BackoffBase
	if backoffBase == 0 {
		backoffBase = DefaultBackoffBase
	}
	backoffMax := cfg.BackoffMax
	if backoffMax == 0 {
		backoffMax = DefaultBackoffMax
	}
	if backoffMax < backoffBase {
		backoffMax = backoffBase
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var initialEpoch uint64
	revocations := crdt.NewRevocationGSet()
	if cfg.DB != nil {
		rawEpoch, _, err := cfg.DB.GetKeyStringStrict(LastSeenEpochSettingKey)
		if err != nil {
			return nil, fmt.Errorf("syncer: read persisted %s: %w", LastSeenEpochSettingKey, err)
		}
		raw := strings.TrimSpace(rawEpoch)
		if raw != "" {
			parsed, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("syncer: parse persisted %s %q: %w", LastSeenEpochSettingKey, raw, err)
			}
			initialEpoch = parsed
		}

		rawRev, _, err := cfg.DB.GetKeyStringStrict(RevocationGSetSettingKey)
		if err != nil {
			return nil, fmt.Errorf("syncer: read persisted %s: %w", RevocationGSetSettingKey, err)
		}
		if err := loadPersistedRevocations(cfg.Verifier, revocations, strings.TrimSpace(rawRev)); err != nil {
			return nil, fmt.Errorf("syncer: load persisted %s: %w", RevocationGSetSettingKey, err)
		}
	}

	return &Syncer{
		client:            cfg.Client,
		verifier:          cfg.Verifier,
		backend:           cfg.Backend,
		db:                cfg.DB,
		selfPubKey:        cfg.SelfPubKey,
		selfMLKEM:         cfg.SelfMLKEM,
		now:               nowFn,
		monoNow:           monoNowFn,
		watchdogInterval:  watchdog,
		onKeyTableApplied: cfg.OnKeyTableApplied,
		onApplyFailed:     cfg.OnApplyFailed,
		onLeaseExpired:    cfg.OnLeaseExpired,
		onSelfRevoked:     cfg.OnSelfRevoked,
		endpointOverride:  cfg.EndpointOverride,
		logger:            logger,
		useDeltaSync:      cfg.UseDeltaSync,
		pskApplyDebounce:  cfg.PSKApplyDebounce,
		lazyKeepalive:     cfg.LazyKeepalive,
		backoffBase:       backoffBase,
		backoffMax:        backoffMax,
		revocations:       revocations,
		coldStartPending:  initialEpoch > 0,
		lastSeenEpoch:     initialEpoch,
		notifiedEpoch:     0,
		peerSet:           make(map[[32]byte]struct{}),
		peerPSKs:          make(map[[32]byte][32]byte),
		activePeers:       make(map[[32]byte]bool),
		epochNotify:       make(chan struct{}),
	}, nil
}

// ApplySignedTable verifies skt fail-closed against the pinned verifier, current
// clock, and highest seen epoch, cancels any pending PSK debounce timer,
// reconciles remote peers, overlays negotiated PresharedKeys, applies them
// immediately to the backend, and durably persists last_seen_epoch when a
// database is configured.
func (s *Syncer) ApplySignedTable(skt *rcnpb.SignedKeyTable) error {
	return s.applySignedTable(context.Background(), skt, false)
}

// ApplySignedDelta verifies sdelta fail-closed against the current verified
// KeyTable, pinned verifier, and current clock, cancels any pending PSK
// debounce timer, reconciles remote peers, applies them immediately to the
// backend, and durably persists last_seen_epoch when a database is configured.
func (s *Syncer) ApplySignedDelta(sdelta *rcnpb.SignedKeyTableDelta) error {
	return s.applySignedDelta(context.Background(), sdelta)
}

// ApplyUpdate applies either a full SignedKeyTable snapshot or a
// SignedKeyTableDelta received from WatchKeyTableUpdates.
func (s *Syncer) ApplyUpdate(upd *rcnpb.KeyTableUpdate) error {
	return s.applyUpdate(context.Background(), upd, true)
}

func (s *Syncer) applyUpdate(ctx context.Context, upd *rcnpb.KeyTableUpdate, allowColdStart bool) error {
	if upd == nil {
		err := errors.New("syncer: key table update is nil")
		s.setLastError(err)
		return err
	}
	switch u := upd.Update.(type) {
	case *rcnpb.KeyTableUpdate_FullTable:
		return s.applySignedTable(ctx, u.FullTable, allowColdStart)
	case *rcnpb.KeyTableUpdate_Delta:
		return s.applySignedDelta(ctx, u.Delta)
	default:
		err := errors.New("syncer: empty key table update")
		s.setLastError(err)
		return err
	}
}

func (s *Syncer) applySignedTable(ctx context.Context, skt *rcnpb.SignedKeyTable, allowColdStart bool) error {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()

	s.applyMu.Lock()

	lastSeen := s.lastSeen()
	minEpoch := lastSeen
	retryUnpersistedSelfRevoke := s.unpersistedSelfRevokedEpoch != 0 && s.unpersistedSelfRevokedEpoch == lastSeen && lastSeen > 0
	if retryUnpersistedSelfRevoke || (allowColdStart && s.currentTable == nil && s.coldStartPending && lastSeen > 0) {
		// Allow post-reboot cold-start hydration of the exact persisted epoch,
		// or retrying persistence of an unpersisted self-revocation at exact
		// epoch lastSeen, while still rejecting any strictly older rollback
		// epoch (< lastSeen).
		minEpoch = lastSeen - 1
	}
	now := s.now()
	kt, err := s.verifier.VerifySignedKeyTable(skt, now, minEpoch)
	if err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	if retryUnpersistedSelfRevoke && kt.Epoch == s.unpersistedSelfRevokedEpoch && s.isSelfAuthorized(kt) {
		err = fmt.Errorf("%w: got %d, last seen %d", keytable.ErrEpochRollback, kt.Epoch, lastSeen)
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	return s.applyVerifiedTableLocked(ctx, kt, now, false)
}

func (s *Syncer) applySignedDelta(ctx context.Context, sdelta *rcnpb.SignedKeyTableDelta) error {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()

	s.applyMu.Lock()

	now := s.now()
	kt, err := s.verifier.VerifyAndApplyDelta(s.currentTable, sdelta, now)
	if err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	if kt.Epoch <= s.lastSeen() {
		err = fmt.Errorf("%w: got %d, last seen %d", keytable.ErrEpochRollback, kt.Epoch, s.lastSeen())
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	return s.applyVerifiedTableLocked(ctx, kt, now, true)
}

// applyVerifiedTableLocked finishes applying a verified KeyTable while
// s.callbackMu and s.applyMu are held, and always unlocks s.applyMu before
// returning.
func (s *Syncer) applyVerifiedTableLocked(ctx context.Context, kt *rcnpb.KeyTable, now time.Time, isDelta bool) error {
	if !s.isSelfAuthorized(kt) {
		return s.purgeSelfRevokedLocked(kt, now, isDelta)
	}

	if kt.ExpiresAtUnix <= kt.IssuedAtUnix {
		err := fmt.Errorf("%w: non-positive nominal lease duration (issued=%d expires=%d)", keytable.ErrLeaseExpired, kt.IssuedAtUnix, kt.ExpiresAtUnix)
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	if now.Unix() > kt.ExpiresAtUnix {
		err := fmt.Errorf("%w: lease expired at %d (now=%d)", keytable.ErrLeaseExpired, kt.ExpiresAtUnix, now.Unix())
		s.setLastError(err)
		s.applyMu.Unlock()
		return err
	}
	leaseDuration := clampRemainingLeaseDuration(now.Unix(), kt.IssuedAtUnix, kt.ExpiresAtUnix)

	reconcileOpts := wireguard.ReconcileOptions{
		LazyKeepalive: s.lazyKeepalive,
	}
	if s.lazyKeepalive {
		s.mu.RLock()
		activeCopy := make(map[[32]byte]bool, len(s.activePeers))
		for pub, active := range s.activePeers {
			if active {
				activeCopy[pub] = true
			}
		}
		s.mu.RUnlock()
		reconcileOpts.ActivePeers = activeCopy
	}

	peers, err := wireguard.ReconcileWithOptions(kt, s.selfPubKey, reconcileOpts)
	if err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		return fmt.Errorf("reconcile key table: %w", err)
	}
	peers = s.filterRevokedPeers(peers)

	if mgmtIP, ok := wireguard.ReconcileSelfMgmtIP(kt, s.selfPubKey); ok && mgmtIP != s.ensuredMgmtIP {
		if err := s.backend.EnsureInterface(mgmtIP); err != nil {
			s.setLastError(err)
			s.applyMu.Unlock()
			return fmt.Errorf("ensure wireguard interface: %w", err)
		}
		s.ensuredMgmtIP = mgmtIP
	}

	s.mu.RLock()
	for i := range peers {
		if psk, ok := s.peerPSKs[peers[i].PublicKey]; ok {
			peers[i].PresharedKey = psk
		}
	}
	s.mu.RUnlock()

	// Fail-closed invariant: cancel any pending PSK debounce timer and persist
	// anti-rollback epoch BEFORE invoking EndpointOverride or installing peers
	// into WireGuard so a DB write failure never mutates authorization state or
	// leaves live peers active without persisted epoch/lease state.
	cancelDone := s.cancelDebounceLocked()

	if s.db != nil {
		if err := s.db.PutKey(LastSeenEpochSettingKey, strconv.FormatUint(kt.Epoch, 10)); err != nil {
			s.setLastError(err)
			s.applyMu.Unlock()
			if cancelDone != nil {
				<-cancelDone
			}
			return fmt.Errorf("persist %s: %w", LastSeenEpochSettingKey, err)
		}
	}

	s.applyFailedMu.Lock()
	effectivePeers := s.applyEndpointOverrides(peers)

	if err := s.backend.ApplyPeers(effectivePeers); err != nil {
		s.setLastError(err)
		s.applyFailedMu.Unlock()
		s.applyMu.Unlock()
		if cancelDone != nil {
			<-cancelDone
		}
		s.invokeOnApplyFailed()
		return fmt.Errorf("apply wireguard peers: %w", err)
	}
	s.pendingRevocationPurge = false
	if kt.Epoch >= s.unpersistedSelfRevokedEpoch {
		s.unpersistedSelfRevokedEpoch = 0
		s.unpersistedSelfRevokedTable = nil
	}

	activeKeys := make(map[[32]byte]struct{}, len(peers))
	for _, p := range peers {
		activeKeys[p.PublicKey] = struct{}{}
	}
	acceptedMono := s.monoNow()
	newExpiresAt := time.Unix(kt.ExpiresAtUnix, 0).UTC()

	s.currentTable = proto.Clone(kt).(*rcnpb.KeyTable)
	s.coldStartPending = false
	filteredKT := s.filterRevokedKeyTable(kt)

	s.mu.Lock()
	for pub := range s.peerPSKs {
		if _, ok := activeKeys[pub]; !ok {
			s.peerPSKs[pub] = [32]byte{}
			delete(s.peerPSKs, pub)
		}
	}
	for pub := range s.activePeers {
		if _, ok := activeKeys[pub]; !ok {
			delete(s.activePeers, pub)
		}
	}
	s.lastSeenEpoch = kt.Epoch
	s.expiresAt = newExpiresAt
	s.acceptedMono = acceptedMono
	s.leaseDuration = leaseDuration
	s.leaseExpired = false
	s.lastErr = ""
	s.basePeers = wireguard.ClonePeerConfigs(peers)
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.peerSet = activeKeys
	if isDelta {
		s.deltasApplied++
	} else {
		s.fullTablesApplied++
	}
	s.mu.Unlock()
	s.applyFailedMu.Unlock()

	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}

	if s.onKeyTableApplied != nil {
		s.onKeyTableApplied(filteredKT)
	}

	s.maybeAutoRegisterMLKEM(ctx, kt)

	s.mu.Lock()
	if kt.Epoch > s.notifiedEpoch {
		s.notifiedEpoch = kt.Epoch
		close(s.epochNotify)
		s.epochNotify = make(chan struct{})
	}
	s.mu.Unlock()
	return nil
}

func (s *Syncer) isSelfAuthorized(kt *rcnpb.KeyTable) bool {
	if s.selfPubKey == ([32]byte{}) {
		return true
	}
	if s.revocations != nil && s.revocations.IsRevoked(s.selfPubKey) {
		return false
	}
	return findSelfPeer(kt, s.selfPubKey) != nil
}

// purgeSelfRevokedLocked handles a verified KeyTable from which the local
// endpoint is absent or explicitly revoked. It fails closed with zero debounce
// delay by purging all WireGuard peers, persisting the anti-rollback epoch,
// zeroing peer PSKs, and notifying downstream consumers (e.g. pqdaemon).
// Caller must hold s.applyMu; this method always unlocks s.applyMu before returning.
func (s *Syncer) purgeSelfRevokedLocked(kt *rcnpb.KeyTable, now time.Time, isDelta bool) error {
	s.logger.Warn("local endpoint revoked or absent from verified KeyTable; purging all WireGuard peers",
		"epoch", kt.Epoch,
	)

	cancelDone := s.cancelDebounceLocked()

	var purgeErr error
	if err := s.backend.PurgeAllPeers(); err != nil {
		s.pendingRevocationPurge = true
		purgeErr = fmt.Errorf("purge wireguard peers after self revocation: %w", err)
	} else {
		s.pendingRevocationPurge = false
	}

	var persistErr error
	if s.db != nil {
		if err := s.db.PutKey(LastSeenEpochSettingKey, strconv.FormatUint(kt.Epoch, 10)); err != nil {
			persistErr = fmt.Errorf("persist %s: %w", LastSeenEpochSettingKey, err)
		}
	}

	retErr := errors.Join(purgeErr, persistErr)
	s.coldStartPending = false
	if retErr != nil {
		s.currentTable = nil
		s.unpersistedSelfRevokedEpoch = kt.Epoch
		s.unpersistedSelfRevokedTable = proto.Clone(kt).(*rcnpb.KeyTable)
	} else {
		s.currentTable = proto.Clone(kt).(*rcnpb.KeyTable)
		s.unpersistedSelfRevokedEpoch = 0
		s.unpersistedSelfRevokedTable = nil
	}
	notifyKT := s.filterRevokedKeyTable(kt)
	s.ensuredMgmtIP = 0

	acceptedMono := s.monoNow()
	leaseDuration := clampRemainingLeaseDuration(now.Unix(), kt.IssuedAtUnix, kt.ExpiresAtUnix)

	s.mu.Lock()
	for pub := range s.peerPSKs {
		s.peerPSKs[pub] = [32]byte{}
		delete(s.peerPSKs, pub)
	}
	clear(s.activePeers)
	s.basePeers = nil
	s.peers = nil
	s.peerSet = nil
	if kt.Epoch > s.lastSeenEpoch {
		s.lastSeenEpoch = kt.Epoch
	}
	s.expiresAt = time.Unix(kt.ExpiresAtUnix, 0).UTC()
	s.acceptedMono = acceptedMono
	s.leaseDuration = leaseDuration
	s.leaseExpired = false
	if retErr != nil {
		s.lastErr = retErr.Error()
	} else {
		s.lastErr = ""
		if isDelta {
			s.deltasApplied++
		} else {
			s.fullTablesApplied++
		}
	}
	s.mu.Unlock()

	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}

	if s.onSelfRevoked != nil {
		s.onSelfRevoked()
	}
	if s.onKeyTableApplied != nil {
		s.onKeyTableApplied(notifyKT)
	}

	if retErr != nil {
		return retErr
	}

	s.mu.Lock()
	if kt.Epoch > s.notifiedEpoch {
		s.notifiedEpoch = kt.Epoch
		close(s.epochNotify)
		s.epochNotify = make(chan struct{})
	}
	s.mu.Unlock()
	return nil
}

func findSelfPeer(kt *rcnpb.KeyTable, selfPubKey [32]byte) *rcnpb.PeerRecord {
	if kt == nil || selfPubKey == ([32]byte{}) {
		return nil
	}
	for _, p := range kt.Peers {
		if p == nil || len(p.WgPublicKey) != keytable.WGKeySize {
			continue
		}
		if bytes.Equal(p.WgPublicKey, selfPubKey[:]) {
			return p
		}
	}
	return nil
}

func (s *Syncer) maybeAutoRegisterMLKEM(ctx context.Context, kt *rcnpb.KeyTable) {
	selfPeer := findSelfPeer(kt, s.selfPubKey)
	if selfPeer == nil {
		return
	}

	var commitment [pqpsk.CommitmentSize]byte
	hasCommitment := len(selfPeer.MlkemPubkeySha256) == pqpsk.CommitmentSize
	if hasCommitment {
		copy(commitment[:], selfPeer.MlkemPubkeySha256)
	}

	var done chan struct{}
	s.mu.Lock()
	if !hasCommitment {
		s.mlkemLastCommitment = [pqpsk.CommitmentSize]byte{}
		s.mlkemRegistered = false
	} else if commitment != s.mlkemLastCommitment {
		s.mlkemLastCommitment = commitment
		s.mlkemRegistered = false
	}

	if len(selfPeer.MlkemPublicKey) > 0 || selfPeer.MlkemKeyRegistered {
		s.mlkemRegistered = true
	} else if hasCommitment && s.selfMLKEM != nil && s.client != nil && !s.mlkemRegistered && !s.mlkemRegistering {
		expected := s.selfMLKEM.CommitmentSHA256()
		if bytes.Equal(commitment[:], expected[:]) {
			done = make(chan struct{})
			s.mlkemRegistering = true
			s.mlkemRegDone = done
		}
	}
	s.mu.Unlock()

	if done == nil {
		return
	}

	ekBytes := s.selfMLKEM.EncapsulationKeyBytes()
	go s.registerMLKEMKey(ctx, ekBytes, commitment, done)
}

func (s *Syncer) registerMLKEMKey(parentCtx context.Context, ekBytes []byte, commitment [pqpsk.CommitmentSize]byte, done chan struct{}) {
	defer func() {
		s.mu.Lock()
		s.mlkemRegistering = false
		if s.mlkemRegDone == done {
			s.mlkemRegDone = nil
		}
		s.mu.Unlock()
		close(done)
	}()

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	regCtx, cancel := context.WithTimeout(parentCtx, mlkemRegisterTimeout)
	defer cancel()

	resp, err := s.client.RegisterMLKEMKey(regCtx, &rcnpb.RegisterMLKEMKeyRequest{
		MlkemPublicKey: ekBytes,
	})
	if err != nil {
		s.setLastError(fmt.Errorf("register ML-KEM key: %w", err))
		return
	}

	s.mu.Lock()
	if s.mlkemLastCommitment == commitment {
		s.mlkemRegistered = true
	}
	s.mu.Unlock()

	if resp != nil && resp.GetLatestTable() != nil {
		if applyErr := s.applySignedTable(parentCtx, resp.GetLatestTable(), false); applyErr != nil && !errors.Is(applyErr, keytable.ErrEpochRollback) {
			s.setLastError(fmt.Errorf("apply key table after ML-KEM registration: %w", applyErr))
		}
	}
}

// SetPeerPSK installs a negotiated 32-byte WireGuard PresharedKey for peerWGPub
// and applies (or schedules a debounced batch apply when PSKApplyDebounce > 0)
// the active peer set to the backend. It fails closed with
// keytable.ErrLeaseExpired when the lease has expired or ErrPeerNotActive when
// peerWGPub is unknown or revoked.
func (s *Syncer) SetPeerPSK(peerWGPub [32]byte, psk [32]byte) error {
	s.applyMu.Lock()

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	basePeers := wireguard.ClonePeerConfigs(s.basePeers)
	s.mu.RUnlock()

	if expired {
		s.applyMu.Unlock()
		return keytable.ErrLeaseExpired
	}
	if s.isPeerOrSelfRevoked(peerWGPub) {
		s.applyMu.Unlock()
		return ErrPeerNotActive
	}

	found := false
	for i := range basePeers {
		if basePeers[i].PublicKey == peerWGPub {
			basePeers[i].PresharedKey = psk
			found = true
			break
		}
	}
	if !found {
		s.applyMu.Unlock()
		return ErrPeerNotActive
	}

	effectivePeers := s.applyEndpointOverrides(basePeers)

	if s.pskApplyDebounce == 0 || s.closed {
		if err := s.backend.ApplyPeers(effectivePeers); err != nil {
			s.setLastError(err)
			s.applyMu.Unlock()
			s.invokeOnApplyFailed()
			return fmt.Errorf("apply wireguard peer PSK: %w", err)
		}
		s.recordPeerPSK(peerWGPub, psk, s.filterRevokedPeers(basePeers), effectivePeers)
		s.applyMu.Unlock()
		return nil
	}

	s.recordPeerPSK(peerWGPub, psk, basePeers, effectivePeers)
	s.pskDirty = true
	if s.debounceTimer == nil {
		s.debounceGen++
		gen := s.debounceGen
		done := make(chan struct{})
		s.debounceDone = done
		s.debounceWG.Add(1)
		s.debounceTimer = time.AfterFunc(s.pskApplyDebounce, func() {
			defer s.debounceWG.Done()
			applyFailed := s.flushDebouncedPSK(gen)
			close(done)
			if applyFailed {
				s.invokeOnApplyFailed()
			}
		})
	}
	s.applyMu.Unlock()
	return nil
}

func (s *Syncer) recordPeerPSK(peerWGPub, psk [32]byte, basePeers, effectivePeers []wireguard.PeerConfig) {
	s.mu.Lock()
	if psk == ([32]byte{}) {
		s.peerPSKs[peerWGPub] = [32]byte{}
		delete(s.peerPSKs, peerWGPub)
	} else {
		s.peerPSKs[peerWGPub] = psk
	}
	s.basePeers = wireguard.ClonePeerConfigs(basePeers)
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.mu.Unlock()
}

// cancelDebounceLocked invalidates any pending PSK debounce timer while
// s.applyMu is held. If the timer had already fired and its callback is in
// flight, the returned channel closes once that callback finishes; callers
// must wait on it only after releasing s.applyMu.
func (s *Syncer) cancelDebounceLocked() chan struct{} {
	s.debounceGen++
	s.pskDirty = false
	if s.debounceTimer == nil {
		return nil
	}
	stopped := s.debounceTimer.Stop()
	done := s.debounceDone
	s.debounceTimer = nil
	s.debounceDone = nil
	if stopped {
		s.debounceWG.Done()
		close(done)
		return nil
	}
	return done
}

func (s *Syncer) flushDebouncedPSK(gen uint64) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if s.closed || !s.pskDirty || s.debounceGen != gen {
		return false
	}
	s.debounceTimer = nil
	s.debounceDone = nil
	s.pskDirty = false

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	basePeers := wireguard.ClonePeerConfigs(s.basePeers)
	s.mu.RUnlock()

	if expired {
		return false
	}

	effectivePeers := s.applyEndpointOverrides(basePeers)
	if err := s.backend.ApplyPeers(effectivePeers); err != nil {
		s.setLastError(err)
		return true
	}

	s.mu.Lock()
	s.basePeers = wireguard.ClonePeerConfigs(s.filterRevokedPeers(basePeers))
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.mu.Unlock()
	return false
}

func (s *Syncer) stopAndFlushDebounce(markClosed bool) error {
	s.applyMu.Lock()
	wasDirty := s.pskDirty
	cancelDone := s.cancelDebounceLocked()
	if markClosed {
		s.closed = true
	}

	var (
		flushErr    error
		applyFailed bool
	)
	if wasDirty {
		s.mu.RLock()
		expired := s.leaseExpired || s.isLeaseExpiredLocked()
		basePeers := wireguard.ClonePeerConfigs(s.basePeers)
		s.mu.RUnlock()
		if !expired && len(basePeers) > 0 {
			effectivePeers := s.applyEndpointOverrides(basePeers)
			if err := s.backend.ApplyPeers(effectivePeers); err != nil {
				s.setLastError(err)
				flushErr = fmt.Errorf("flush debounced wireguard peer PSK: %w", err)
				applyFailed = true
			} else {
				s.mu.Lock()
				s.basePeers = wireguard.ClonePeerConfigs(s.filterRevokedPeers(basePeers))
				s.peers = wireguard.ClonePeerConfigs(effectivePeers)
				s.mu.Unlock()
			}
		}
	}
	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}
	if applyFailed {
		s.invokeOnApplyFailed()
	}
	return flushErr
}

// Close stops any pending PSK debounce timer, flushes any queued PSK updates if
// the lease is still valid, and waits for any in-flight debounce callback to
// finish. Calling Close multiple times is safe.
func (s *Syncer) Close() error {
	err := s.stopAndFlushDebounce(true)
	s.debounceWG.Wait()
	return err
}

// MarkPeerActive marks peerWGPub as active for LazyKeepalive reconciliation.
// When LazyKeepalive is enabled and peerWGPub is already reconciled with
// KeepaliveSeconds == 0 under a valid lease, PersistentKeepalive is enabled
// and applied to the backend.
func (s *Syncer) MarkPeerActive(peerWGPub [32]byte) {
	s.applyMu.Lock()

	if s.isPeerOrSelfRevoked(peerWGPub) {
		s.applyMu.Unlock()
		return
	}

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	_, authorized := s.peerSet[peerWGPub]
	alreadyActive := s.activePeers[peerWGPub]
	basePeers := wireguard.ClonePeerConfigs(s.basePeers)
	s.mu.RUnlock()

	if expired || !authorized {
		s.applyMu.Unlock()
		return
	}

	if !s.lazyKeepalive {
		s.mu.Lock()
		if _, ok := s.peerSet[peerWGPub]; ok && !s.isPeerOrSelfRevoked(peerWGPub) {
			s.activePeers[peerWGPub] = true
		}
		s.mu.Unlock()
		s.applyMu.Unlock()
		return
	}

	if alreadyActive {
		s.applyMu.Unlock()
		return
	}

	filteredBase := s.filterRevokedPeers(basePeers)
	changed := false
	for i := range filteredBase {
		if filteredBase[i].PublicKey == peerWGPub && filteredBase[i].KeepaliveSeconds == 0 {
			filteredBase[i].KeepaliveSeconds = wireguard.DefaultPersistentKeepaliveSeconds
			changed = true
			break
		}
	}
	if !changed {
		s.mu.Lock()
		if _, ok := s.peerSet[peerWGPub]; ok && !s.isPeerOrSelfRevoked(peerWGPub) {
			s.activePeers[peerWGPub] = true
		}
		s.mu.Unlock()
		s.applyMu.Unlock()
		return
	}

	effectivePeers := s.applyEndpointOverrides(filteredBase)
	cancelDone := s.cancelDebounceLocked()
	if err := s.backend.ApplyPeers(effectivePeers); err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		if cancelDone != nil {
			<-cancelDone
		}
		s.invokeOnApplyFailed()
		return
	}

	s.mu.Lock()
	if _, ok := s.peerSet[peerWGPub]; ok && !s.isPeerOrSelfRevoked(peerWGPub) {
		s.activePeers[peerWGPub] = true
	}
	s.basePeers = wireguard.ClonePeerConfigs(filteredBase)
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.mu.Unlock()
	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}
}

// IsPeerActive reports whether peerWGPub is currently marked active for
// LazyKeepalive reconciliation.
func (s *Syncer) IsPeerActive(peerWGPub [32]byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activePeers[peerWGPub]
}

// ReapplyPeers re-evaluates EndpointOverride for the currently active peer set
// and applies the resulting endpoints to the backend. It fails closed with
// keytable.ErrLeaseExpired when the active KeyTable lease has expired.
func (s *Syncer) ReapplyPeers() error {
	s.applyMu.Lock()

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	basePeers := wireguard.ClonePeerConfigs(s.basePeers)
	s.mu.RUnlock()

	if expired {
		s.applyMu.Unlock()
		return keytable.ErrLeaseExpired
	}
	if len(basePeers) == 0 {
		s.applyMu.Unlock()
		return nil
	}

	filteredBase := s.filterRevokedPeers(basePeers)
	effectivePeers := s.applyEndpointOverrides(filteredBase)
	cancelDone := s.cancelDebounceLocked()
	if err := s.backend.ApplyPeers(effectivePeers); err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		if cancelDone != nil {
			<-cancelDone
		}
		s.invokeOnApplyFailed()
		return fmt.Errorf("reapply wireguard peers: %w", err)
	}

	s.mu.Lock()
	s.basePeers = wireguard.ClonePeerConfigs(filteredBase)
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.mu.Unlock()
	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}
	return nil
}

func (s *Syncer) invokeOnApplyFailed() {
	if s.onApplyFailed == nil {
		return
	}
	s.applyFailedMu.Lock()
	defer s.applyFailedMu.Unlock()
	s.onApplyFailed()
}

func (s *Syncer) isPeerOrSelfRevoked(pub [32]byte) bool {
	if s.revocations == nil {
		return false
	}
	if s.selfPubKey != ([32]byte{}) && s.revocations.IsRevoked(s.selfPubKey) {
		return true
	}
	return s.revocations.IsRevoked(pub)
}

func (s *Syncer) applyEndpointOverrides(basePeers []wireguard.PeerConfig) []wireguard.PeerConfig {
	effective := s.filterRevokedPeers(wireguard.ClonePeerConfigs(basePeers))
	if s.endpointOverride == nil {
		return effective
	}
	for i := range effective {
		peerCopy := wireguard.ClonePeerConfigs(effective[i : i+1])[0]
		if override := s.endpointOverride(peerCopy); len(override) > 0 {
			effective[i].Endpoints = append([]string(nil), override...)
		}
	}
	return effective
}

// Revocations returns the Syncer's concurrency-safe RevocationGSet CRDT.
func (s *Syncer) Revocations() *crdt.RevocationGSet {
	return s.revocations
}

type persistedRevocationCert struct {
	WGPublicKey   []byte `json:"wg_public_key"`
	RevokedEpoch  uint64 `json:"revoked_epoch"`
	RevokedAtUnix int64  `json:"revoked_at_unix"`
	KeyID         string `json:"key_id"`
	ECDSASig      []byte `json:"ecdsa_sig"`
	MLDSASig      []byte `json:"mldsa_sig"`
}

func loadPersistedRevocations(verifier *keytable.Verifier, gset *crdt.RevocationGSet, raw string) error {
	if raw == "" {
		return nil
	}
	var records []persistedRevocationCert
	if err := json.Unmarshal([]byte(raw), &records); err != nil {
		return fmt.Errorf("unmarshal revocation g-set: %w", err)
	}
	for i, rec := range records {
		if len(rec.WGPublicKey) != keytable.WGKeySize {
			return fmt.Errorf("revocation record %d: invalid WG public key length %d", i, len(rec.WGPublicKey))
		}
		var pub [keytable.WGKeySize]byte
		copy(pub[:], rec.WGPublicKey)
		cert := &crdt.RevocationCertificate{
			WGPublicKey:   pub,
			RevokedEpoch:  rec.RevokedEpoch,
			RevokedAtUnix: rec.RevokedAtUnix,
			KeyID:         rec.KeyID,
			ECDSASig:      rec.ECDSASig,
			MLDSASig:      rec.MLDSASig,
		}
		if _, err := gset.AddVerified(verifier, cert); err != nil {
			return fmt.Errorf("verify persisted revocation record %d: %w", i, err)
		}
	}
	return nil
}

func (s *Syncer) persistRevocationsLocked() error {
	if s.db == nil || s.revocations == nil {
		return nil
	}
	certs := s.revocations.Certificates()
	records := make([]persistedRevocationCert, 0, len(certs))
	for _, c := range certs {
		records = append(records, persistedRevocationCert{
			WGPublicKey:   append([]byte(nil), c.WGPublicKey[:]...),
			RevokedEpoch:  c.RevokedEpoch,
			RevokedAtUnix: c.RevokedAtUnix,
			KeyID:         c.KeyID,
			ECDSASig:      c.ECDSASig,
			MLDSASig:      c.MLDSASig,
		})
	}
	raw, err := json.Marshal(records)
	if err != nil {
		return fmt.Errorf("marshal revocation g-set: %w", err)
	}
	if err := s.db.PutKey(RevocationGSetSettingKey, string(raw)); err != nil {
		return fmt.Errorf("persist %s: %w", RevocationGSetSettingKey, err)
	}
	return nil
}

func (s *Syncer) filterRevokedKeyTable(kt *rcnpb.KeyTable) *rcnpb.KeyTable {
	if kt == nil {
		return nil
	}
	cloned := proto.Clone(kt).(*rcnpb.KeyTable)
	if s.revocations == nil || s.revocations.Len() == 0 {
		return cloned
	}
	if s.selfPubKey != ([32]byte{}) && s.revocations.IsRevoked(s.selfPubKey) {
		cloned.Peers = nil
		return cloned
	}
	filtered := make([]*rcnpb.PeerRecord, 0, len(cloned.Peers))
	for _, p := range cloned.Peers {
		if p != nil && len(p.WgPublicKey) == keytable.WGKeySize {
			var pub [32]byte
			copy(pub[:], p.WgPublicKey)
			if s.revocations.IsRevoked(pub) {
				continue
			}
		}
		filtered = append(filtered, p)
	}
	cloned.Peers = filtered
	return cloned
}

// MergeRevocationCert strictly verifies cert under the "rcn-revoke-v1" domain
// using the Syncer's pinned verifier, inserts it into the Syncer's
// RevocationGSet, persists the G-Set to SQLite when configured, and if the
// revoked key is currently active in the backend, immediately cancels any
// pending PSK debounce timer, removes the peer, zeroes its PSK, applies the
// updated peer set to the backend, and notifies downstream consumers.
func (s *Syncer) MergeRevocationCert(cert *crdt.RevocationCertificate) (bool, error) {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()

	s.applyMu.Lock()

	added, err := s.revocations.AddVerified(s.verifier, cert)
	if err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		return false, err
	}

	res := s.purgeRevokedPeersLocked()
	persistErr := s.persistRevocationsLocked()
	if persistErr != nil {
		s.unpersistedRevocations = true
	} else {
		s.unpersistedRevocations = false
	}
	s.applyMu.Unlock()

	if res.cancelDone != nil {
		<-res.cancelDone
	}
	if res.applyFailed {
		s.invokeOnApplyFailed()
	}
	if res.selfRevoked && s.onSelfRevoked != nil {
		s.onSelfRevoked()
	}
	if res.leaseExpired && s.onLeaseExpired != nil {
		s.onLeaseExpired()
	}
	if res.notifyKT != nil && s.onKeyTableApplied != nil {
		s.onKeyTableApplied(res.notifyKT)
	}
	if res.err != nil {
		return added, res.err
	}
	if persistErr != nil {
		s.setLastError(persistErr)
		return added, persistErr
	}
	return added, nil
}

// MergeRevocationGSet strictly verifies every certificate in other under
// "rcn-revoke-v1", merges them into the Syncer's RevocationGSet, persists the
// G-Set to SQLite when configured, immediately removes any newly revoked active
// peers from the backend while zeroing their PSKs and canceling any pending PSK
// debounce timer, and notifies downstream consumers.
func (s *Syncer) MergeRevocationGSet(other *crdt.RevocationGSet) (int, error) {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()

	s.applyMu.Lock()

	added, err := s.revocations.Merge(s.verifier, other)
	if err != nil {
		s.setLastError(err)
		s.applyMu.Unlock()
		return 0, err
	}

	res := s.purgeRevokedPeersLocked()
	var persistErr error
	if (other != nil && other.Len() > 0) || s.unpersistedRevocations {
		persistErr = s.persistRevocationsLocked()
		if persistErr != nil {
			s.unpersistedRevocations = true
		} else {
			s.unpersistedRevocations = false
		}
	}
	s.applyMu.Unlock()

	if res.cancelDone != nil {
		<-res.cancelDone
	}
	if res.applyFailed {
		s.invokeOnApplyFailed()
	}
	if res.selfRevoked && s.onSelfRevoked != nil {
		s.onSelfRevoked()
	}
	if res.leaseExpired && s.onLeaseExpired != nil {
		s.onLeaseExpired()
	}
	if res.notifyKT != nil && s.onKeyTableApplied != nil {
		s.onKeyTableApplied(res.notifyKT)
	}
	if res.err != nil {
		return added, res.err
	}
	if persistErr != nil {
		s.setLastError(persistErr)
		return added, persistErr
	}
	return added, nil
}

func (s *Syncer) filterRevokedPeers(peers []wireguard.PeerConfig) []wireguard.PeerConfig {
	if s.revocations == nil || s.revocations.Len() == 0 {
		return peers
	}
	if s.selfPubKey != ([32]byte{}) && s.revocations.IsRevoked(s.selfPubKey) {
		return nil
	}
	filtered := make([]wireguard.PeerConfig, 0, len(peers))
	for _, p := range peers {
		if s.revocations.IsRevoked(p.PublicKey) {
			continue
		}
		filtered = append(filtered, p)
	}
	return filtered
}

type purgeRevokedResult struct {
	cancelDone   chan struct{}
	selfRevoked  bool
	leaseExpired bool
	applyFailed  bool
	notifyKT     *rcnpb.KeyTable
	err          error
}

func (s *Syncer) purgeRevokedPeersLocked() purgeRevokedResult {
	if s.revocations == nil || s.revocations.Len() == 0 {
		return purgeRevokedResult{}
	}

	if s.selfPubKey != ([32]byte{}) && s.revocations.IsRevoked(s.selfPubKey) {
		s.mu.RLock()
		hasState := len(s.basePeers) > 0 || len(s.peers) > 0 || len(s.peerPSKs) > 0
		epoch := s.lastSeenEpoch
		s.mu.RUnlock()

		var notifyKT *rcnpb.KeyTable
		if s.currentTable != nil {
			notifyKT = s.filterRevokedKeyTable(s.currentTable)
		}

		if !hasState && !s.pendingRevocationPurge {
			return purgeRevokedResult{selfRevoked: true, notifyKT: notifyKT}
		}

		s.logger.Warn("local endpoint revoked or absent from verified KeyTable; purging all WireGuard peers",
			"epoch", epoch,
		)
		cancelDone := s.cancelDebounceLocked()
		var purgeErr error
		if err := s.backend.PurgeAllPeers(); err != nil {
			s.pendingRevocationPurge = true
			purgeErr = fmt.Errorf("purge wireguard peers after self revocation: %w", err)
		} else {
			s.pendingRevocationPurge = false
		}

		s.ensuredMgmtIP = 0
		s.mu.Lock()
		for pub := range s.peerPSKs {
			s.peerPSKs[pub] = [32]byte{}
			delete(s.peerPSKs, pub)
		}
		clear(s.activePeers)
		s.basePeers = nil
		s.peers = nil
		s.peerSet = nil
		if purgeErr != nil {
			s.lastErr = purgeErr.Error()
		}
		s.mu.Unlock()
		return purgeRevokedResult{
			cancelDone:  cancelDone,
			selfRevoked: true,
			notifyKT:    notifyKT,
			err:         purgeErr,
		}
	}

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	hasRevoked := false
	for _, p := range s.basePeers {
		if s.revocations.IsRevoked(p.PublicKey) {
			hasRevoked = true
			break
		}
	}
	if !hasRevoked {
		for _, p := range s.peers {
			if s.revocations.IsRevoked(p.PublicKey) {
				hasRevoked = true
				break
			}
		}
	}
	if !hasRevoked {
		for pub := range s.peerPSKs {
			if s.revocations.IsRevoked(pub) {
				hasRevoked = true
				break
			}
		}
	}
	if !hasRevoked {
		s.mu.RUnlock()
		if s.unpersistedSelfRevokedEpoch == 0 && !expired {
			s.pendingRevocationPurge = false
		}
		return purgeRevokedResult{}
	}
	remainingBase := s.filterRevokedPeers(wireguard.ClonePeerConfigs(s.basePeers))
	s.mu.RUnlock()

	var notifyKT *rcnpb.KeyTable
	if s.currentTable != nil {
		notifyKT = s.filterRevokedKeyTable(s.currentTable)
	}

	if expired {
		cancelDone := s.cancelDebounceLocked()
		var purgeErr error
		if err := s.backend.PurgeAllPeers(); err != nil {
			s.pendingRevocationPurge = true
			purgeErr = fmt.Errorf("purge expired wireguard peers after revocation: %w", err)
		} else {
			s.pendingRevocationPurge = false
		}
		s.mu.Lock()
		for pub := range s.peerPSKs {
			s.peerPSKs[pub] = [32]byte{}
			delete(s.peerPSKs, pub)
		}
		clear(s.activePeers)
		s.basePeers = nil
		s.peers = nil
		s.peerSet = nil
		s.leaseExpired = true
		if purgeErr != nil {
			s.lastErr = purgeErr.Error()
		} else {
			s.lastErr = keytable.ErrLeaseExpired.Error()
		}
		s.mu.Unlock()
		return purgeRevokedResult{
			cancelDone:   cancelDone,
			leaseExpired: true,
			err:          purgeErr,
		}
	}

	effectivePeers := s.applyEndpointOverrides(remainingBase)

	// Fail-closed invariant: cancel any pending PSK debounce timer and apply
	// out-of-band CRDT revocations immediately with zero delay.
	cancelDone := s.cancelDebounceLocked()

	if err := s.backend.ApplyPeers(effectivePeers); err != nil {
		s.pendingRevocationPurge = true
		s.setLastError(err)
		return purgeRevokedResult{
			cancelDone:  cancelDone,
			applyFailed: true,
			notifyKT:    notifyKT,
			err:         fmt.Errorf("apply wireguard peers after revocation: %w", err),
		}
	}
	s.pendingRevocationPurge = false

	remainingKeys := make(map[[32]byte]struct{}, len(remainingBase))
	for _, p := range remainingBase {
		remainingKeys[p.PublicKey] = struct{}{}
	}

	s.mu.Lock()
	for pub := range s.peerPSKs {
		if s.revocations.IsRevoked(pub) {
			s.peerPSKs[pub] = [32]byte{}
			delete(s.peerPSKs, pub)
		}
	}
	for pub := range s.activePeers {
		if s.revocations.IsRevoked(pub) {
			delete(s.activePeers, pub)
		}
	}
	s.basePeers = wireguard.ClonePeerConfigs(remainingBase)
	s.peers = wireguard.ClonePeerConfigs(effectivePeers)
	s.peerSet = remainingKeys
	s.mu.Unlock()

	return purgeRevokedResult{cancelDone: cancelDone, notifyKT: notifyKT}
}

// clampLeaseDuration computes the nominal lease duration [issuedAtUnix, expiresAtUnix]
// clamped to [0, MaxLeaseDuration] without risking int64 duration overflow.
func clampLeaseDuration(issuedAtUnix, expiresAtUnix int64) time.Duration {
	if expiresAtUnix <= issuedAtUnix {
		return 0
	}
	deltaSec := expiresAtUnix - issuedAtUnix
	maxSec := int64(MaxLeaseDuration / time.Second)
	if deltaSec < 0 || deltaSec >= maxSec {
		return MaxLeaseDuration
	}
	return time.Duration(deltaSec) * time.Second
}

// clampRemainingLeaseDuration computes the monotonic lease duration clamped to
// [0, MaxLeaseDuration]. When wall-clock nowUnix is in [issuedAtUnix, expiresAtUnix],
// it tightens the monotonic lease to the remaining lifetime (expiresAtUnix - nowUnix)
// so a backwards wall-clock jump after accepting an aged KeyTable cannot extend
// the lease beyond its actual expiry. When nowUnix < issuedAtUnix (e.g. an
// RTC-less endpoint booting at 1970 or an old saved clock), the full nominal
// duration (expiresAtUnix - issuedAtUnix) is used.
func clampRemainingLeaseDuration(nowUnix, issuedAtUnix, expiresAtUnix int64) time.Duration {
	if expiresAtUnix <= issuedAtUnix {
		return 0
	}
	baseUnix := issuedAtUnix
	if nowUnix > baseUnix {
		baseUnix = nowUnix
	}
	return clampLeaseDuration(baseUnix, expiresAtUnix)
}

// isLeaseExpiredLocked reports whether the installed KeyTable lease has expired
// under either the wall clock (expires_at_unix) or the local monotonic uptime
// clock (leaseDuration). A negative leaseDuration on an installed lease is
// treated as expired immediately (fail-closed). Caller must hold s.mu (read or
// write lock).
func (s *Syncer) isLeaseExpiredLocked() bool {
	if s.expiresAt.IsZero() {
		return false
	}
	if s.now().Unix() > s.expiresAt.Unix() {
		return true
	}
	if s.leaseDuration < 0 {
		return true
	}
	return s.monoNow()-s.acceptedMono > s.leaseDuration
}

func (s *Syncer) retryPersistSelfRevokedLocked() error {
	if s.unpersistedSelfRevokedEpoch == 0 {
		return nil
	}
	epoch := s.unpersistedSelfRevokedEpoch
	var purgeErr error
	if s.pendingRevocationPurge {
		if err := s.backend.PurgeAllPeers(); err != nil {
			purgeErr = fmt.Errorf("purge wireguard peers after self revocation: %w", err)
		} else {
			s.pendingRevocationPurge = false
		}
	}
	var persistErr error
	if s.db != nil {
		if err := s.db.PutKey(LastSeenEpochSettingKey, strconv.FormatUint(epoch, 10)); err != nil {
			persistErr = fmt.Errorf("persist %s: %w", LastSeenEpochSettingKey, err)
		}
	}
	if retErr := errors.Join(purgeErr, persistErr); retErr != nil {
		s.setLastError(retErr)
		return retErr
	}
	if s.unpersistedSelfRevokedTable != nil {
		s.currentTable = s.unpersistedSelfRevokedTable
		s.unpersistedSelfRevokedTable = nil
	}
	s.unpersistedSelfRevokedEpoch = 0
	s.mu.Lock()
	s.lastErr = ""
	if epoch > s.notifiedEpoch {
		s.notifiedEpoch = epoch
		close(s.epochNotify)
		s.epochNotify = make(chan struct{})
	}
	s.mu.Unlock()
	return nil
}

func (s *Syncer) retryPersistRevocationsLocked() error {
	if !s.unpersistedRevocations || s.db == nil {
		s.unpersistedRevocations = false
		return nil
	}
	if err := s.persistRevocationsLocked(); err != nil {
		s.setLastError(err)
		return err
	}
	s.unpersistedRevocations = false
	return nil
}

// CheckLease checks whether the active verified KeyTable lease has expired
// under either wall-clock time (expires_at_unix) or monotonic uptime
// (leaseDuration). When expired, it immediately purges all peers from the
// backend fail-closed, zeroes and clears stored peer PSKs, clears active peers,
// and marks LeaseExpired true. It also retries persisting any unpersisted
// self-revocation epoch or revocation G-Set to SQLite and retries any pending
// backend revocation purge.
func (s *Syncer) CheckLease() (bool, error) {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()

	s.applyMu.Lock()

	hadPendingRevocations := s.unpersistedRevocations
	hadPendingPurge := s.pendingRevocationPurge
	persistErr := s.retryPersistSelfRevokedLocked()
	revPersistErr := s.retryPersistRevocationsLocked()

	s.mu.RLock()
	expired := s.leaseExpired || s.isLeaseExpiredLocked()
	alreadyExpired := s.leaseExpired
	hasPeers := len(s.peers) > 0 || len(s.basePeers) > 0
	hasPSKs := len(s.peerPSKs) > 0
	s.mu.RUnlock()

	if !expired {
		var revPurgeRes purgeRevokedResult
		if s.pendingRevocationPurge {
			revPurgeRes = s.purgeRevokedPeersLocked()
		}
		retErr := errors.Join(persistErr, revPersistErr, revPurgeRes.err)
		if (hadPendingRevocations || hadPendingPurge) && retErr == nil && !revPurgeRes.leaseExpired {
			s.clearLastError()
		}
		s.applyMu.Unlock()

		if revPurgeRes.cancelDone != nil {
			<-revPurgeRes.cancelDone
		}
		if revPurgeRes.applyFailed {
			s.invokeOnApplyFailed()
		}
		if revPurgeRes.leaseExpired {
			if s.onLeaseExpired != nil {
				s.onLeaseExpired()
			}
			return true, retErr
		}
		if revPurgeRes.err == nil {
			if revPurgeRes.selfRevoked && s.onSelfRevoked != nil {
				s.onSelfRevoked()
			}
			if revPurgeRes.notifyKT != nil && s.onKeyTableApplied != nil {
				s.onKeyTableApplied(revPurgeRes.notifyKT)
			}
		}
		return false, retErr
	}

	// Fail-closed invariant: cancel any pending PSK debounce timer and purge
	// immediately with zero delay.
	cancelDone := s.cancelDebounceLocked()

	shouldPurge := !alreadyExpired || hasPeers || hasPSKs || s.pendingRevocationPurge
	var purgeErr error
	if shouldPurge {
		if err := s.backend.PurgeAllPeers(); err != nil {
			s.pendingRevocationPurge = true
			purgeErr = fmt.Errorf("purge expired peers: %w", err)
		} else {
			s.pendingRevocationPurge = false
		}
	}

	s.mu.Lock()
	for pub := range s.peerPSKs {
		s.peerPSKs[pub] = [32]byte{}
		delete(s.peerPSKs, pub)
	}
	clear(s.activePeers)
	s.basePeers = nil
	s.peers = nil
	s.peerSet = nil
	s.leaseExpired = true
	if purgeErr != nil {
		s.lastErr = purgeErr.Error()
	} else {
		s.lastErr = keytable.ErrLeaseExpired.Error()
	}
	s.mu.Unlock()

	s.applyMu.Unlock()

	if cancelDone != nil {
		<-cancelDone
	}

	if shouldPurge && s.onLeaseExpired != nil {
		s.onLeaseExpired()
	}
	return true, errors.Join(persistErr, revPersistErr, purgeErr)
}

// SyncOnce performs a single GetKeyTable RPC and applies the returned signed
// KeyTable. On cold start (before the first table is hydrated in this process),
// it requests LastSeenEpoch=0 so the coordinator returns the current snapshot
// immediately. If the server's latest epoch matches the already-hydrated epoch
// and its lease is still valid, SyncOnce returns nil without error.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if s.client == nil {
		return errors.New("syncer: coordination client is required")
	}
	reqEpoch := s.syncRequestEpoch()
	skt, err := s.client.GetKeyTable(ctx, &rcnpb.SyncRequest{LastSeenEpoch: reqEpoch})
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("get key table: %w", err)
	}

	err = s.applySignedTable(ctx, skt, true)
	if err == nil {
		return nil
	}
	if errors.Is(err, keytable.ErrEpochRollback) {
		if s.hasUnpersistedSelfRevoked() {
			return err
		}
		lastSeen := s.lastSeen()
		// VerifySignedKeyTable validates signatures before checking epoch
		// monotonicity, so an unchanged epoch (kt.Epoch == lastSeen) with an
		// unexpired lease simply means coord has no newer snapshot yet.
		kt := &rcnpb.KeyTable{}
		if unmarshalErr := proto.Unmarshal(skt.GetCanonicalPayload(), kt); unmarshalErr == nil && kt.Epoch == lastSeen {
			s.mu.RLock()
			expired := s.leaseExpired || s.isLeaseExpiredLocked()
			s.mu.RUnlock()
			if s.now().Unix() > kt.ExpiresAtUnix || expired {
				return keytable.ErrLeaseExpired
			}
			s.clearLastError()
			return nil
		}
	}
	return err
}

// Run streams KeyTable updates (via WatchKeyTableUpdates when UseDeltaSync is
// true, or WatchKeyTable otherwise) with full-jitter truncated exponential
// reconnect backoff and runs the background lease-expiry watchdog until ctx is
// canceled. Any pending PSK debounce timer is cleanly stopped and flushed
// before Run returns.
func (s *Syncer) Run(ctx context.Context) error {
	if s.client == nil {
		return errors.New("syncer: coordination client is required")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runWatchdog(ctx)
	}()

	attempt := 0
	forceFullSync := false
	for ctx.Err() == nil {
		var (
			progressed bool
			needFull   bool
			err        error
		)
		if s.useDeltaSync {
			progressed, needFull, err = s.watchOnceUpdates(ctx, forceFullSync)
		} else {
			progressed, err = s.watchOnce(ctx)
		}
		if ctx.Err() != nil {
			break
		}
		if progressed {
			attempt = 0
			forceFullSync = false
		}
		if needFull {
			forceFullSync = true
		}
		if err != nil && !errors.Is(err, io.EOF) {
			s.setLastError(err)
		}

		delay := FullJitterBackoff(s.backoffBase, s.backoffMax, attempt)
		attempt++
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}

	s.setConnected(false)
	wg.Wait()
	s.mu.RLock()
	regDone := s.mlkemRegDone
	s.mu.RUnlock()
	if regDone != nil {
		<-regDone
	}
	// Cleanly stop/flush any pending PSK debounce timer so no timers leak on exit.
	if flushErr := s.stopAndFlushDebounce(false); flushErr != nil {
		s.setLastError(flushErr)
	}
	return ctx.Err()
}

func (s *Syncer) hasUnpersistedSelfRevoked() bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.unpersistedSelfRevokedEpoch != 0
}

func (s *Syncer) syncRequestEpoch() uint64 {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.unpersistedSelfRevokedEpoch != 0 {
		return 0
	}
	if s.currentTable == nil {
		if s.coldStartPending {
			return 0
		}
		return s.lastSeen()
	}
	return s.currentTable.Epoch
}

func (s *Syncer) watchOnceUpdates(ctx context.Context, forceFullSync bool) (bool, bool, error) {
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	reqEpoch := uint64(0)
	if !forceFullSync {
		reqEpoch = s.syncRequestEpoch()
	}
	stream, err := s.client.WatchKeyTableUpdates(streamCtx, &rcnpb.SyncRequest{
		LastSeenEpoch: reqEpoch,
	})
	if err != nil {
		s.setConnected(false)
		return false, false, fmt.Errorf("watch key table updates: %w", err)
	}
	s.setConnected(true)
	defer s.setConnected(false)

	progressed := false
	for {
		upd, err := stream.Recv()
		if err != nil {
			return progressed, false, err
		}
		if err := s.applyUpdate(ctx, upd, true); err != nil {
			needFullSync := errors.Is(err, keytable.ErrNilKeyTable) ||
				errors.Is(err, keytable.ErrDeltaBaseEpochMismatch) ||
				errors.Is(err, keytable.ErrDeltaDigestMismatch)
			if needFullSync {
				// Reconnect with LastSeenEpoch=0 to request a full snapshot resync.
				return progressed, true, err
			}
			if s.hasUnpersistedSelfRevoked() {
				// Break out of the open stream so Run reconnects with
				// syncRequestEpoch() == 0 and retries persisting the revocation epoch.
				return progressed, false, err
			}
			// Keep listening on the open stream so a subsequent valid update
			// (for example after RefreshLease) can still be received.
			continue
		}
		progressed = true
	}
}

func (s *Syncer) watchOnce(ctx context.Context) (bool, error) {
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	stream, err := s.client.WatchKeyTable(streamCtx, &rcnpb.SyncRequest{
		LastSeenEpoch: s.syncRequestEpoch(),
	})
	if err != nil {
		s.setConnected(false)
		return false, fmt.Errorf("watch key table: %w", err)
	}
	s.setConnected(true)
	defer s.setConnected(false)

	progressed := false
	for {
		skt, err := stream.Recv()
		if err != nil {
			return progressed, err
		}
		if err := s.applySignedTable(ctx, skt, true); err != nil {
			if s.hasUnpersistedSelfRevoked() {
				// Break out of the open stream so Run reconnects with
				// syncRequestEpoch() == 0 and retries persisting the revocation epoch.
				return progressed, err
			}
			// Keep listening on the open stream so a subsequent valid epoch
			// (for example after RefreshLease) can still be received.
			continue
		}
		progressed = true
	}
}

func (s *Syncer) runWatchdog(ctx context.Context) {
	ticker := time.NewTicker(s.watchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.CheckLease(); err != nil {
				s.setLastError(err)
			}
		}
	}
}

// IsAuthorizedPeer reports whether pub is currently an authorized, non-revoked
// remote peer under a valid, unexpired KeyTable lease.
func (s *Syncer) IsAuthorizedPeer(pub [32]byte) bool {
	if pub == ([32]byte{}) || pub == s.selfPubKey {
		return false
	}
	if s.revocations != nil {
		if s.selfPubKey != ([32]byte{}) && s.revocations.IsRevoked(s.selfPubKey) {
			return false
		}
		if s.revocations.IsRevoked(pub) {
			return false
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.leaseExpired || s.isLeaseExpiredLocked() {
		return false
	}
	_, ok := s.peerSet[pub]
	return ok
}

// Status returns a concurrency-safe snapshot of the Syncer's state and active peers.
func (s *Syncer) Status() SyncStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	pskCount := 0
	for _, p := range s.peers {
		if p.HasPresharedKey() {
			pskCount++
		}
	}

	return SyncStatus{
		Epoch:             s.lastSeenEpoch,
		PeerCount:         len(s.peers),
		PSKPeerCount:      pskCount,
		ExpiresAt:         s.expiresAt,
		LeaseExpired:      s.leaseExpired,
		Connected:         s.connected,
		LastError:         s.lastErr,
		Peers:             wireguard.ClonePeerConfigs(s.peers),
		DeltasApplied:     s.deltasApplied,
		FullTablesApplied: s.fullTablesApplied,
	}
}

// WaitForEpoch blocks until the Syncer has verified and applied a KeyTable with
// epoch >= targetEpoch, or until ctx is canceled.
func (s *Syncer) WaitForEpoch(ctx context.Context, targetEpoch uint64) error {
	for {
		s.mu.RLock()
		if s.notifiedEpoch >= targetEpoch {
			s.mu.RUnlock()
			return nil
		}
		ch := s.epochNotify
		s.mu.RUnlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (s *Syncer) lastSeen() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastSeenEpoch
}

func (s *Syncer) setConnected(connected bool) {
	s.mu.Lock()
	s.connected = connected
	s.mu.Unlock()
}

func (s *Syncer) setLastError(err error) {
	s.mu.Lock()
	if err == nil {
		s.lastErr = ""
	} else {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
}

func (s *Syncer) clearLastError() {
	s.mu.Lock()
	s.lastErr = ""
	s.mu.Unlock()
}
