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
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
)

const (
	// LastSeenEpochSettingKey is the SQLite Settings key persisting the highest
	// verified KeyTable epoch across restarts to prevent rollback attacks.
	LastSeenEpochSettingKey = "coord.last_seen_epoch"

	// DefaultWatchdogInterval is the default frequency at which the background
	// lease-expiry watchdog checks whether the current KeyTable lease has expired.
	DefaultWatchdogInterval = 5 * time.Second

	initialReconnectBackoff = 50 * time.Millisecond
	maxReconnectBackoff     = 2 * time.Second
)

// SyncStatus is an immutable snapshot of a Syncer's live synchronization state.
type SyncStatus struct {
	Epoch        uint64
	PeerCount    int
	ExpiresAt    time.Time
	LeaseExpired bool
	Connected    bool
	LastError    string
	Peers        []wireguard.PeerConfig
}

// Config configures a Syncer instance.
type Config struct {
	Client           rcnpb.CoordinationClient
	Verifier         *keytable.Verifier
	Backend          wireguard.Backend
	DB               *db.Database
	SelfPubKey       [32]byte
	Now              func() time.Time
	WatchdogInterval time.Duration
}

// Syncer maintains fail-closed KeyTable synchronization between a Coordination
// gRPC service and a local wireguard.Backend. All exported methods are safe for
// concurrent use.
type Syncer struct {
	client           rcnpb.CoordinationClient
	verifier         *keytable.Verifier
	backend          wireguard.Backend
	db               *db.Database
	selfPubKey       [32]byte
	now              func() time.Time
	watchdogInterval time.Duration

	// applyMu serializes table verification/application, persistence, and lease
	// expiry purges so backend and database updates are strictly ordered.
	applyMu sync.Mutex

	// mu protects the in-memory status snapshot fields and epochNotify channel.
	mu            sync.RWMutex
	lastSeenEpoch uint64
	expiresAt     time.Time
	leaseExpired  bool
	connected     bool
	lastErr       string
	peers         []wireguard.PeerConfig
	epochNotify   chan struct{}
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
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	watchdog := cfg.WatchdogInterval
	if watchdog <= 0 {
		watchdog = DefaultWatchdogInterval
	}

	var initialEpoch uint64
	if cfg.DB != nil {
		raw := strings.TrimSpace(cfg.DB.GetKeyString(LastSeenEpochSettingKey))
		if raw != "" {
			parsed, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("syncer: parse persisted %s %q: %w", LastSeenEpochSettingKey, raw, err)
			}
			initialEpoch = parsed
		}
	}

	return &Syncer{
		client:           cfg.Client,
		verifier:         cfg.Verifier,
		backend:          cfg.Backend,
		db:               cfg.DB,
		selfPubKey:       cfg.SelfPubKey,
		now:              nowFn,
		watchdogInterval: watchdog,
		lastSeenEpoch:    initialEpoch,
		epochNotify:      make(chan struct{}),
	}, nil
}

// ApplySignedTable verifies skt fail-closed against the pinned verifier, current
// clock, and highest seen epoch, reconciles remote peers, applies them to the
// backend, and durably persists last_seen_epoch when a database is configured.
func (s *Syncer) ApplySignedTable(skt *rcnpb.SignedKeyTable) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	lastSeen := s.lastSeen()
	kt, err := s.verifier.VerifySignedKeyTable(skt, s.now(), lastSeen)
	if err != nil {
		s.setLastError(err)
		return err
	}

	peers, err := wireguard.Reconcile(kt, s.selfPubKey)
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("reconcile key table: %w", err)
	}

	if err := s.backend.ApplyPeers(peers); err != nil {
		s.setLastError(err)
		return fmt.Errorf("apply wireguard peers: %w", err)
	}

	if s.db != nil {
		if err := s.db.PutKey(LastSeenEpochSettingKey, strconv.FormatUint(kt.Epoch, 10)); err != nil {
			s.setLastError(err)
			return fmt.Errorf("persist %s: %w", LastSeenEpochSettingKey, err)
		}
	}

	s.mu.Lock()
	s.lastSeenEpoch = kt.Epoch
	s.expiresAt = time.Unix(kt.ExpiresAtUnix, 0).UTC()
	s.leaseExpired = false
	s.lastErr = ""
	s.peers = wireguard.ClonePeerConfigs(peers)
	close(s.epochNotify)
	s.epochNotify = make(chan struct{})
	s.mu.Unlock()
	return nil
}

// CheckLease checks whether the active verified KeyTable lease has expired.
// When local time exceeds expires_at_unix, it immediately purges all peers from
// the backend fail-closed, clears active peers, and marks LeaseExpired true.
func (s *Syncer) CheckLease() (bool, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	s.mu.RLock()
	expiresAt := s.expiresAt
	alreadyExpired := s.leaseExpired
	hasPeers := len(s.peers) > 0
	s.mu.RUnlock()

	if expiresAt.IsZero() {
		return false, nil
	}
	if s.now().Unix() <= expiresAt.Unix() {
		return false, nil
	}

	if !alreadyExpired || hasPeers {
		if err := s.backend.PurgeAllPeers(); err != nil {
			s.setLastError(err)
			return true, fmt.Errorf("purge expired peers: %w", err)
		}
	}

	s.mu.Lock()
	s.peers = nil
	s.leaseExpired = true
	s.lastErr = keytable.ErrLeaseExpired.Error()
	s.mu.Unlock()
	return true, nil
}

// SyncOnce performs a single GetKeyTable RPC and applies the returned signed
// KeyTable. If the server's latest epoch matches the already-accepted epoch and
// its lease is still valid, SyncOnce returns nil without error.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	if s.client == nil {
		return errors.New("syncer: coordination client is required")
	}
	lastSeen := s.lastSeen()
	skt, err := s.client.GetKeyTable(ctx, &rcnpb.SyncRequest{LastSeenEpoch: lastSeen})
	if err != nil {
		s.setLastError(err)
		return fmt.Errorf("get key table: %w", err)
	}

	err = s.ApplySignedTable(skt)
	if err == nil {
		return nil
	}
	if errors.Is(err, keytable.ErrEpochRollback) {
		// VerifySignedKeyTable validates signatures before checking epoch
		// monotonicity, so an unchanged epoch (kt.Epoch == lastSeen) with an
		// unexpired lease simply means coord has no newer snapshot yet.
		kt := &rcnpb.KeyTable{}
		if unmarshalErr := proto.Unmarshal(skt.GetCanonicalPayload(), kt); unmarshalErr == nil && kt.Epoch == lastSeen {
			if s.now().Unix() > kt.ExpiresAtUnix {
				return keytable.ErrLeaseExpired
			}
			s.clearLastError()
			return nil
		}
	}
	return err
}

// Run streams KeyTable updates via WatchKeyTable with reconnect backoff and
// runs the background lease-expiry watchdog until ctx is canceled.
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

	backoff := initialReconnectBackoff
	for ctx.Err() == nil {
		progressed, err := s.watchOnce(ctx)
		if ctx.Err() != nil {
			break
		}
		if progressed {
			backoff = initialReconnectBackoff
		}
		if err != nil && !errors.Is(err, io.EOF) {
			s.setLastError(err)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		backoff = min(backoff*2, maxReconnectBackoff)
	}

	s.setConnected(false)
	wg.Wait()
	return ctx.Err()
}

func (s *Syncer) watchOnce(ctx context.Context) (bool, error) {
	stream, err := s.client.WatchKeyTable(ctx, &rcnpb.SyncRequest{
		LastSeenEpoch: s.lastSeen(),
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
		if err := s.ApplySignedTable(skt); err != nil {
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

// Status returns a concurrency-safe snapshot of the Syncer's state and active peers.
func (s *Syncer) Status() SyncStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return SyncStatus{
		Epoch:        s.lastSeenEpoch,
		PeerCount:    len(s.peers),
		ExpiresAt:    s.expiresAt,
		LeaseExpired: s.leaseExpired,
		Connected:    s.connected,
		LastError:    s.lastErr,
		Peers:        wireguard.ClonePeerConfigs(s.peers),
	}
}

// WaitForEpoch blocks until the Syncer has verified and applied a KeyTable with
// epoch >= targetEpoch, or until ctx is canceled.
func (s *Syncer) WaitForEpoch(ctx context.Context, targetEpoch uint64) error {
	for {
		s.mu.RLock()
		if s.lastSeenEpoch >= targetEpoch {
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
