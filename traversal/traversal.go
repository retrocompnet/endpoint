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

// Package traversal manages NAT traversal for RCN endpoints, combining periodic
// RFC 5389 STUN underlay discovery with automatic per-peer failover to the
// blind encrypted UDP relay.
package traversal

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"retrocomp.network/coord/stun"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/relay"
)

const (
	// DefaultSTUNInterval is the default interval between periodic STUN underlay
	// discovery probes.
	DefaultSTUNInterval = 5 * time.Minute

	// DefaultSTUNJitterFraction is the default +/- fractional jitter applied to
	// periodic STUN probes when Interval >= 1s to avoid fleet-wide STUN spikes.
	DefaultSTUNJitterFraction = 0.20

	// DefaultSTUNTimeout is the default timeout applied to each STUN probe and
	// coordination UpdateUnderlay RPC.
	DefaultSTUNTimeout = 3 * time.Second

	// DefaultRelayKeepaliveInterval is the default period between blind-relay
	// keepalive control frames.
	DefaultRelayKeepaliveInterval = 30 * time.Second

	// DefaultDirectFailThreshold is the default number of consecutive direct UDP
	// failures before switching a peer to PathBlindRelay.
	DefaultDirectFailThreshold = 2
)

// Sentinel errors returned by traversal components.
var (
	ErrMissingSTUNAddr   = errors.New("traversal: STUN address is required")
	ErrInvalidSTUNAddr   = errors.New("traversal: discovered STUN underlay address is invalid")
	ErrMissingRelayAddr  = errors.New("traversal: relay address is required")
	ErrRelayNotConnected = errors.New("traversal: blind relay is not connected")

	ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")
	ipv6ULALanPrefix        = netip.MustParsePrefix("fc00::/7")

	disallowedUnderlayPrefixesIPv4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("10.128.0.0/10"),
		netip.MustParsePrefix("10.253.0.0/16"),
		netip.MustParsePrefix("10.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}

	// IANA special-purpose allocations carved out of 2000::/3.
	disallowedUnderlayPrefixesIPv6Global = []netip.Prefix{
		netip.MustParsePrefix("2001::/23"),     // Teredo, PCP, benchmarking, AMT, AS112, ORCHID, ORCHIDv2, DRIP
		netip.MustParsePrefix("2001:db8::/32"), // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),     // RFC 3056 6to4
		netip.MustParsePrefix("3fff::/20"),     // RFC 9637 Documentation
	}
	ipv4BroadcastAddr = netip.MustParseAddr("255.255.255.255")
)

func isValidUnderlayAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr == ipv4BroadcastAddr {
		return false
	}
	if addr.Is6() {
		if ipv6ULALanPrefix.Contains(addr) {
			return true
		}
		if !ipv6GlobalUnicastPrefix.Contains(addr) {
			return false
		}
		for _, p := range disallowedUnderlayPrefixesIPv6Global {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	for _, p := range disallowedUnderlayPrefixesIPv4 {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// PathMode identifies the active transport path selected for a remote peer.
type PathMode int

const (
	// PathDirect sends datagrams directly to the peer's UDP endpoint.
	PathDirect PathMode = iota

	// PathBlindRelay encapsulates opaque datagrams through the blind UDP relay.
	PathBlindRelay
)

// String returns a human-readable name for m.
func (m PathMode) String() string {
	switch m {
	case PathDirect:
		return "direct"
	case PathBlindRelay:
		return "blind_relay"
	default:
		return fmt.Sprintf("PathMode(%d)", int(m))
	}
}

// Status is a point-in-time snapshot of STUN underlay discovery and blind-relay
// fallback telemetry.
type Status struct {
	LastUnderlay       string
	STUNDiscoveries    uint64
	UnderlayUpdates    uint64
	RelayConnected     bool
	RelayedPacketsSent uint64
	RelayedPacketsRecv uint64
	RelayedPeersCount  int
	LastError          string
}

// STUNConfig configures a STUNRefresher instance.
type STUNConfig struct {
	STUNAddr       string
	CoordClient    rcnpb.CoordinationClient
	Interval       time.Duration
	Timeout        time.Duration
	AdvertisedPort uint16
	DiscoverFn     func(ctx context.Context, addr string) (netip.AddrPort, error)
	JitterFraction float64
}

// STUNRefresher periodically probes an RFC 5389 STUN server to discover this
// endpoint's public UDP underlay address and publishes changes to the
// coordination service via UpdateUnderlay. All exported methods are safe for
// concurrent use.
type STUNRefresher struct {
	stunAddr       string
	coordClient    rcnpb.CoordinationClient
	interval       time.Duration
	timeout        time.Duration
	advertisedPort uint16
	discoverFn     func(ctx context.Context, addr string) (netip.AddrPort, error)
	jitterFraction float64

	refreshMu sync.Mutex

	mu              sync.RWMutex
	lastUnderlay    string
	lastReported    netip.AddrPort
	hasReported     bool
	stunDiscoveries uint64
	underlayUpdates uint64
	lastError       string
}

// NewSTUNRefresher constructs a STUNRefresher from cfg, applying defaults for
// zero Interval, Timeout, and DiscoverFn fields.
func NewSTUNRefresher(cfg STUNConfig) (*STUNRefresher, error) {
	if cfg.STUNAddr == "" && cfg.DiscoverFn == nil {
		return nil, ErrMissingSTUNAddr
	}
	if cfg.Interval < 0 {
		return nil, fmt.Errorf("traversal: STUN interval must be non-negative, got %v", cfg.Interval)
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("traversal: STUN timeout must be non-negative, got %v", cfg.Timeout)
	}
	if cfg.JitterFraction < 0 || cfg.JitterFraction >= 1 {
		return nil, fmt.Errorf("traversal: STUN jitter fraction must be in [0, 1), got %v", cfg.JitterFraction)
	}

	interval := cfg.Interval
	if interval == 0 {
		interval = DefaultSTUNInterval
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultSTUNTimeout
	}
	discoverFn := cfg.DiscoverFn
	if discoverFn == nil {
		discoverFn = stun.DiscoverUnderlay
	}
	jitterFraction := cfg.JitterFraction
	if jitterFraction == 0 && interval >= time.Second {
		jitterFraction = DefaultSTUNJitterFraction
	}

	return &STUNRefresher{
		stunAddr:       cfg.STUNAddr,
		coordClient:    cfg.CoordClient,
		interval:       interval,
		timeout:        timeout,
		advertisedPort: cfg.AdvertisedPort,
		discoverFn:     discoverFn,
		jitterFraction: jitterFraction,
	}, nil
}

// RefreshOnce probes the configured STUN server once and, if the discovered
// public UDP address differs from the last reported address (or on the first
// successful probe), publishes it to CoordClient via UpdateUnderlay.
// It returns the discovered address, whether an UpdateUnderlay RPC was sent,
// and any error encountered.
func (r *STUNRefresher) RefreshOnce(ctx context.Context) (netip.AddrPort, bool, error) {
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, false, err
	}

	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	discovered, err := r.discoverFn(probeCtx, r.stunAddr)
	if err != nil {
		r.setLastError(err.Error())
		return netip.AddrPort{}, false, fmt.Errorf("discover STUN underlay: %w", err)
	}
	if !discovered.IsValid() || !discovered.Addr().IsValid() || discovered.Port() == 0 {
		r.setLastError(ErrInvalidSTUNAddr.Error())
		return netip.AddrPort{}, false, ErrInvalidSTUNAddr
	}
	unmapped := discovered.Addr().Unmap().WithZone("")
	if !isValidUnderlayAddr(unmapped) {
		err := fmt.Errorf("%w: disallowed underlay IP %s", ErrInvalidSTUNAddr, unmapped)
		r.setLastError(err.Error())
		return netip.AddrPort{}, false, err
	}
	discovered = netip.AddrPortFrom(unmapped, discovered.Port())
	published := discovered
	if r.advertisedPort > 0 {
		published = netip.AddrPortFrom(discovered.Addr(), r.advertisedPort)
	}

	r.mu.Lock()
	r.stunDiscoveries++
	r.lastUnderlay = published.String()
	changed := !r.hasReported || r.lastReported != published
	r.mu.Unlock()

	if !changed {
		r.setLastError("")
		return published, false, nil
	}

	if r.coordClient == nil {
		r.mu.Lock()
		r.lastReported = published
		r.hasReported = true
		r.lastError = ""
		r.mu.Unlock()
		return published, false, nil
	}

	req := &rcnpb.UpdateUnderlayRequest{
		UnderlayEndpoints: []*rcnpb.UnderlayEndpoint{{
			Host: published.Addr().String(),
			Port: uint32(published.Port()),
		}},
	}
	if _, err := r.coordClient.UpdateUnderlay(probeCtx, req); err != nil {
		r.setLastError(err.Error())
		return published, false, fmt.Errorf("update underlay: %w", err)
	}

	r.mu.Lock()
	r.lastReported = published
	r.hasReported = true
	r.underlayUpdates++
	r.lastError = ""
	r.mu.Unlock()
	return published, true, nil
}

// Run performs an immediate STUN discovery probe and then repeats probes at
// Interval (jittered by +/-JitterFraction) until ctx is canceled.
func (r *STUNRefresher) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// RefreshOnce records probe/RPC errors in Status().LastError; continue
	// retrying on the periodic timer until ctx is canceled.
	_, _, _ = r.RefreshOnce(ctx)

	for {
		timer := time.NewTimer(jitteredInterval(r.interval, r.jitterFraction))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
			// RefreshOnce records probe/RPC errors in Status().LastError.
			_, _, _ = r.RefreshOnce(ctx)
		}
	}
}

func jitteredInterval(base time.Duration, frac float64) time.Duration {
	if base <= 0 || frac <= 0 {
		return base
	}
	factor := (1.0 - frac) + 2.0*frac*rand.Float64()
	d := time.Duration(float64(base) * factor)
	if d <= 0 {
		return time.Nanosecond
	}
	return d
}

// Status returns a thread-safe snapshot of STUN discovery counters and state.
func (r *STUNRefresher) Status() Status {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return Status{
		LastUnderlay:    r.lastUnderlay,
		STUNDiscoveries: r.stunDiscoveries,
		UnderlayUpdates: r.underlayUpdates,
		LastError:       r.lastError,
	}
}

func (r *STUNRefresher) setLastError(msg string) {
	r.mu.Lock()
	r.lastError = msg
	r.mu.Unlock()
}

// RelayConfig configures a RelayFallback instance.
type RelayConfig struct {
	RelayAddr           string
	SelfWGPub           [32]byte
	KeepaliveInterval   time.Duration
	DirectFailThreshold int
	DialFn              func(relayAddr string, selfWGPub [32]byte) (*relay.Client, error)
}

type peerPathState struct {
	mode        PathMode
	consecFails int
}

// RelayFallback tracks per-peer direct vs. blind-relay transport modes with
// failure-threshold hysteresis and maintains a live UDP client connection to
// the RCN blind relay. All exported methods are safe for concurrent use.
type RelayFallback struct {
	relayAddr           string
	selfWGPub           [32]byte
	keepaliveInterval   time.Duration
	directFailThreshold int
	dialFn              func(relayAddr string, selfWGPub [32]byte) (*relay.Client, error)

	connMu sync.Mutex

	mu             sync.RWMutex
	client         *relay.Client
	relayConnected bool
	peers          map[[32]byte]*peerPathState
	lastError      string

	relayedPacketsSent atomic.Uint64
	relayedPacketsRecv atomic.Uint64
}

// NewRelayFallback constructs a RelayFallback from cfg, applying defaults for
// zero KeepaliveInterval, DirectFailThreshold, and DialFn fields.
func NewRelayFallback(cfg RelayConfig) (*RelayFallback, error) {
	if cfg.RelayAddr == "" && cfg.DialFn == nil {
		return nil, ErrMissingRelayAddr
	}
	if cfg.SelfWGPub == ([32]byte{}) {
		return nil, relay.ErrZeroPublicKey
	}
	if cfg.KeepaliveInterval < 0 {
		return nil, fmt.Errorf("traversal: keepalive interval must be non-negative, got %v", cfg.KeepaliveInterval)
	}
	if cfg.DirectFailThreshold < 0 {
		return nil, fmt.Errorf("traversal: direct fail threshold must be non-negative, got %d", cfg.DirectFailThreshold)
	}

	keepaliveInterval := cfg.KeepaliveInterval
	if keepaliveInterval == 0 {
		keepaliveInterval = DefaultRelayKeepaliveInterval
	}
	threshold := cfg.DirectFailThreshold
	if threshold == 0 {
		threshold = DefaultDirectFailThreshold
	}
	dialFn := cfg.DialFn
	if dialFn == nil {
		dialFn = relay.Dial
	}

	return &RelayFallback{
		relayAddr:           cfg.RelayAddr,
		selfWGPub:           cfg.SelfWGPub,
		keepaliveInterval:   keepaliveInterval,
		directFailThreshold: threshold,
		dialFn:              dialFn,
		peers:               make(map[[32]byte]*peerPathState),
	}, nil
}

// PathFor returns the current PathMode for peer (defaulting to PathDirect).
func (r *RelayFallback) PathFor(peer [32]byte) PathMode {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if st, ok := r.peers[peer]; ok {
		return st.mode
	}
	return PathDirect
}

// RecordDirectFailure records one consecutive direct UDP send failure for peer
// and promotes peer to PathBlindRelay once DirectFailThreshold consecutive
// failures have been observed. It returns the resulting PathMode.
func (r *RelayFallback) RecordDirectFailure(peer [32]byte) PathMode {
	r.mu.Lock()
	defer r.mu.Unlock()

	st, ok := r.peers[peer]
	if !ok {
		st = &peerPathState{mode: PathDirect}
		r.peers[peer] = st
	}
	st.consecFails++
	if st.consecFails >= r.directFailThreshold {
		st.mode = PathBlindRelay
	}
	return st.mode
}

// RecordDirectSuccess resets consecutive failure tracking for peer and promotes
// it back to PathDirect.
func (r *RelayFallback) RecordDirectSuccess(peer [32]byte) {
	r.mu.Lock()
	delete(r.peers, peer)
	r.mu.Unlock()
}

// RemovePeer deletes all tracked path state for peer.
func (r *RelayFallback) RemovePeer(peer [32]byte) {
	r.mu.Lock()
	delete(r.peers, peer)
	r.mu.Unlock()
}

// Connect dials the blind relay server and sends an initial Register control
// frame. Calling Connect when already connected is a no-op.
func (r *RelayFallback) Connect(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.connMu.Lock()
	defer r.connMu.Unlock()

	if r.isConnected() {
		return nil
	}

	client, err := r.dialFn(r.relayAddr, r.selfWGPub)
	if err != nil {
		r.setLastError(err.Error())
		return fmt.Errorf("dial blind relay: %w", err)
	}
	if err := client.Register(); err != nil {
		// Best-effort cleanup of the newly opened UDP socket on registration failure.
		_ = client.Close()
		r.setLastError(err.Error())
		return fmt.Errorf("register with blind relay: %w", err)
	}

	r.mu.Lock()
	r.client = client
	r.relayConnected = true
	r.lastError = ""
	r.mu.Unlock()
	return nil
}

// SendViaRelay forwards opaque payload bytes to peer through the connected
// blind relay server.
func (r *RelayFallback) SendViaRelay(peer [32]byte, payload []byte) error {
	client := r.currentClient()
	if client == nil {
		return ErrRelayNotConnected
	}
	if err := client.Forward(peer, payload); err != nil {
		r.setLastError(err.Error())
		return fmt.Errorf("forward via blind relay: %w", err)
	}
	r.relayedPacketsSent.Add(1)
	return nil
}

// SendToPeer delivers payload to peer using directSend when peer is in
// PathDirect and directAddr/directSend are available. If directSend fails,
// SendToPeer records the failure and immediately falls back to SendViaRelay
// when connected. When peer is in PathBlindRelay or no direct path is given,
// SendToPeer sends directly through SendViaRelay.
func (r *RelayFallback) SendToPeer(
	peer [32]byte,
	directAddr string,
	directSend func(addr string, pkt []byte) error,
	payload []byte,
) (usedRelay bool, err error) {
	if r.PathFor(peer) == PathDirect && directSend != nil && directAddr != "" {
		directErr := directSend(directAddr, payload)
		if directErr == nil {
			r.RecordDirectSuccess(peer)
			return false, nil
		}
		r.RecordDirectFailure(peer)
		if r.isConnected() {
			return true, r.SendViaRelay(peer, payload)
		}
		return false, directErr
	}
	return true, r.SendViaRelay(peer, payload)
}

// Run connects to the blind relay if not already connected, sends periodic
// keepalives, and reads incoming forwarded packets until ctx is canceled.
// For each received packet, Run invokes onPacket and forwards any non-nil reply
// back to the sender through the blind relay. The relay client is closed cleanly
// before Run returns.
func (r *RelayFallback) Run(
	ctx context.Context,
	onPacket func(sender [32]byte, payload []byte) (reply []byte, err error),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.Connect(ctx); err != nil {
		return err
	}

	loopCtx, cancelLoop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.runKeepalives(loopCtx)
	}()

	defer func() {
		cancelLoop()
		wg.Wait()
		if closeErr := r.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			r.setLastError(closeErr.Error())
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		client := r.currentClient()
		if client == nil {
			return ErrRelayNotConnected
		}
		sender, payload, err := client.ReadPacket(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			r.setLastError(err.Error())
			return fmt.Errorf("read relayed packet: %w", err)
		}

		r.relayedPacketsRecv.Add(1)
		if onPacket == nil {
			continue
		}
		reply, handleErr := onPacket(sender, payload)
		if handleErr != nil {
			r.setLastError(handleErr.Error())
			continue
		}
		if reply != nil {
			if sendErr := r.SendViaRelay(sender, reply); sendErr != nil {
				r.setLastError(sendErr.Error())
			}
		}
	}
}

func (r *RelayFallback) runKeepalives(ctx context.Context) {
	ticker := time.NewTicker(r.keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			client := r.currentClient()
			if client == nil {
				return
			}
			if err := client.Keepalive(); err != nil {
				r.setLastError(err.Error())
			}
		}
	}
}

// Close closes the underlying blind-relay client socket and marks the relay as
// disconnected. Calling Close multiple times is safe.
func (r *RelayFallback) Close() error {
	r.connMu.Lock()
	defer r.connMu.Unlock()

	r.mu.Lock()
	client := r.client
	r.client = nil
	r.relayConnected = false
	r.mu.Unlock()

	if client == nil {
		return nil
	}
	if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// Status returns a thread-safe snapshot of blind-relay connection state, packet
// counters, and the number of peers currently routed via PathBlindRelay.
func (r *RelayFallback) Status() Status {
	r.mu.RLock()
	connected := r.relayConnected
	lastErr := r.lastError
	relayedPeers := 0
	for _, st := range r.peers {
		if st.mode == PathBlindRelay {
			relayedPeers++
		}
	}
	r.mu.RUnlock()

	return Status{
		RelayConnected:     connected,
		RelayedPacketsSent: r.relayedPacketsSent.Load(),
		RelayedPacketsRecv: r.relayedPacketsRecv.Load(),
		RelayedPeersCount:  relayedPeers,
		LastError:          lastErr,
	}
}

func (r *RelayFallback) isConnected() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.relayConnected && r.client != nil
}

func (r *RelayFallback) currentClient() *relay.Client {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.relayConnected {
		return nil
	}
	return r.client
}

func (r *RelayFallback) setLastError(msg string) {
	r.mu.Lock()
	r.lastError = msg
	r.mu.Unlock()
}

// CombinedStatusProvider merges STUNRefresher and RelayFallback status into a
// single Status snapshot. Either field may be nil.
type CombinedStatusProvider struct {
	STUN  *STUNRefresher
	Relay *RelayFallback
}

// Status returns a merged snapshot of STUN underlay discovery and blind-relay
// fallback telemetry.
func (c *CombinedStatusProvider) Status() Status {
	var out Status
	if c == nil {
		return out
	}
	if c.STUN != nil {
		st := c.STUN.Status()
		out.LastUnderlay = st.LastUnderlay
		out.STUNDiscoveries = st.STUNDiscoveries
		out.UnderlayUpdates = st.UnderlayUpdates
		out.LastError = st.LastError
	}
	if c.Relay != nil {
		rs := c.Relay.Status()
		out.RelayConnected = rs.RelayConnected
		out.RelayedPacketsSent = rs.RelayedPacketsSent
		out.RelayedPacketsRecv = rs.RelayedPacketsRecv
		out.RelayedPeersCount = rs.RelayedPeersCount
		if rs.LastError != "" {
			if out.LastError != "" {
				out.LastError += "; " + rs.LastError
			} else {
				out.LastError = rs.LastError
			}
		}
	}
	return out
}
