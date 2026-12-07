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

package traversal

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"retrocomp.network/relay"
)

const (
	maxWGBridgeDatagramSize = 65535

	// DefaultWGBridgeMaxPeers caps the number of concurrent per-peer loopback
	// sockets managed by a WGBridge when WGBridgeConfig.MaxPeers is unset,
	// staying safely below the default Linux RLIMIT_NOFILE (1024).
	DefaultWGBridgeMaxPeers = 256

	// DefaultWGBridgeIdleTTL is the default inactivity duration after which an
	// idle per-peer loopback bridge socket is eligible for eviction.
	DefaultWGBridgeIdleTTL = 10 * time.Minute
)

// Sentinel errors returned by WGBridge authorization and capacity checks.
var (
	ErrUnauthorizedPeer  = errors.New("traversal: peer is not authorized")
	ErrWGBridgePeerLimit = errors.New("traversal: WireGuard relay bridge peer limit reached")
)

// WGBridgeConfig configures a WGBridge instance.
type WGBridgeConfig struct {
	WGLocalAddr   string
	SendViaRelay  func(peerWGPub [32]byte, payload []byte) error
	AuthorizePeer func(peerWGPub [32]byte) bool
	MaxPeers      int
	IdleTTL       time.Duration
	Now           func() time.Time
	// OnEvictedLocked, if non-nil, is invoked while holding WGBridge's
	// internal mutex immediately after removing evicted idle peers from the
	// bridge map so callers can atomically reset leaf per-peer state without
	// TOCTOU races against concurrent peer re-addition. Callbacks must not
	// re-enter WGBridge or acquire locks that call back into WGBridge.
	OnEvictedLocked func(peers [][32]byte)
	// OnEvicted, if non-nil, is invoked after releasing WGBridge's internal
	// mutex and closing evicted sockets.
	OnEvicted func(peers [][32]byte)
}

type peerBridge struct {
	peerWGPub     [32]byte
	conn          *net.UDPConn
	localEndpoint string
	lastWGAddr    atomic.Pointer[net.UDPAddr]
	lastActivity  atomic.Int64
	closed        atomic.Bool
	done          chan struct{}
}

// WGBridge bridges a local kernel WireGuard UDP socket (wg0) to the RCN blind
// UDP relay using one dedicated loopback 127.0.0.1:<port> socket per relayed
// peer. WireGuard sends encrypted datagrams to a peer's loopback bridge address
// and receives relayed replies arriving from that exact same loopback address.
// All exported methods are safe for concurrent use; callers must call Close
// when finished.
type WGBridge struct {
	wgLocalAddr     *net.UDPAddr
	sendViaRelay    func(peerWGPub [32]byte, payload []byte) error
	authorizePeer   func(peerWGPub [32]byte) bool
	onEvictedLocked func(peers [][32]byte)
	onEvicted       func(peers [][32]byte)
	maxPeers        int
	idleTTL         time.Duration
	now             func() time.Time

	mu     sync.RWMutex
	closed bool
	peers  map[[32]byte]*peerBridge

	wg         sync.WaitGroup
	sendErrors atomic.Uint64
}

// NewWGBridge creates a WGBridge targeting the local WireGuard listen address
// wgLocalAddr (for example "127.0.0.1:51820") and forwarding outbound datagrams
// through sendViaRelay.
func NewWGBridge(
	wgLocalAddr string,
	sendViaRelay func(peerWGPub [32]byte, payload []byte) error,
) (*WGBridge, error) {
	return NewWGBridgeWithConfig(WGBridgeConfig{
		WGLocalAddr:  wgLocalAddr,
		SendViaRelay: sendViaRelay,
	})
}

// NewWGBridgeWithConfig creates a WGBridge from cfg, applying
// DefaultWGBridgeMaxPeers when cfg.MaxPeers is zero.
func NewWGBridgeWithConfig(cfg WGBridgeConfig) (*WGBridge, error) {
	if cfg.WGLocalAddr == "" {
		return nil, errors.New("traversal: local WireGuard address is required")
	}
	resolved, err := net.ResolveUDPAddr("udp", cfg.WGLocalAddr)
	if err != nil {
		return nil, fmt.Errorf("traversal: resolve local WireGuard address %q: %w", cfg.WGLocalAddr, err)
	}
	if resolved.Port <= 0 {
		return nil, fmt.Errorf("traversal: local WireGuard port must be positive, got %d", resolved.Port)
	}
	if cfg.SendViaRelay == nil {
		return nil, errors.New("traversal: sendViaRelay callback is required")
	}
	if cfg.MaxPeers < 0 {
		return nil, fmt.Errorf("traversal: max peers must be non-negative, got %d", cfg.MaxPeers)
	}
	if cfg.IdleTTL < 0 {
		return nil, fmt.Errorf("traversal: idle TTL must be non-negative, got %v", cfg.IdleTTL)
	}

	maxPeers := cfg.MaxPeers
	if maxPeers == 0 {
		maxPeers = DefaultWGBridgeMaxPeers
	}
	idleTTL := cfg.IdleTTL
	if idleTTL == 0 {
		idleTTL = DefaultWGBridgeIdleTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &WGBridge{
		wgLocalAddr:     resolved,
		sendViaRelay:    cfg.SendViaRelay,
		authorizePeer:   cfg.AuthorizePeer,
		onEvictedLocked: cfg.OnEvictedLocked,
		onEvicted:       cfg.OnEvicted,
		maxPeers:        maxPeers,
		idleTTL:         idleTTL,
		now:             nowFn,
		peers:           make(map[[32]byte]*peerBridge),
	}, nil
}

func closePeerBridges(removed []*peerBridge) {
	for _, pb := range removed {
		// Unblocks readLoop; net.ErrClosed on concurrent teardown is benign.
		_ = pb.conn.Close()
		<-pb.done
	}
}

func (b *WGBridge) finishEvicted(evicted []*peerBridge) {
	if len(evicted) == 0 {
		return
	}
	closePeerBridges(evicted)
	if b.onEvicted != nil {
		peers := make([][32]byte, len(evicted))
		for i, pb := range evicted {
			peers[i] = pb.peerWGPub
		}
		b.onEvicted(peers)
	}
}

// EnsurePeer binds (or reuses) a dedicated 127.0.0.1:<ephemeral> UDP loopback
// socket for peerWGPub and starts forwarding datagrams received from local wg0
// via sendViaRelay. It returns the loopback "127.0.0.1:<port>" endpoint to
// install in WireGuard's peer configuration.
func (b *WGBridge) EnsurePeer(peerWGPub [32]byte) (string, error) {
	if peerWGPub == ([32]byte{}) {
		return "", relay.ErrZeroPublicKey
	}

	b.mu.Lock()
	pb, evicted, err := b.ensurePeerLocked(peerWGPub, true)
	var ep string
	if err == nil {
		ep = pb.localEndpoint
	}
	b.mu.Unlock()
	b.finishEvicted(evicted)
	if err != nil {
		return "", err
	}
	return ep, nil
}

// EnsurePeerForVerifiedTable binds (or reuses) a dedicated 127.0.0.1:<ephemeral>
// UDP loopback socket for peerWGPub without invoking AuthorizePeer. It is
// intended strictly for Syncer.EndpointOverride calls during verified KeyTable
// reconciliation before the new peer set is atomically committed; callers must
// invoke PruneUnauthorized if applying the verified table subsequently fails.
func (b *WGBridge) EnsurePeerForVerifiedTable(peerWGPub [32]byte) (string, error) {
	ep, _, err := b.EnsurePeerForVerifiedTableIf(peerWGPub, nil)
	return ep, err
}

// EnsurePeerForVerifiedTableIf acquires WGBridge's internal mutex, evaluates
// shouldEnsure (when non-nil) while holding the lock, and binds or reuses a
// dedicated 127.0.0.1:<ephemeral> UDP loopback socket for peerWGPub only if
// shouldEnsure returns true. This makes leaf-state checks (such as
// RelayFallback.PathFor) mutually exclusive with OnEvictedLocked so idle
// eviction cannot race between the path check and socket allocation. Callbacks
// must not re-enter WGBridge or acquire locks that call back into WGBridge.
func (b *WGBridge) EnsurePeerForVerifiedTableIf(
	peerWGPub [32]byte,
	shouldEnsure func() bool,
) (string, bool, error) {
	if peerWGPub == ([32]byte{}) {
		return "", false, relay.ErrZeroPublicKey
	}

	b.mu.Lock()
	if shouldEnsure != nil && !shouldEnsure() {
		b.mu.Unlock()
		return "", false, nil
	}
	pb, evicted, err := b.ensurePeerLocked(peerWGPub, false)
	var ep string
	if err == nil {
		ep = pb.localEndpoint
	}
	b.mu.Unlock()
	b.finishEvicted(evicted)
	if err != nil {
		return "", false, err
	}
	return ep, true, nil
}

// TouchPeer refreshes the last-activity timestamp for peerWGPub if a bridge
// socket is currently active for that peer. Calling TouchPeer for an unknown
// peer or a closed bridge is a no-op.
func (b *WGBridge) TouchPeer(peerWGPub [32]byte) {
	b.mu.RLock()
	if !b.closed {
		if pb, ok := b.peers[peerWGPub]; ok {
			pb.lastActivity.Store(b.now().UnixNano())
		}
	}
	b.mu.RUnlock()
}

func (b *WGBridge) collectIdleLocked(now time.Time) []*peerBridge {
	if b.idleTTL <= 0 || len(b.peers) == 0 {
		return nil
	}
	cutoff := now.Add(-b.idleTTL).UnixNano()
	var evicted []*peerBridge
	var evictedPeers [][32]byte
	for k, pb := range b.peers {
		if pb.lastActivity.Load() <= cutoff {
			delete(b.peers, k)
			pb.closed.Store(true)
			evicted = append(evicted, pb)
			if b.onEvictedLocked != nil {
				evictedPeers = append(evictedPeers, k)
			}
		}
	}
	if len(evictedPeers) > 0 && b.onEvictedLocked != nil {
		b.onEvictedLocked(evictedPeers)
	}
	return evicted
}

func (b *WGBridge) ensurePeerLocked(peerWGPub [32]byte, checkAuth bool) (*peerBridge, []*peerBridge, error) {
	if checkAuth && b.authorizePeer != nil && !b.authorizePeer(peerWGPub) {
		return nil, nil, ErrUnauthorizedPeer
	}
	if b.closed {
		return nil, nil, net.ErrClosed
	}
	now := b.now()
	if existing, ok := b.peers[peerWGPub]; ok {
		return existing, nil, nil
	}
	var evicted []*peerBridge
	if b.maxPeers > 0 && len(b.peers) >= b.maxPeers {
		evicted = b.collectIdleLocked(now)
		if len(b.peers) >= b.maxPeers {
			return nil, evicted, fmt.Errorf("%w (%d)", ErrWGBridgePeerLimit, b.maxPeers)
		}
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{
		IP:   net.IPv4(127, 0, 0, 1),
		Port: 0,
	})
	if err != nil {
		return nil, evicted, fmt.Errorf("traversal: bind loopback WGBridge socket: %w", err)
	}

	pb := &peerBridge{
		peerWGPub:     peerWGPub,
		conn:          conn,
		localEndpoint: conn.LocalAddr().String(),
		done:          make(chan struct{}),
	}
	pb.lastActivity.Store(now.UnixNano())
	b.peers[peerWGPub] = pb
	b.wg.Add(1)
	go b.readLoop(pb)
	return pb, evicted, nil
}

func (b *WGBridge) readLoop(pb *peerBridge) {
	defer b.wg.Done()
	defer close(pb.done)

	buf := make([]byte, maxWGBridgeDatagramSize)
	for {
		n, srcAddr, err := pb.conn.ReadFromUDP(buf)
		if err != nil {
			if pb.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		// Reject packets not originating from the configured local WireGuard
		// socket so unprivileged local processes cannot hijack lastWGAddr or
		// inject forged datagrams into the relay.
		if srcAddr == nil || !srcAddr.IP.Equal(b.wgLocalAddr.IP) || srcAddr.Port != b.wgLocalAddr.Port {
			continue
		}
		if b.authorizePeer != nil && !b.authorizePeer(pb.peerWGPub) {
			continue
		}

		pb.lastActivity.Store(b.now().UnixNano())
		addrCopy := &net.UDPAddr{
			IP:   append(net.IP(nil), srcAddr.IP...),
			Port: srcAddr.Port,
			Zone: srcAddr.Zone,
		}
		pb.lastWGAddr.Store(addrCopy)

		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if err := b.sendViaRelay(pb.peerWGPub, pkt); err != nil {
			b.sendErrors.Add(1)
		}
	}
}

// DeliverFromRelay writes an opaque WireGuard ciphertext datagram received from
// senderWGPub over the blind relay out through senderWGPub's dedicated loopback
// socket to the local WireGuard listen address (or the last source address wg0
// sent from). If senderWGPub does not yet have a loopback bridge socket, one is
// automatically bound so inbound-first relayed handshakes roam cleanly.
func (b *WGBridge) DeliverFromRelay(senderWGPub [32]byte, payload []byte) error {
	if senderWGPub == ([32]byte{}) {
		return relay.ErrZeroPublicKey
	}
	if len(payload) == 0 {
		return errors.New("traversal: relayed WireGuard payload is empty")
	}

	b.mu.Lock()
	pb, evicted, err := b.ensurePeerLocked(senderWGPub, true)
	if err != nil {
		b.mu.Unlock()
		b.finishEvicted(evicted)
		return err
	}

	dst := pb.lastWGAddr.Load()
	if dst == nil {
		dst = b.wgLocalAddr
	}
	_, writeErr := pb.conn.WriteToUDP(payload, dst)
	b.mu.Unlock()
	b.finishEvicted(evicted)
	if writeErr != nil {
		return fmt.Errorf("traversal: deliver relayed datagram to local WireGuard %s: %w", dst, writeErr)
	}
	return nil
}

// RemovePeer tears down the loopback socket and forwarding goroutine for
// peerWGPub. Calling RemovePeer for an unknown peer is a no-op.
func (b *WGBridge) RemovePeer(peerWGPub [32]byte) {
	b.mu.Lock()
	pb, ok := b.peers[peerWGPub]
	if !ok {
		b.mu.Unlock()
		return
	}
	delete(b.peers, peerWGPub)
	pb.closed.Store(true)
	b.mu.Unlock()

	// Unblocks readLoop; net.ErrClosed on concurrent teardown is benign.
	_ = pb.conn.Close()
	<-pb.done
}

// PruneUnauthorized tears down loopback sockets and forwarding goroutines for
// every active peer no longer authorized by AuthorizePeer. When AuthorizePeer
// is nil, PruneUnauthorized is a no-op and returns 0.
func (b *WGBridge) PruneUnauthorized() int {
	if b.authorizePeer == nil {
		return 0
	}

	b.mu.Lock()
	if b.closed || len(b.peers) == 0 {
		b.mu.Unlock()
		return 0
	}
	var removed []*peerBridge
	for k, pb := range b.peers {
		if !b.authorizePeer(k) {
			delete(b.peers, k)
			pb.closed.Store(true)
			removed = append(removed, pb)
		}
	}
	b.mu.Unlock()

	for _, pb := range removed {
		// Unblocks readLoop; net.ErrClosed on concurrent teardown is benign.
		_ = pb.conn.Close()
		<-pb.done
	}
	return len(removed)
}

// PruneIdle tears down loopback sockets and forwarding goroutines for every
// peer that has been inactive for at least IdleTTL and returns the number of
// evicted peers.
func (b *WGBridge) PruneIdle() int {
	b.mu.Lock()
	if b.closed || len(b.peers) == 0 {
		b.mu.Unlock()
		return 0
	}
	removed := b.collectIdleLocked(b.now())
	b.mu.Unlock()

	b.finishEvicted(removed)
	return len(removed)
}

// PurgeAll tears down all active per-peer loopback sockets and forwarding
// goroutines while keeping the WGBridge open for future authorized peers.
func (b *WGBridge) PurgeAll() {
	b.mu.Lock()
	if b.closed || len(b.peers) == 0 {
		b.mu.Unlock()
		return
	}
	removed := make([]*peerBridge, 0, len(b.peers))
	for k, pb := range b.peers {
		pb.closed.Store(true)
		removed = append(removed, pb)
		delete(b.peers, k)
	}
	b.mu.Unlock()

	for _, pb := range removed {
		// Unblocks readLoop; net.ErrClosed on concurrent teardown is benign.
		_ = pb.conn.Close()
		<-pb.done
	}
}

// PeerEndpoint returns the local loopback endpoint ("127.0.0.1:<port>") bound
// for peerWGPub, if a bridge is currently active for that peer.
func (b *WGBridge) PeerEndpoint(peerWGPub [32]byte) (string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	pb, ok := b.peers[peerWGPub]
	if !ok {
		return "", false
	}
	return pb.localEndpoint, true
}

// ActiveBridges returns the number of currently active per-peer loopback bridge
// sockets.
func (b *WGBridge) ActiveBridges() int {
	b.mu.RLock()
	defer b.mu.RUnlock()

	return len(b.peers)
}

// Close shuts down all per-peer loopback sockets and waits for all forwarding
// goroutines to exit. Calling Close multiple times is safe.
func (b *WGBridge) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	bridges := make([]*peerBridge, 0, len(b.peers))
	for _, pb := range b.peers {
		pb.closed.Store(true)
		bridges = append(bridges, pb)
	}
	b.peers = nil
	b.mu.Unlock()

	var firstErr error
	for _, pb := range bridges {
		if err := pb.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	b.wg.Wait()
	return firstErr
}
