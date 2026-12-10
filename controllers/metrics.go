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

package controllers

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/probe"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/pkg/keytable"
)

const openMetricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// AllocationStatsProvider returns a deterministically sorted snapshot of
// per-allocation LAN ping and inbound overlay packet counters.
type AllocationStatsProvider interface {
	Snapshot() []probe.AllocationStats
}

// PQRegisteredPeersProvider returns the number of active remote peers in the
// verified KeyTable that have a registered ML-KEM-1024 public key eligible for
// PQ PSK negotiation.
type PQRegisteredPeersProvider interface {
	PQRegisteredPeers() int
}

// PQRegisteredPeersFunc adapts a plain function to PQRegisteredPeersProvider.
type PQRegisteredPeersFunc func() int

// PQRegisteredPeers invokes f.
func (f PQRegisteredPeersFunc) PQRegisteredPeers() int {
	return f()
}

// MetricsHandler exposes endpoint health, coordination sync, lease, and NAT
// metrics in Prometheus/OpenMetrics text format at `/metrics`.
type MetricsHandler struct {
	db *db.Database

	mu                 sync.RWMutex
	syncProvider       SyncStatusProvider
	traversalProvider  TraversalStatusProvider
	allocStatsProvider AllocationStatsProvider
	pqPeersProvider    PQRegisteredPeersProvider
}

// NewMetricsHandler constructs a MetricsHandler reading persisted state from
// database and optional live sync status from syncProvider.
func NewMetricsHandler(database *db.Database, syncProvider SyncStatusProvider) *MetricsHandler {
	return &MetricsHandler{
		db:           database,
		syncProvider: syncProvider,
	}
}

// SetSyncStatusProvider updates the SyncStatusProvider queried by ServeHTTP.
func (h *MetricsHandler) SetSyncStatusProvider(p SyncStatusProvider) {
	h.mu.Lock()
	h.syncProvider = p
	h.mu.Unlock()
}

func (h *MetricsHandler) syncStatusProvider() SyncStatusProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.syncProvider
}

// SetTraversalStatusProvider updates the TraversalStatusProvider queried by
// ServeHTTP for STUN and blind-relay metrics.
func (h *MetricsHandler) SetTraversalStatusProvider(p TraversalStatusProvider) {
	h.mu.Lock()
	h.traversalProvider = p
	h.mu.Unlock()
}

func (h *MetricsHandler) traversalStatusProvider() TraversalStatusProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.traversalProvider
}

// SetAllocationStatsProvider updates the optional AllocationStatsProvider
// queried by ServeHTTP for per-allocation liveness metrics.
func (h *MetricsHandler) SetAllocationStatsProvider(p AllocationStatsProvider) {
	h.mu.Lock()
	h.allocStatsProvider = p
	h.mu.Unlock()
}

func (h *MetricsHandler) allocationStatsProvider() AllocationStatsProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.allocStatsProvider
}

// SetPQRegisteredPeersProvider updates the optional PQRegisteredPeersProvider
// queried by ServeHTTP for rcn_pq_registered_peers.
func (h *MetricsHandler) SetPQRegisteredPeersProvider(p PQRegisteredPeersProvider) {
	h.mu.Lock()
	h.pqPeersProvider = p
	h.mu.Unlock()
}

func (h *MetricsHandler) pqRegisteredPeersProvider() PQRegisteredPeersProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.pqPeersProvider
}

func boolMetric(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ServeHTTP writes OpenMetrics/Prometheus text exposition metrics.
func (h *MetricsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var (
		syncEpoch           uint64
		peerCount           int
		pqPSKPeers          int
		pqRegisteredPeers   int
		leaseExpired        int
		coordConnected      int
		natCount            int
		stunDiscoveries     uint64
		relayConnected      int
		relayedPacketsTotal uint64
	)

	syncProvider := h.syncStatusProvider()
	if syncProvider != nil {
		st := syncProvider.Status()
		syncEpoch = st.Epoch
		peerCount = st.PeerCount
		pqPSKPeers = st.PSKPeerCount
		leaseExpired = boolMetric(st.LeaseExpired)
		coordConnected = boolMetric(st.Connected)
	} else if h.db != nil {
		if raw := strings.TrimSpace(h.db.GetKeyString(syncer.LastSeenEpochSettingKey)); raw != "" {
			if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
				syncEpoch = parsed
			}
		}
	}

	if pqp := h.pqRegisteredPeersProvider(); pqp != nil && leaseExpired == 0 {
		if syncProvider == nil || peerCount > 0 {
			pqRegisteredPeers = pqp.PQRegisteredPeers()
			if pqRegisteredPeers < 0 {
				pqRegisteredPeers = 0
			}
			if syncProvider != nil && pqRegisteredPeers > peerCount {
				pqRegisteredPeers = peerCount
			}
		}
	}

	if tp := h.traversalStatusProvider(); tp != nil {
		ts := tp.Status()
		stunDiscoveries = ts.STUNDiscoveries
		relayConnected = boolMetric(ts.RelayConnected)
		relayedPacketsTotal = ts.RelayedPacketsSent + ts.RelayedPacketsRecv
	}

	if mappings, err := LoadNATMappings(h.db); err == nil {
		natCount = len(mappings)
	} else {
		log.Printf("Failed to load NAT mappings for /metrics: %v", err)
	}

	var buf bytes.Buffer
	// bytes.Buffer writes never fail.
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_up Whether the RCN endpoint daemon is up.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_up gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_up 1\n")
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_sync_epoch Highest verified KeyTable epoch applied by the endpoint.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_sync_epoch gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_sync_epoch %d\n", syncEpoch)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_peer_count Number of active remote WireGuard peers.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_peer_count gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_peer_count %d\n", peerCount)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_pq_psk_peers Number of active remote WireGuard peers with negotiated post-quantum PresharedKeys.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_pq_psk_peers gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_pq_psk_peers %d\n", pqPSKPeers)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_pq_registered_peers Number of active remote peers in the verified KeyTable with a registered ML-KEM-1024 public key eligible for PQ PSK negotiation.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_pq_registered_peers gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_pq_registered_peers %d\n", pqRegisteredPeers)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_lease_expired Whether the active KeyTable lease has expired (1 = expired, 0 = valid).\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_lease_expired gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_lease_expired %d\n", leaseExpired)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_coord_connected Whether the coordination stream is currently connected (1 = connected, 0 = disconnected).\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_coord_connected gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_coord_connected %d\n", coordConnected)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_nat_mapping_count Number of configured 1:1 NAT mappings.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_nat_mapping_count gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_nat_mapping_count %d\n", natCount)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_stun_discoveries Total number of STUN underlay discoveries completed.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_stun_discoveries counter\n")
	_, _ = fmt.Fprintf(&buf, "rcn_stun_discoveries %d\n", stunDiscoveries)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_relay_connected Whether the blind UDP relay fallback client is currently connected (1 = connected, 0 = disconnected).\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_relay_connected gauge\n")
	_, _ = fmt.Fprintf(&buf, "rcn_relay_connected %d\n", relayConnected)
	_, _ = fmt.Fprintf(&buf, "# HELP rcn_relayed_packets_total Total number of opaque packets sent and received via the blind UDP relay.\n")
	_, _ = fmt.Fprintf(&buf, "# TYPE rcn_relayed_packets_total counter\n")
	_, _ = fmt.Fprintf(&buf, "rcn_relayed_packets_total %d\n", relayedPacketsTotal)

	if ap := h.allocationStatsProvider(); ap != nil {
		if stats := ap.Snapshot(); len(stats) > 0 {
			_, _ = fmt.Fprintf(&buf, "# HELP rcn_allocation_pings_ok Successful local LAN ping probes per allocated client overlay IP.\n")
			_, _ = fmt.Fprintf(&buf, "# TYPE rcn_allocation_pings_ok counter\n")
			for _, s := range stats {
				_, _ = fmt.Fprintf(&buf, "rcn_allocation_pings_ok{ip=%q} %d\n", keytable.FormatIPv4(s.OverlayIP), s.PingsOK)
			}
			_, _ = fmt.Fprintf(&buf, "# HELP rcn_allocation_pings_total Total local LAN ping probes attempted per allocated client overlay IP.\n")
			_, _ = fmt.Fprintf(&buf, "# TYPE rcn_allocation_pings_total counter\n")
			for _, s := range stats {
				_, _ = fmt.Fprintf(&buf, "rcn_allocation_pings_total{ip=%q} %d\n", keytable.FormatIPv4(s.OverlayIP), s.PingsTotal)
			}
			_, _ = fmt.Fprintf(&buf, "# HELP rcn_allocation_rx_packets Inbound overlay packets observed per allocated client overlay IP.\n")
			_, _ = fmt.Fprintf(&buf, "# TYPE rcn_allocation_rx_packets counter\n")
			for _, s := range stats {
				_, _ = fmt.Fprintf(&buf, "rcn_allocation_rx_packets{ip=%q} %d\n", keytable.FormatIPv4(s.OverlayIP), s.RxPackets)
			}
		}
	}

	w.Header().Set("Content-Type", openMetricsContentType)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err := buf.WriteTo(w); err != nil {
		log.Printf("Failed to write /metrics response: %v", err)
	}
}
