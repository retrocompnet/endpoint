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

// Package probe periodically checks local LAN host reachability via ICMP ping
// and reads per-allocation nftables packet counters so the endpoint can export
// allocation liveness telemetry for TTL reclamation.
package probe

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"retrocomp.network/endpoint/wireguard"
	"retrocomp.network/pkg/keytable"
)

const (
	// DefaultInterval is the default cadence between allocation ping and
	// packet-counter probe sweeps.
	DefaultInterval = 5 * time.Minute
)

// AllocationStats summarizes observed LAN ping reachability and inbound overlay
// packet counts for a single active 1:1 NAT client allocation.
type AllocationStats struct {
	OverlayIP  uint32
	LocalLANIP string
	PingsOK    uint64
	PingsTotal uint64
	RxPackets  uint64
	LastPingAt time.Time
}

// Config configures a Prober instance.
type Config struct {
	// MappingsProvider supplies the currently configured 1:1 NAT mappings on
	// each probe cycle.
	MappingsProvider func() []wireguard.NATMapping

	// PingFn probes a single local LAN IPv4 address for liveness. When nil,
	// DefaultPing is used.
	PingFn func(ctx context.Context, lanIP string) bool

	// CounterFn optionally returns cumulative inbound packet counters keyed by
	// overlay client IPv4 address (for example from NFTablesCounterFn). When
	// nil, RxPackets remains unchanged (0).
	CounterFn func(ctx context.Context) (map[uint32]uint64, error)

	// Interval sets the cadence of Run. Non-positive values default to
	// DefaultInterval (5m).
	Interval time.Duration

	// Now provides the current time for LastPingAt. When nil, time.Now is used.
	Now func() time.Time
}

type allocEntry struct {
	stats       AllocationStats
	hasLastRaw  bool
	lastRawPkts uint64
}

// Prober tracks per-allocation LAN ping success and nftables packet deltas
// across active 1:1 NAT mappings. All exported methods are safe for concurrent
// use.
type Prober struct {
	mappingsProvider func() []wireguard.NATMapping
	pingFn           func(ctx context.Context, lanIP string) bool
	counterFn        func(ctx context.Context) (map[uint32]uint64, error)
	interval         time.Duration
	now              func() time.Time

	probeMu sync.Mutex

	mu      sync.RWMutex
	entries map[uint32]*allocEntry
}

// New constructs a Prober from cfg with safe defaults applied.
func New(cfg Config) *Prober {
	pingFn := cfg.PingFn
	if pingFn == nil {
		pingFn = DefaultPing
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Prober{
		mappingsProvider: cfg.MappingsProvider,
		pingFn:           pingFn,
		counterFn:        cfg.CounterFn,
		interval:         interval,
		now:              nowFn,
		entries:          make(map[uint32]*allocEntry),
	}
}

// DefaultPing sends a single ICMP echo request with a 2-second timeout using
// the system `ping` binary. Non-IPv4 inputs are rejected without spawning a
// subprocess.
func DefaultPing(ctx context.Context, lanIP string) bool {
	addr, err := netip.ParseAddr(lanIP)
	if err != nil || !addr.Is4() {
		return false
	}
	return exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", addr.String()).Run() == nil
}

func isValidNFTTableName(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// NFTablesCounterFn returns a CounterFn that executes `nft list table ip <tableName>`
// and parses per-client-IP packet counters via ParseNFTablesCounters.
func NFTablesCounterFn(tableName string) func(ctx context.Context) (map[uint32]uint64, error) {
	return func(ctx context.Context) (map[uint32]uint64, error) {
		if !isValidNFTTableName(tableName) {
			return nil, fmt.Errorf("probe: invalid nftables table name %q", tableName)
		}
		out, err := exec.CommandContext(ctx, "nft", "list", "table", "ip", tableName).Output()
		if err != nil {
			return nil, fmt.Errorf("probe: nft list table ip %s: %w", tableName, err)
		}
		return ParseNFTablesCounters(string(out)), nil
	}
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// ParseNFTablesCounters parses `nft list table ip <tableName>` output and
// extracts per-client-IP packet counts from lines matching
// `ip daddr <10.128.x.x> ... counter packets <N>`. Only valid IPv4 addresses
// within the RCN client subnet (10.128.0.0/10) are retained.
func ParseNFTablesCounters(nftOutput string) map[uint32]uint64 {
	counts := make(map[uint32]uint64)
	for _, line := range strings.Split(nftOutput, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}

		// Locate "ip daddr <ipv4>" followed later on the same line by "counter packets <N>".
		for i := 0; i+2 < len(fields); i++ {
			if fields[i] != "ip" || fields[i+1] != "daddr" {
				continue
			}
			addr, err := netip.ParseAddr(fields[i+2])
			if err != nil || !addr.Is4() {
				continue
			}
			b := addr.As4()
			ip := keytable.IPv4(b[0], b[1], b[2], b[3])
			if !keytable.IsClientIP(ip) {
				continue
			}

			for j := i + 3; j+2 < len(fields); j++ {
				if fields[j] == "counter" && fields[j+1] == "packets" {
					pkts, parseErr := strconv.ParseUint(fields[j+2], 10, 64)
					if parseErr == nil {
						counts[ip] = saturatingAdd(counts[ip], pkts)
					}
					break
				}
			}
			break
		}
	}
	return counts
}

// ProbeOnce runs a single probe sweep across all active 1:1 NAT mappings,
// updating ping counters, accumulating nftables packet deltas (handling counter
// resets cleanly), pruning removed mappings, and returning the sorted snapshot.
func (p *Prober) ProbeOnce(ctx context.Context) []AllocationStats {
	if ctx != nil && ctx.Err() != nil {
		return p.Snapshot()
	}

	p.probeMu.Lock()
	defer p.probeMu.Unlock()

	var rawMappings []wireguard.NATMapping
	if p.mappingsProvider != nil {
		rawMappings = p.mappingsProvider()
	}

	activeByIP := make(map[uint32]wireguard.NATMapping, len(rawMappings))
	ordered := make([]wireguard.NATMapping, 0, len(rawMappings))
	for _, m := range rawMappings {
		if !keytable.IsClientIP(m.OverlayClientIP) {
			continue
		}
		if _, dup := activeByIP[m.OverlayClientIP]; dup {
			continue
		}
		activeByIP[m.OverlayClientIP] = m
		ordered = append(ordered, m)
	}
	slices.SortFunc(ordered, func(a, b wireguard.NATMapping) int {
		return cmp.Compare(a.OverlayClientIP, b.OverlayClientIP)
	})

	var (
		rawCounters map[uint32]uint64
		hasCounters bool
	)
	if p.counterFn != nil && len(ordered) > 0 {
		if c, err := p.counterFn(ctx); err == nil && c != nil {
			rawCounters = c
			hasCounters = true
		}
	}

	type pingOutcome struct {
		mapping wireguard.NATMapping
		ok      bool
		at      time.Time
	}
	outcomes := make([]pingOutcome, 0, len(ordered))
	for _, m := range ordered {
		if ctx != nil && ctx.Err() != nil {
			return p.Snapshot()
		}
		ok := p.pingFn(ctx, m.LocalLANIP)
		outcomes = append(outcomes, pingOutcome{
			mapping: m,
			ok:      ok,
			at:      p.now(),
		})
	}

	p.mu.Lock()
	for ip := range p.entries {
		if _, ok := activeByIP[ip]; !ok {
			delete(p.entries, ip)
		}
	}

	for _, o := range outcomes {
		ip := o.mapping.OverlayClientIP
		entry, ok := p.entries[ip]
		if !ok {
			entry = &allocEntry{
				stats: AllocationStats{
					OverlayIP: ip,
				},
			}
			p.entries[ip] = entry
		}
		entry.stats.LocalLANIP = o.mapping.LocalLANIP
		entry.stats.PingsTotal = saturatingAdd(entry.stats.PingsTotal, 1)
		if o.ok {
			entry.stats.PingsOK = saturatingAdd(entry.stats.PingsOK, 1)
		}
		entry.stats.LastPingAt = o.at

		if hasCounters {
			if raw, found := rawCounters[ip]; found {
				var delta uint64
				if !entry.hasLastRaw || raw < entry.lastRawPkts {
					delta = raw
				} else {
					delta = raw - entry.lastRawPkts
				}
				entry.stats.RxPackets = saturatingAdd(entry.stats.RxPackets, delta)
				entry.lastRawPkts = raw
				entry.hasLastRaw = true
			}
		}
	}
	snap := p.snapshotLocked()
	p.mu.Unlock()
	return snap
}

// Run executes an initial ProbeOnce sweep and then probes on the configured
// interval until ctx is canceled.
func (p *Prober) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.ProbeOnce(ctx)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			p.ProbeOnce(ctx)
		}
	}
}

// Snapshot returns a copy of all tracked allocation stats sorted
// deterministically by OverlayIP ascending.
func (p *Prober) Snapshot() []AllocationStats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.snapshotLocked()
}

func (p *Prober) snapshotLocked() []AllocationStats {
	if len(p.entries) == 0 {
		return nil
	}
	out := make([]AllocationStats, 0, len(p.entries))
	for _, entry := range p.entries {
		out = append(out, entry.stats)
	}
	slices.SortFunc(out, func(a, b AllocationStats) int {
		return cmp.Compare(a.OverlayIP, b.OverlayIP)
	})
	return out
}

// ResetWindow zeros the ping and packet counters for overlayIP while preserving
// the last observed raw nftables packet counter baseline so subsequent probes
// accumulate only new packet deltas.
func (p *Prober) ResetWindow(overlayIP uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if entry, ok := p.entries[overlayIP]; ok {
		entry.stats.PingsOK = 0
		entry.stats.PingsTotal = 0
		entry.stats.RxPackets = 0
	}
}
