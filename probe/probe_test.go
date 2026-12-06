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

package probe

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"retrocomp.network/endpoint/wireguard"
	"retrocomp.network/pkg/keytable"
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

func TestParseNFTablesCounters(t *testing.T) {
	t.Parallel()

	sample := `table ip rcn_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "wg0" ip daddr 10.128.0.2 counter packets 42 bytes 3528 dnat to 192.168.1.10
		iifname "wg0" ip daddr 10.191.255.254 counter packets 1000 bytes 84000 dnat to 192.168.1.20 # handle 9
		iifname "wg0" ip daddr 10.253.0.1 counter packets 99 bytes 1000 dnat to 192.168.1.30
		iifname "wg0" ip daddr 10.254.254.254 counter packets 50 bytes 500 accept
		iifname "wg0" ip daddr 192.168.1.5 counter packets 77 bytes 700 accept
		iifname "wg0" ip daddr not-an-ip counter packets 12 bytes 100 accept
		iifname "wg0" ip daddr 10.128.0.3 counter packets notanumber bytes 100 dnat to 192.168.1.31
		iifname "wg0" ip daddr 10.128.0.2 counter packets 8 bytes 640 dnat to 192.168.1.10
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "eth0" oifname "wg0" ip saddr 192.168.1.10 counter packets 55 bytes 4000 snat to 10.128.0.2
	}
}
`

	got := ParseNFTablesCounters(sample)
	ipA := keytable.IPv4(10, 128, 0, 2)
	ipB := keytable.IPv4(10, 191, 255, 254)

	if len(got) != 2 {
		t.Fatalf("len(ParseNFTablesCounters()) = %d, want 2; got=%v", len(got), got)
	}
	if got[ipA] != 50 {
		t.Errorf("ParseNFTablesCounters()[10.128.0.2] = %d, want 50", got[ipA])
	}
	if got[ipB] != 1000 {
		t.Errorf("ParseNFTablesCounters()[10.191.255.254] = %d, want 1000", got[ipB])
	}

	// Empty or comment-only output returns empty map without panic.
	if empty := ParseNFTablesCounters("# ip daddr 10.128.0.1 counter packets 5\n"); len(empty) != 0 {
		t.Errorf("ParseNFTablesCounters(comment) = %v, want empty", empty)
	}
}

func TestProber_ProbeOnceLifecycleAndReset(t *testing.T) {
	t.Parallel()

	ip1 := keytable.IPv4(10, 128, 0, 10)
	ip2 := keytable.IPv4(10, 128, 0, 20)

	var (
		mu       sync.Mutex
		mappings = []wireguard.NATMapping{
			{OverlayClientIP: ip2, LocalLANIP: "192.168.1.20"},
			{OverlayClientIP: ip1, LocalLANIP: "192.168.1.10"},
		}
		pingResults = map[string]bool{
			"192.168.1.10": true,
			"192.168.1.20": false,
		}
		rawCounters = map[uint32]uint64{
			ip1: 15,
			ip2: 4,
		}
		counterErr error
		now        = time.Unix(1_700_000_000, 0).UTC()
	)

	p := New(Config{
		MappingsProvider: func() []wireguard.NATMapping {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(mappings)
		},
		PingFn: func(_ context.Context, lanIP string) bool {
			mu.Lock()
			defer mu.Unlock()
			return pingResults[lanIP]
		},
		CounterFn: func(_ context.Context) (map[uint32]uint64, error) {
			mu.Lock()
			defer mu.Unlock()
			if counterErr != nil {
				return nil, counterErr
			}
			cp := make(map[uint32]uint64, len(rawCounters))
			for k, v := range rawCounters {
				cp[k] = v
			}
			return cp, nil
		},
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	})

	// Sweep 1: ip1 up with 15 pkts, ip2 down with 4 pkts; sorted by OverlayIP ascending.
	snap := p.ProbeOnce(t.Context())
	if len(snap) != 2 {
		t.Fatalf("sweep 1 len = %d, want 2", len(snap))
	}
	if snap[0].OverlayIP != ip1 || snap[0].PingsOK != 1 || snap[0].PingsTotal != 1 || snap[0].RxPackets != 15 || !snap[0].LastPingAt.Equal(now) {
		t.Errorf("sweep 1 snap[0] = %+v, want ip1 ok=1 total=1 rx=15", snap[0])
	}
	if snap[1].OverlayIP != ip2 || snap[1].PingsOK != 0 || snap[1].PingsTotal != 1 || snap[1].RxPackets != 4 {
		t.Errorf("sweep 1 snap[1] = %+v, want ip2 ok=0 total=1 rx=4", snap[1])
	}

	// Sweep 2: ip1 advances monotonically (15 -> 25, +10), ip2 resets via nft reload (4 -> 3, +3) and comes online.
	mu.Lock()
	now = now.Add(5 * time.Minute)
	pingResults["192.168.1.20"] = true
	rawCounters[ip1] = 25
	rawCounters[ip2] = 3
	mu.Unlock()

	snap = p.ProbeOnce(t.Context())
	if snap[0].PingsOK != 2 || snap[0].PingsTotal != 2 || snap[0].RxPackets != 25 {
		t.Errorf("sweep 2 snap[0] = %+v, want ok=2 total=2 rx=25", snap[0])
	}
	if snap[1].PingsOK != 1 || snap[1].PingsTotal != 2 || snap[1].RxPackets != 7 {
		t.Errorf("sweep 2 snap[1] = %+v, want ok=1 total=2 rx=7", snap[1])
	}

	// ResetWindow zeros ip1 window while retaining raw baseline (25).
	p.ResetWindow(ip1)
	snap = p.Snapshot()
	if snap[0].PingsOK != 0 || snap[0].PingsTotal != 0 || snap[0].RxPackets != 0 {
		t.Errorf("after ResetWindow(ip1): snap[0] = %+v, want zeros", snap[0])
	}

	// Sweep 3: ip1 raw advances 25 -> 30 (+5 only), ip2 is removed from mappings -> pruned!
	mu.Lock()
	now = now.Add(5 * time.Minute)
	rawCounters[ip1] = 30
	mappings = []wireguard.NATMapping{{OverlayClientIP: ip1, LocalLANIP: "192.168.1.10"}}
	mu.Unlock()

	snap = p.ProbeOnce(t.Context())
	if len(snap) != 1 || snap[0].OverlayIP != ip1 {
		t.Fatalf("sweep 3 snap = %+v, want only ip1 after pruning ip2", snap)
	}
	if snap[0].PingsOK != 1 || snap[0].PingsTotal != 1 || snap[0].RxPackets != 5 {
		t.Errorf("sweep 3 snap[0] = %+v, want ok=1 total=1 rx=5", snap[0])
	}

	// Transient counter error preserves existing RxPackets while still updating pings.
	mu.Lock()
	counterErr = errors.New("nft unavailable")
	mu.Unlock()
	snap = p.ProbeOnce(t.Context())
	if snap[0].PingsTotal != 2 || snap[0].RxPackets != 5 {
		t.Errorf("sweep 4 (counter error) snap[0] = %+v, want total=2 rx=5", snap[0])
	}
}

func TestProber_RunAndCancel(t *testing.T) {
	t.Parallel()

	ip := keytable.IPv4(10, 128, 1, 1)
	p := New(Config{
		MappingsProvider: func() []wireguard.NATMapping {
			return []wireguard.NATMapping{{OverlayClientIP: ip, LocalLANIP: "192.168.2.1"}}
		},
		PingFn:   func(context.Context, string) bool { return true },
		Interval: 10 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if snap := p.Snapshot(); len(snap) == 1 && snap[0].PingsTotal >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()

	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want %v", err, context.Canceled)
	}
	snap := p.Snapshot()
	if len(snap) != 1 || snap[0].PingsTotal < 2 || snap[0].PingsOK != snap[0].PingsTotal {
		t.Errorf("Snapshot() after Run = %+v, want >=2 successful pings", snap)
	}
}

func TestGenerativeProberCounters(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	const numPoolIPs = 8
	pool := make([]wireguard.NATMapping, numPoolIPs)
	for i := range numPoolIPs {
		pool[i] = wireguard.NATMapping{
			OverlayClientIP: keytable.IPv4(10, byte(128+rng.IntN(64)), byte(i), byte(1+rng.IntN(250))),
			LocalLANIP:      fmt.Sprintf("192.168.%d.%d", i+1, 10+i),
		}
	}

	type expectedState struct {
		pingsOK    uint64
		pingsTotal uint64
		rxPackets  uint64
		hasRaw     bool
		lastRaw    uint64
	}
	model := make(map[uint32]*expectedState)

	var (
		active   []wireguard.NATMapping
		pingUp   = make(map[string]bool)
		rawPkts  = make(map[uint32]uint64)
		clockNow = time.Unix(1_700_000_000, 0).UTC()
	)

	p := New(Config{
		MappingsProvider: func() []wireguard.NATMapping {
			return slices.Clone(active)
		},
		PingFn: func(_ context.Context, lanIP string) bool {
			return pingUp[lanIP]
		},
		CounterFn: func(_ context.Context) (map[uint32]uint64, error) {
			cp := make(map[uint32]uint64, len(rawPkts))
			for k, v := range rawPkts {
				cp[k] = v
			}
			return cp, nil
		},
		Now: func() time.Time { return clockNow },
	})

	const numSteps = 120
	for step := range numSteps {
		clockNow = clockNow.Add(time.Minute)

		// Randomly select active subset and update ping/counter states.
		active = active[:0]
		activeSet := make(map[uint32]struct{})
		for _, m := range pool {
			if rng.IntN(10) < 7 {
				active = append(active, m)
				activeSet[m.OverlayClientIP] = struct{}{}
				pingUp[m.LocalLANIP] = rng.IntN(2) == 0
				if rng.IntN(5) == 0 {
					// Simulate nftables rule reload resetting kernel counter.
					rawPkts[m.OverlayClientIP] = uint64(rng.IntN(20))
				} else {
					rawPkts[m.OverlayClientIP] += uint64(rng.IntN(50))
				}
			}
		}

		// Optionally trigger ResetWindow on a random active IP before probing.
		if len(active) > 0 && rng.IntN(6) == 0 {
			target := active[rng.IntN(len(active))].OverlayClientIP
			p.ResetWindow(target)
			if st, ok := model[target]; ok {
				st.pingsOK = 0
				st.pingsTotal = 0
				st.rxPackets = 0
			}
		}

		// Update reference model to match ProbeOnce semantics.
		for ip := range model {
			if _, ok := activeSet[ip]; !ok {
				delete(model, ip)
			}
		}
		for _, m := range active {
			st, ok := model[m.OverlayClientIP]
			if !ok {
				st = &expectedState{}
				model[m.OverlayClientIP] = st
			}
			st.pingsTotal++
			if pingUp[m.LocalLANIP] {
				st.pingsOK++
			}
			raw := rawPkts[m.OverlayClientIP]
			var delta uint64
			if !st.hasRaw || raw < st.lastRaw {
				delta = raw
			} else {
				delta = raw - st.lastRaw
			}
			st.rxPackets += delta
			st.lastRaw = raw
			st.hasRaw = true
		}

		snap := p.ProbeOnce(t.Context())
		if len(snap) != len(model) {
			t.Fatalf("seed=%d step=%d len(snap) = %d, want %d", seed, step, len(snap), len(model))
		}
		for i, got := range snap {
			if i > 0 && snap[i-1].OverlayIP >= got.OverlayIP {
				t.Fatalf("seed=%d step=%d Snapshot not strictly sorted by OverlayIP", seed, step)
			}
			if got.PingsOK > got.PingsTotal {
				t.Fatalf("seed=%d step=%d PingsOK (%d) > PingsTotal (%d)", seed, step, got.PingsOK, got.PingsTotal)
			}
			want, ok := model[got.OverlayIP]
			if !ok {
				t.Fatalf("seed=%d step=%d unexpected IP %s in Snapshot", seed, step, keytable.FormatIPv4(got.OverlayIP))
			}
			if got.PingsOK != want.pingsOK || got.PingsTotal != want.pingsTotal || got.RxPackets != want.rxPackets {
				t.Fatalf("seed=%d step=%d IP %s stats = (ok=%d total=%d rx=%d), want (ok=%d total=%d rx=%d)",
					seed, step, keytable.FormatIPv4(got.OverlayIP),
					got.PingsOK, got.PingsTotal, got.RxPackets,
					want.pingsOK, want.pingsTotal, want.rxPackets)
			}
		}
	}
}

func FuzzParseNFTablesCounters(f *testing.F) {
	f.Add("")
	f.Add("iifname \"wg0\" ip daddr 10.128.0.1 counter packets 42 bytes 3528 dnat to 192.168.1.10\n")
	f.Add("ip daddr 10.253.0.1 counter packets 99999999999999999999999\n")
	f.Add("ip daddr 10.128.0.1 counter packets 18446744073709551615\nip daddr 10.128.0.1 counter packets 5\n")
	f.Add("ip daddr\n# ip daddr 10.128.0.2 counter packets 10\nip daddr 10.191.255.254 counter packets -1\n")

	f.Fuzz(func(t *testing.T, nftOutput string) {
		got := ParseNFTablesCounters(nftOutput)
		for ip := range got {
			if !keytable.IsClientIP(ip) {
				t.Fatalf("ParseNFTablesCounters returned non-client IP %s", keytable.FormatIPv4(ip))
			}
		}
		// Must be deterministic on repeated invocation.
		got2 := ParseNFTablesCounters(nftOutput)
		if len(got) != len(got2) {
			t.Fatalf("non-deterministic map length: %d vs %d", len(got), len(got2))
		}
		for ip, c := range got {
			if got2[ip] != c {
				t.Fatalf("non-deterministic count for %s: %d vs %d", keytable.FormatIPv4(ip), c, got2[ip])
			}
		}
	})
}
