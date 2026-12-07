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

package nat

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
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

func TestValidateMappings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mappings []wireguard.NATMapping
		wantErr  error
	}{
		{
			name:     "empty_nil",
			mappings: nil,
		},
		{
			name:     "empty_slice",
			mappings: []wireguard.NATMapping{},
		},
		{
			name: "valid_bijection",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "192.168.1.10"},
				{OverlayClientIP: keytable.IPv4(10, 191, 255, 254), LocalLANIP: "192.168.1.11"},
			},
		},
		{
			name: "reject_mgmt_subnet_overlay_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 253, 0, 1), LocalLANIP: "192.168.1.10"},
			},
			wantErr: ErrInvalidOverlayIP,
		},
		{
			name: "reject_service_subnet_overlay_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 254, 0, 1), LocalLANIP: "192.168.1.10"},
			},
			wantErr: ErrInvalidOverlayIP,
		},
		{
			name: "reject_public_overlay_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(198, 51, 100, 1), LocalLANIP: "192.168.1.10"},
			},
			wantErr: ErrInvalidOverlayIP,
		},
		{
			name: "reject_empty_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: ""},
			},
			wantErr: ErrInvalidLocalIP,
		},
		{
			name: "reject_ipv6_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "2001:db8::1"},
			},
			wantErr: ErrInvalidLocalIP,
		},
		{
			name: "reject_ipv4_mapped_ipv6_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "::ffff:192.168.1.10"},
			},
			wantErr: ErrInvalidLocalIP,
		},
		{
			name: "reject_cidr_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "192.168.1.10/32"},
			},
			wantErr: ErrInvalidLocalIP,
		},
		{
			name: "reject_injection_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "192.168.1.10; flush ruleset"},
			},
			wantErr: ErrInvalidLocalIP,
		},
		{
			name: "reject_duplicate_overlay_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 5), LocalLANIP: "192.168.1.10"},
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 5), LocalLANIP: "192.168.1.11"},
			},
			wantErr: ErrDuplicateOverlayIP,
		},
		{
			name: "reject_duplicate_local_ip",
			mappings: []wireguard.NATMapping{
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 5), LocalLANIP: "192.168.1.10"},
				{OverlayClientIP: keytable.IPv4(10, 128, 0, 6), LocalLANIP: "192.168.1.10"},
			},
			wantErr: ErrDuplicateLocalIP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateMappings(tt.mappings)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("ValidateMappings(%s) error = %v, want %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func TestRenderNFTables(t *testing.T) {
	t.Parallel()

	input := []wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 20), LocalLANIP: "192.168.1.20"},
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 2), LocalLANIP: "192.168.1.10"},
	}
	origFirst := input[0].OverlayClientIP

	got, err := RenderNFTables("rcn_nat", "wg0", "eth0", input)
	if err != nil {
		t.Fatalf("RenderNFTables() unexpected error: %v", err)
	}
	if input[0].OverlayClientIP != origFirst {
		t.Error("RenderNFTables() mutated caller mappings slice")
	}

	want := strings.Join([]string{
		"table ip rcn_nat",
		"flush table ip rcn_nat",
		"table ip rcn_nat {",
		"\tchain prerouting {",
		"\t\ttype nat hook prerouting priority dstnat; policy accept;",
		"\t\tiifname \"wg0\" ip daddr 10.128.0.2 counter dnat to 192.168.1.10",
		"\t\tiifname \"wg0\" ip daddr 10.128.0.20 counter dnat to 192.168.1.20",
		"\t}",
		"\tchain postrouting {",
		"\t\ttype nat hook postrouting priority srcnat; policy accept;",
		"\t\tiifname \"eth0\" oifname \"wg0\" ip saddr 192.168.1.10 counter snat to 10.128.0.2",
		"\t\tiifname \"eth0\" oifname \"wg0\" ip saddr 192.168.1.20 counter snat to 10.128.0.20",
		"\t}",
		"}",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("RenderNFTables() mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Reversed input order must yield byte-for-byte identical output.
	reversed := []wireguard.NATMapping{input[1], input[0]}
	gotRev, err := RenderNFTables("rcn_nat", "wg0", "eth0", reversed)
	if err != nil {
		t.Fatalf("RenderNFTables(reversed) unexpected error: %v", err)
	}
	if gotRev != got {
		t.Fatalf("RenderNFTables(reversed) differed from original output:\ngot:\n%s\nwant:\n%s", gotRev, got)
	}

	// Empty mappings renders a valid atomic flush script with empty chains.
	emptyScript, err := RenderNFTables("rcn_nat", "wg0", "eth0", nil)
	if err != nil {
		t.Fatalf("RenderNFTables(nil) unexpected error: %v", err)
	}
	if !strings.Contains(emptyScript, "flush table ip rcn_nat\n") {
		t.Errorf("RenderNFTables(nil) missing flush statement:\n%s", emptyScript)
	}
	if strings.Contains(emptyScript, "dnat to") || strings.Contains(emptyScript, "snat to") {
		t.Errorf("RenderNFTables(nil) unexpectedly contains NAT rules:\n%s", emptyScript)
	}
}

func TestRenderNFTables_IdentifierInjectionRejection(t *testing.T) {
	t.Parallel()

	badIdentifiers := []string{
		"",
		"rcn nat",
		"rcn_nat; flush ruleset",
		"rcn_nat\nflush ruleset",
		"wg0\" accept; #",
		"eth0{drop}",
		"eth0.100",
		"../etc/passwd",
		"wg0\t",
	}

	for _, bad := range badIdentifiers {
		if _, err := RenderNFTables(bad, "wg0", "eth0", nil); !errors.Is(err, ErrInvalidIdentifier) {
			t.Errorf("RenderNFTables(table=%q) error = %v, want %v", bad, err, ErrInvalidIdentifier)
		}
		if _, err := RenderNFTables("rcn_nat", bad, "eth0", nil); !errors.Is(err, ErrInvalidIdentifier) {
			t.Errorf("RenderNFTables(wgIface=%q) error = %v, want %v", bad, err, ErrInvalidIdentifier)
		}
		if _, err := RenderNFTables("rcn_nat", "wg0", bad, nil); !errors.Is(err, ErrInvalidIdentifier) {
			t.Errorf("RenderNFTables(lanIface=%q) error = %v, want %v", bad, err, ErrInvalidIdentifier)
		}
	}
}

func TestMemoryBackend(t *testing.T) {
	t.Parallel()

	b := NewMemoryBackend()
	input := []wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 9), LocalLANIP: "192.168.1.9"},
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 3), LocalLANIP: "192.168.1.3"},
	}

	if err := b.ApplyMappings(input); err != nil {
		t.Fatalf("ApplyMappings() unexpected error: %v", err)
	}
	// Mutate caller slice to verify defensive copy.
	input[0].LocalLANIP = "mutated"

	if got := b.ApplyCount(); got != 1 {
		t.Errorf("ApplyCount() = %d, want 1", got)
	}
	got := b.Mappings()
	want := []wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 3), LocalLANIP: "192.168.1.3"},
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 9), LocalLANIP: "192.168.1.9"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Mappings() = %+v, want %+v", got, want)
	}
	// Mutating returned slice must not affect internal state.
	got[0].LocalLANIP = "tampered"
	if again := b.Mappings(); again[0].LocalLANIP != "192.168.1.3" {
		t.Errorf("Mappings() returned aliased slice: %+v", again)
	}

	// Invalid mappings must fail without mutating stored mappings or ApplyCount.
	err := b.ApplyMappings([]wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 253, 0, 1), LocalLANIP: "192.168.1.50"},
	})
	if !errors.Is(err, ErrInvalidOverlayIP) {
		t.Fatalf("ApplyMappings(invalid) error = %v, want %v", err, ErrInvalidOverlayIP)
	}
	if b.ApplyCount() != 1 {
		t.Errorf("ApplyCount() after failed apply = %d, want 1", b.ApplyCount())
	}
	if !slices.Equal(b.Mappings(), want) {
		t.Errorf("Mappings() mutated after failed apply: got %+v, want %+v", b.Mappings(), want)
	}

	if err := b.PurgeAllMappings(); err != nil {
		t.Fatalf("PurgeAllMappings() unexpected error: %v", err)
	}
	if got := b.PurgeCount(); got != 1 {
		t.Errorf("PurgeCount() = %d, want 1", got)
	}
	if got := b.Mappings(); len(got) != 0 {
		t.Errorf("Mappings() after PurgeAllMappings = %+v, want empty", got)
	}
}

func TestNFTablesBackend(t *testing.T) {
	t.Parallel()

	if _, err := NewNFTablesBackend("bad;table", "wg0", "eth0"); !errors.Is(err, ErrInvalidIdentifier) {
		t.Errorf("NewNFTablesBackend(bad table) error = %v, want %v", err, ErrInvalidIdentifier)
	}
	if _, err := NewNFTablesBackend("rcn_nat", "bad wg", "eth0"); !errors.Is(err, ErrInvalidIdentifier) {
		t.Errorf("NewNFTablesBackend(bad wg) error = %v, want %v", err, ErrInvalidIdentifier)
	}
	if _, err := NewNFTablesBackend("rcn_nat", "wg0", ""); !errors.Is(err, ErrInvalidIdentifier) {
		t.Errorf("NewNFTablesBackend(empty lan) error = %v, want %v", err, ErrInvalidIdentifier)
	}

	b, err := NewNFTablesBackend("rcn_nat", "wg0", "eth0")
	if err != nil {
		t.Fatalf("NewNFTablesBackend() unexpected error: %v", err)
	}

	var scripts []string
	var failErr error
	b.runner = func(script string) error {
		if failErr != nil {
			return failErr
		}
		scripts = append(scripts, script)
		return nil
	}

	// Invalid mappings must be rejected before invoking runner.
	if err := b.ApplyMappings([]wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 1), LocalLANIP: "not-an-ip"},
	}); !errors.Is(err, ErrInvalidLocalIP) {
		t.Fatalf("ApplyMappings(invalid) error = %v, want %v", err, ErrInvalidLocalIP)
	}
	if len(scripts) != 0 {
		t.Fatalf("runner invoked %d times on invalid mappings, want 0", len(scripts))
	}

	if err := b.ApplyMappings([]wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 1, 5), LocalLANIP: "192.168.10.5"},
	}); err != nil {
		t.Fatalf("ApplyMappings(valid) unexpected error: %v", err)
	}
	if err := b.PurgeAllMappings(); err != nil {
		t.Fatalf("PurgeAllMappings() unexpected error: %v", err)
	}

	if len(scripts) != 2 {
		t.Fatalf("runner invocation count = %d, want 2", len(scripts))
	}
	if !strings.Contains(scripts[0], "ip daddr 10.128.1.5 counter dnat to 192.168.10.5") ||
		!strings.Contains(scripts[0], "ip saddr 192.168.10.5 counter snat to 10.128.1.5") {
		t.Errorf("ApplyMappings script missing expected rules:\n%s", scripts[0])
	}
	if strings.Contains(scripts[1], "dnat to") || strings.Contains(scripts[1], "snat to") {
		t.Errorf("PurgeAllMappings script still contains NAT rules:\n%s", scripts[1])
	}

	wantRunnerErr := errors.New("nft failed")
	failErr = wantRunnerErr
	if err := b.ApplyMappings(nil); !errors.Is(err, wantRunnerErr) {
		t.Errorf("ApplyMappings(runner error) = %v, want %v", err, wantRunnerErr)
	}
}

func TestGenerativeNATBijection(t *testing.T) {
	t.Parallel()

	seed := genSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))

	const iterations = 200
	for iter := range iterations {
		count := rng.IntN(25)
		mappings := make([]wireguard.NATMapping, 0, count)
		usedOverlay := make(map[uint32]struct{}, count)
		usedLocal := make(map[string]struct{}, count)

		for len(mappings) < count {
			overlay := keytable.IPv4(10, byte(128+rng.IntN(64)), byte(rng.IntN(256)), byte(1+rng.IntN(254)))
			local := fmt.Sprintf("192.168.%d.%d", rng.IntN(256), 1+rng.IntN(254))
			if _, ok := usedOverlay[overlay]; ok {
				continue
			}
			if _, ok := usedLocal[local]; ok {
				continue
			}
			usedOverlay[overlay] = struct{}{}
			usedLocal[local] = struct{}{}
			mappings = append(mappings, wireguard.NATMapping{
				OverlayClientIP: overlay,
				LocalLANIP:      local,
			})
		}

		if err := ValidateMappings(mappings); err != nil {
			t.Fatalf("seed=%d iter=%d ValidateMappings(valid bijection) error: %v", seed, iter, err)
		}

		script1, err := RenderNFTables("rcn_nat", "wg0", "eth0", mappings)
		if err != nil {
			t.Fatalf("seed=%d iter=%d RenderNFTables() error: %v", seed, iter, err)
		}

		shuffled := make([]wireguard.NATMapping, len(mappings))
		copy(shuffled, mappings)
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})
		script2, err := RenderNFTables("rcn_nat", "wg0", "eth0", shuffled)
		if err != nil {
			t.Fatalf("seed=%d iter=%d RenderNFTables(shuffled) error: %v", seed, iter, err)
		}
		if script1 != script2 {
			t.Fatalf("seed=%d iter=%d RenderNFTables not deterministic across input permutations", seed, iter)
		}

		if got := strings.Count(script1, " counter dnat to "); got != count {
			t.Fatalf("seed=%d iter=%d DNAT rule count = %d, want %d", seed, iter, got, count)
		}
		if got := strings.Count(script1, " counter snat to "); got != count {
			t.Fatalf("seed=%d iter=%d SNAT rule count = %d, want %d", seed, iter, got, count)
		}

		// Verify strict bijection enforcement by injecting duplicate overlay, duplicate local, and out-of-subnet IPs.
		if count > 0 {
			pick := mappings[rng.IntN(count)]

			dupOverlay := append(slices.Clone(mappings), wireguard.NATMapping{
				OverlayClientIP: pick.OverlayClientIP,
				LocalLANIP:      "172.16.250.250",
			})
			if err := ValidateMappings(dupOverlay); !errors.Is(err, ErrDuplicateOverlayIP) {
				t.Fatalf("seed=%d iter=%d duplicate overlay error = %v, want %v", seed, iter, err, ErrDuplicateOverlayIP)
			}

			dupLocal := append(slices.Clone(mappings), wireguard.NATMapping{
				OverlayClientIP: keytable.IPv4(10, 191, 254, 254),
				LocalLANIP:      pick.LocalLANIP,
			})
			if _, used := usedOverlay[keytable.IPv4(10, 191, 254, 254)]; !used {
				if err := ValidateMappings(dupLocal); !errors.Is(err, ErrDuplicateLocalIP) {
					t.Fatalf("seed=%d iter=%d duplicate local error = %v, want %v", seed, iter, err, ErrDuplicateLocalIP)
				}
			}

			badSubnet := slices.Clone(mappings)
			badSubnet[rng.IntN(count)].OverlayClientIP = keytable.IPv4(10, 253, byte(rng.IntN(256)), byte(1+rng.IntN(254)))
			if err := ValidateMappings(badSubnet); !errors.Is(err, ErrInvalidOverlayIP) {
				t.Fatalf("seed=%d iter=%d non-client subnet error = %v, want %v", seed, iter, err, ErrInvalidOverlayIP)
			}
		}
	}
}

func FuzzRenderNFTables(f *testing.F) {
	f.Add("rcn_nat", "wg0", "eth0", keytable.IPv4(10, 128, 0, 1), "192.168.1.10")
	f.Add("bad;table", "wg0", "eth0", keytable.IPv4(10, 128, 0, 1), "192.168.1.10")
	f.Add("rcn_nat", "wg0\" drop", "eth0", keytable.IPv4(10, 128, 0, 1), "192.168.1.10")
	f.Add("rcn_nat", "wg0", "eth0", keytable.IPv4(10, 253, 0, 1), "192.168.1.10")
	f.Add("rcn_nat", "wg0", "eth0", keytable.IPv4(10, 128, 0, 1), "::ffff:192.168.1.10")
	f.Add("rcn_nat", "wg0", "eth0", keytable.IPv4(10, 128, 0, 1), "192.168.1.10; flush ruleset")

	f.Fuzz(func(t *testing.T, tableName, wgIface, lanIface string, overlayIP uint32, localIP string) {
		mappings := []wireguard.NATMapping{{
			OverlayClientIP: overlayIP,
			LocalLANIP:      localIP,
		}}

		script, err := RenderNFTables(tableName, wgIface, lanIface, mappings)
		if err != nil {
			return
		}

		// Any accepted input must satisfy strict identifier, subnet, and IPv4 invariants.
		if !isValidIdentifier(tableName) || !isValidIdentifier(wgIface) || !isValidIdentifier(lanIface) {
			t.Fatalf("accepted invalid identifier: table=%q wg=%q lan=%q", tableName, wgIface, lanIface)
		}
		if !keytable.IsClientIP(overlayIP) {
			t.Fatalf("accepted non-client overlay IP: %s", keytable.FormatIPv4(overlayIP))
		}
		parsedLocal, parseErr := netip.ParseAddr(localIP)
		if parseErr != nil || !parsedLocal.Is4() {
			t.Fatalf("accepted non-IPv4 local address: %q", localIP)
		}

		// Output must be deterministic and contain exactly 1 DNAT and 1 SNAT rule.
		script2, err := RenderNFTables(tableName, wgIface, lanIface, mappings)
		if err != nil || script2 != script {
			t.Fatalf("non-deterministic RenderNFTables output: err=%v", err)
		}
		if strings.Count(script, " counter dnat to ") != 1 || strings.Count(script, " counter snat to ") != 1 {
			t.Fatalf("unexpected NAT rule count in script:\n%s", script)
		}
	})
}
