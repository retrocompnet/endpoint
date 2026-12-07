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

// Package nat implements 1:1 bidirectional IPv4 nftables NAT between allocated
// RCN overlay client IPs (10.128.0.0/10) and local retro LAN host addresses.
package nat

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"retrocomp.network/endpoint/wireguard"
	"retrocomp.network/pkg/keytable"
)

// Validation sentinel errors returned by ValidateMappings, RenderNFTables, and
// NATBackend implementations.
var (
	ErrInvalidIdentifier  = errors.New("nat: identifier must be non-empty and contain only [a-zA-Z0-9_-]")
	ErrInvalidOverlayIP   = errors.New("nat: overlay client IP must be within 10.128.0.0/10")
	ErrInvalidLocalIP     = errors.New("nat: local LAN IP must be a valid IPv4 address")
	ErrDuplicateOverlayIP = errors.New("nat: duplicate overlay client IP")
	ErrDuplicateLocalIP   = errors.New("nat: duplicate local LAN IP")
)

func isValidIdentifier(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ValidateMappings checks that mappings forms a strict 1:1 bijection between
// RCN client overlay IPv4 addresses (10.128.0.0/10) and valid IPv4 local LAN
// addresses, with no duplicate overlay or local LAN IPs.
func ValidateMappings(mappings []wireguard.NATMapping) error {
	seenOverlay := make(map[uint32]struct{}, len(mappings))
	seenLocal := make(map[netip.Addr]struct{}, len(mappings))

	for _, m := range mappings {
		if !keytable.IsClientIP(m.OverlayClientIP) {
			return fmt.Errorf("%w: %s", ErrInvalidOverlayIP, keytable.FormatIPv4(m.OverlayClientIP))
		}
		addr, err := netip.ParseAddr(m.LocalLANIP)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("%w: %q", ErrInvalidLocalIP, m.LocalLANIP)
		}
		if _, dup := seenOverlay[m.OverlayClientIP]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateOverlayIP, keytable.FormatIPv4(m.OverlayClientIP))
		}
		seenOverlay[m.OverlayClientIP] = struct{}{}

		if _, dup := seenLocal[addr]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateLocalIP, addr.String())
		}
		seenLocal[addr] = struct{}{}
	}
	return nil
}

// CloneMappings returns a defensive copy of mappings sorted deterministically
// by OverlayClientIP ascending.
func CloneMappings(mappings []wireguard.NATMapping) []wireguard.NATMapping {
	if len(mappings) == 0 {
		return nil
	}
	out := make([]wireguard.NATMapping, len(mappings))
	copy(out, mappings)
	slices.SortFunc(out, func(a, b wireguard.NATMapping) int {
		return cmp.Compare(a.OverlayClientIP, b.OverlayClientIP)
	})
	return out
}

// RenderNFTables renders an atomic `nft -f -` script configuring 1:1
// bidirectional DNAT/SNAT rules for mappings in tableName between wgIface and
// lanIface. Identifiers are strictly validated against [a-zA-Z0-9_-] to prevent
// nftables syntax injection, and rules are sorted deterministically by
// OverlayClientIP ascending.
func RenderNFTables(tableName, wgIface, lanIface string, mappings []wireguard.NATMapping) (string, error) {
	if !isValidIdentifier(tableName) {
		return "", fmt.Errorf("%w: table name %q", ErrInvalidIdentifier, tableName)
	}
	if !isValidIdentifier(wgIface) {
		return "", fmt.Errorf("%w: wireguard interface %q", ErrInvalidIdentifier, wgIface)
	}
	if !isValidIdentifier(lanIface) {
		return "", fmt.Errorf("%w: lan interface %q", ErrInvalidIdentifier, lanIface)
	}
	if err := ValidateMappings(mappings); err != nil {
		return "", err
	}

	sorted := CloneMappings(mappings)

	var sb strings.Builder
	sb.WriteString("table ip ")
	sb.WriteString(tableName)
	sb.WriteByte('\n')
	sb.WriteString("flush table ip ")
	sb.WriteString(tableName)
	sb.WriteByte('\n')
	sb.WriteString("table ip ")
	sb.WriteString(tableName)
	sb.WriteString(" {\n")

	sb.WriteString("\tchain prerouting {\n")
	sb.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, m := range sorted {
		addr, _ := netip.ParseAddr(m.LocalLANIP) // Already validated by ValidateMappings.
		sb.WriteString("\t\tiifname \"")
		sb.WriteString(wgIface)
		sb.WriteString("\" ip daddr ")
		sb.WriteString(keytable.FormatIPv4(m.OverlayClientIP))
		sb.WriteString(" counter dnat to ")
		sb.WriteString(addr.String())
		sb.WriteByte('\n')
	}
	sb.WriteString("\t}\n")

	sb.WriteString("\tchain postrouting {\n")
	sb.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	for _, m := range sorted {
		addr, _ := netip.ParseAddr(m.LocalLANIP) // Already validated by ValidateMappings.
		sb.WriteString("\t\tiifname \"")
		sb.WriteString(lanIface)
		sb.WriteString("\" oifname \"")
		sb.WriteString(wgIface)
		sb.WriteString("\" ip saddr ")
		sb.WriteString(addr.String())
		sb.WriteString(" counter snat to ")
		sb.WriteString(keytable.FormatIPv4(m.OverlayClientIP))
		sb.WriteByte('\n')
	}
	sb.WriteString("\t}\n")
	sb.WriteString("}\n")

	return sb.String(), nil
}

var _ wireguard.NATBackend = (*MemoryBackend)(nil)

// MemoryBackend is a concurrency-safe in-memory wireguard.NATBackend for local
// development and testing. The zero value is ready for use.
type MemoryBackend struct {
	mu         sync.RWMutex
	mappings   []wireguard.NATMapping
	applyCount int
	purgeCount int
}

// NewMemoryBackend returns an initialized MemoryBackend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{}
}

// ApplyMappings validates mappings and atomically replaces the stored mapping
// set, incrementing ApplyCount on success.
func (b *MemoryBackend) ApplyMappings(mappings []wireguard.NATMapping) error {
	if err := ValidateMappings(mappings); err != nil {
		return err
	}

	cloned := CloneMappings(mappings)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.mappings = cloned
	b.applyCount++
	return nil
}

// PurgeAllMappings clears all stored NAT mappings and increments PurgeCount.
func (b *MemoryBackend) PurgeAllMappings() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mappings = nil
	b.purgeCount++
	return nil
}

// Mappings returns a defensive sorted copy of the currently active NAT mappings.
func (b *MemoryBackend) Mappings() []wireguard.NATMapping {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return CloneMappings(b.mappings)
}

// ApplyCount returns the number of successful ApplyMappings calls.
func (b *MemoryBackend) ApplyCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.applyCount
}

// PurgeCount returns the number of PurgeAllMappings calls.
func (b *MemoryBackend) PurgeCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.purgeCount
}

var _ wireguard.NATBackend = (*NFTablesBackend)(nil)

// NFTablesBackend is the production Alpine Linux NAT backend invoking `nft -f -`
// to atomically apply or flush 1:1 DNAT/SNAT rules. All exported methods are
// safe for concurrent use.
type NFTablesBackend struct {
	tableName string
	wgIface   string
	lanIface  string
	nftBinary string
	runner    func(script string) error

	mu sync.Mutex
}

// NewNFTablesBackend constructs an NFTablesBackend targeting tableName, wgIface,
// and lanIface after validating all identifiers.
func NewNFTablesBackend(tableName, wgIface, lanIface string) (*NFTablesBackend, error) {
	if !isValidIdentifier(tableName) {
		return nil, fmt.Errorf("%w: table name %q", ErrInvalidIdentifier, tableName)
	}
	if !isValidIdentifier(wgIface) {
		return nil, fmt.Errorf("%w: wireguard interface %q", ErrInvalidIdentifier, wgIface)
	}
	if !isValidIdentifier(lanIface) {
		return nil, fmt.Errorf("%w: lan interface %q", ErrInvalidIdentifier, lanIface)
	}
	b := &NFTablesBackend{
		tableName: tableName,
		wgIface:   wgIface,
		lanIface:  lanIface,
		nftBinary: "nft",
	}
	b.runner = b.execNFT
	return b, nil
}

// ApplyMappings validates mappings, renders an atomic nftables script, and
// applies it through `nft -f -`.
func (b *NFTablesBackend) ApplyMappings(mappings []wireguard.NATMapping) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	script, err := RenderNFTables(b.tableName, b.wgIface, b.lanIface, mappings)
	if err != nil {
		return err
	}
	return b.runner(script)
}

// PurgeAllMappings atomically flushes all NAT rules from the configured table.
func (b *NFTablesBackend) PurgeAllMappings() error {
	return b.ApplyMappings(nil)
}

func (b *NFTablesBackend) execNFT(script string) error {
	cmd := exec.Command(b.nftBinary, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -f - (table %s): %w (output: %s)", b.tableName, err, strings.TrimSpace(string(out)))
	}
	return nil
}
