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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/gorilla/mux"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/traversal"
	"retrocomp.network/endpoint/wireguard"
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"
)

const (
	// NATMappingsSettingKey is the SQLite Settings key persisting the JSON array
	// of active 1:1 overlay-to-LAN NAT mappings.
	NATMappingsSettingKey = "nat.mappings_json"

	// DNSRecordsSettingKey is the SQLite Settings key persisting the JSON array
	// of subscriber-configured local DNS A records.
	DNSRecordsSettingKey = "dns.records_json"

	// MaxNATMappings caps the maximum number of 1:1 NAT mappings persisted and
	// applied to nftables.
	MaxNATMappings = 256

	// MaxDNSRecords caps the maximum number of local subscriber DNS A records
	// persisted and served by the endpoint DNS ZoneStore.
	MaxDNSRecords = 1024

	maxSettingsBodyBytes = 64 * 1024
	maxNATBodyBytes      = 1024 * 1024
	maxDNSBodyBytes      = 1024 * 1024
)

var errUnsupportedMediaType = errors.New("Content-Type must be application/json")

var allowedSettingsKeys = []string{
	"dns_zone",
	"lan_mode",
	"mgmt_ip",
}

// NATMappingJSON is the JSON representation of a 1:1 bidirectional NAT mapping
// exchanged over `/api/v1/nat` and stored in SQLite under NATMappingsSettingKey.
type NATMappingJSON struct {
	OverlayClientIP string `json:"overlay_client_ip"`
	LocalLANIP      string `json:"local_lan_ip"`
}

// DNSRecord is the JSON representation of a subscriber-configured local DNS A
// record exchanged over `/api/v1/dns` and stored under DNSRecordsSettingKey.
type DNSRecord struct {
	Host    string `json:"host"`
	Address string `json:"address"`
}

// SyncStatusProvider returns a live snapshot of coordination sync status and
// active reconciled peers.
type SyncStatusProvider interface {
	Status() syncer.SyncStatus
}

// TraversalStatusProvider returns a live snapshot of STUN underlay discovery
// and blind-relay fallback telemetry.
type TraversalStatusProvider interface {
	Status() traversal.Status
}

// ApiHandler serves the /api/v1 HTTP JSON endpoints.
type ApiHandler struct {
	db     *db.Database
	router *mux.Router

	// natMu serializes NAT backend application and SQLite persistence so kernel
	// nftables state and nat.mappings_json remain consistent under concurrency.
	natMu *sync.Mutex

	// dnsMu serializes SQLite persistence and live ZoneStore updates for /api/v1/dns.
	dnsMu *sync.Mutex

	mu                sync.RWMutex
	syncProvider      SyncStatusProvider
	traversalProvider TraversalStatusProvider
	natBackend        wireguard.NATBackend
	dnsZone           *rcndns.ZoneStore
	dnsDomain         string
	onSettingsChanged func(mgmtIP, lanMode, dnsZone string)
}

// SetSharedLocks configures shared mutexes used to serialize NAT and DNS
// mutations across ApiHandler and DashboardHandler. Nil arguments default to
// fresh mutexes.
func (h *ApiHandler) SetSharedLocks(natMu, dnsMu *sync.Mutex) {
	if natMu == nil {
		natMu = new(sync.Mutex)
	}
	if dnsMu == nil {
		dnsMu = new(sync.Mutex)
	}
	h.mu.Lock()
	h.natMu = natMu
	h.dnsMu = dnsMu
	h.mu.Unlock()
}

func (h *ApiHandler) natLock() *sync.Mutex {
	h.mu.RLock()
	m := h.natMu
	h.mu.RUnlock()
	if m != nil {
		return m
	}
	h.mu.Lock()
	if h.natMu == nil {
		h.natMu = new(sync.Mutex)
	}
	m = h.natMu
	h.mu.Unlock()
	return m
}

func (h *ApiHandler) dnsLock() *sync.Mutex {
	h.mu.RLock()
	m := h.dnsMu
	h.mu.RUnlock()
	if m != nil {
		return m
	}
	h.mu.Lock()
	if h.dnsMu == nil {
		h.dnsMu = new(sync.Mutex)
	}
	m = h.dnsMu
	h.mu.Unlock()
	return m
}

// SetSyncStatusProvider attaches an optional SyncStatusProvider used to enrich
// /api/v1/status and serve /api/v1/peers.
func (h *ApiHandler) SetSyncStatusProvider(p SyncStatusProvider) {
	h.mu.Lock()
	h.syncProvider = p
	h.mu.Unlock()
}

func (h *ApiHandler) syncStatusProvider() SyncStatusProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.syncProvider
}

// SetTraversalStatusProvider attaches an optional TraversalStatusProvider used
// to expose STUN underlay discovery and blind-relay telemetry in /api/v1/status.
func (h *ApiHandler) SetTraversalStatusProvider(p TraversalStatusProvider) {
	h.mu.Lock()
	h.traversalProvider = p
	h.mu.Unlock()
}

func (h *ApiHandler) traversalStatusProvider() TraversalStatusProvider {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.traversalProvider
}

// SetNATBackend attaches an optional wireguard.NATBackend invoked when applying
// 1:1 NAT mappings via POST /api/v1/nat.
func (h *ApiHandler) SetNATBackend(b wireguard.NATBackend) {
	h.mu.Lock()
	h.natBackend = b
	h.mu.Unlock()
}

func (h *ApiHandler) natBackendRef() wireguard.NATBackend {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.natBackend
}

// SetDNSZone attaches an optional live DNS ZoneStore and authoritative domain
// updated atomically whenever POST /api/v1/dns persists records.
func (h *ApiHandler) SetDNSZone(zone *rcndns.ZoneStore, domain string) {
	norm := rcndns.NormalizeName(domain)
	if zone != nil && norm != "" {
		zone.SetAuthoritativeZone(norm)
	}
	h.mu.Lock()
	h.dnsZone = zone
	h.dnsDomain = norm
	h.mu.Unlock()
}

func (h *ApiHandler) dnsZoneRef() (*rcndns.ZoneStore, string) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.dnsZone, h.dnsDomain
}

// SetOnSettingsChanged registers an optional callback invoked after a valid
// POST /api/v1/settings update is persisted to SQLite.
func (h *ApiHandler) SetOnSettingsChanged(fn func(mgmtIP, lanMode, dnsZone string)) {
	h.mu.Lock()
	h.onSettingsChanged = fn
	h.mu.Unlock()
}

func (h *ApiHandler) onSettingsChangedFn() func(mgmtIP, lanMode, dnsZone string) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.onSettingsChanged
}

// ServeHTTP dispatches incoming /api/v1 requests to registered API routes.
func (h *ApiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.router.ServeHTTP(w, r)
}

func writeJSONError(w http.ResponseWriter, statusCode int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": msg}); err != nil {
		log.Printf("Failed to encode JSON error response: %v", err)
	}
}

func writeDecodeJSONError(w http.ResponseWriter, err error) {
	if errors.Is(err, errUnsupportedMediaType) {
		writeJSONError(w, http.StatusUnsupportedMediaType, err.Error())
		return
	}
	writeJSONError(w, http.StatusBadRequest, err.Error())
}

func decodeStrictJSONBody(r *http.Request, maxBytes int64, dst any, disallowUnknown bool) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return errUnsupportedMediaType
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return fmt.Errorf("request body exceeds %d bytes", maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data in JSON body")
	}
	return nil
}

func (h *ApiHandler) health(w http.ResponseWriter, r *http.Request) {
	type HealthResponse struct {
		Ok             bool
		CpuUsedPercent int
		MemUsedPercent int
		TxBytes        uint64
		RxBytes        uint64
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(HealthResponse{
		Ok: true,
	}); err != nil {
		log.Printf("Failed to encode health response: %v", err)
	}
}

func (h *ApiHandler) status(w http.ResponseWriter, r *http.Request) {
	type StatusResponse struct {
		CpuUsagePercent    int
		FirstTimeSetup     bool
		PublicKey          string
		MLKEMFingerprint   string `json:"mlkem_fingerprint"`
		SyncEpoch          uint64 `json:"sync_epoch"`
		PeerCount          int    `json:"peer_count"`
		PQPSKPeers         int    `json:"pq_psk_peers"`
		LeaseExpired       bool   `json:"lease_expired"`
		LeaseExpiresAtUnix int64  `json:"lease_expires_at_unix"`
		CoordConnected     bool   `json:"coord_connected"`
		STUNUnderlay       string `json:"stun_underlay"`
		RelayConnected     bool   `json:"relay_connected"`
		RelayedPacketsSent uint64 `json:"relayed_packets_sent"`
		RelayedPacketsRecv uint64 `json:"relayed_packets_recv"`
	}

	resp := StatusResponse{
		CpuUsagePercent:  0,
		FirstTimeSetup:   h.db.GetKeyBool("first_run"),
		PublicKey:        h.db.GetKeyString("wg0.public_key"),
		MLKEMFingerprint: h.db.GetKeyString(wireguard.MLKEMFingerprintSettingKey),
	}
	if p := h.syncStatusProvider(); p != nil {
		st := p.Status()
		resp.SyncEpoch = st.Epoch
		resp.PeerCount = st.PeerCount
		resp.PQPSKPeers = st.PSKPeerCount
		resp.LeaseExpired = st.LeaseExpired
		resp.CoordConnected = st.Connected
		if !st.ExpiresAt.IsZero() {
			resp.LeaseExpiresAtUnix = st.ExpiresAt.Unix()
		}
	}
	if tp := h.traversalStatusProvider(); tp != nil {
		ts := tp.Status()
		resp.STUNUnderlay = ts.LastUnderlay
		resp.RelayConnected = ts.RelayConnected
		resp.RelayedPacketsSent = ts.RelayedPacketsSent
		resp.RelayedPacketsRecv = ts.RelayedPacketsRecv
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("Failed to encode status response: %v", err)
	}
}

func (h *ApiHandler) peers(w http.ResponseWriter, r *http.Request) {
	type PeerResponse struct {
		NodeID       uint64   `json:"node_id"`
		PublicKeyB64 string   `json:"public_key_b64"`
		AllowedIPs   []string `json:"allowed_ips"`
		Endpoints    []string `json:"endpoints"`
		RelayRegion  string   `json:"relay_region"`
	}

	out := make([]PeerResponse, 0)
	if p := h.syncStatusProvider(); p != nil {
		st := p.Status()
		out = make([]PeerResponse, 0, len(st.Peers))
		for _, peer := range st.Peers {
			allowed := make([]string, len(peer.AllowedIPs))
			for i, ip := range peer.AllowedIPs {
				allowed[i] = keytable.FormatIPv4(ip)
			}
			endpoints := make([]string, len(peer.Endpoints))
			copy(endpoints, peer.Endpoints)
			out = append(out, PeerResponse{
				NodeID:       peer.NodeID,
				PublicKeyB64: base64.StdEncoding.EncodeToString(peer.PublicKey[:]),
				AllowedIPs:   allowed,
				Endpoints:    endpoints,
				RelayRegion:  peer.RelayRegion,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.Printf("Failed to encode peers response: %v", err)
	}
}

func validateSettingValue(key, val string) error {
	switch key {
	case "mgmt_ip":
		if val == "" {
			return nil
		}
		addr, err := netip.ParseAddr(val)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("mgmt_ip must be a valid IPv4 address: %q", val)
		}
		b := addr.As4()
		if !keytable.IsMgmtIP(keytable.IPv4(b[0], b[1], b[2], b[3])) {
			return fmt.Errorf("mgmt_ip %q must be within management subnet 10.253.0.0/16", val)
		}
		return nil
	case "lan_mode":
		if val == "" {
			return nil
		}
		if len(val) > 32 {
			return fmt.Errorf("lan_mode exceeds 32 characters")
		}
		for i := range len(val) {
			c := val[i]
			isLower := c >= 'a' && c <= 'z'
			isUpper := c >= 'A' && c <= 'Z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isUpper && !isDigit && c != '_' && c != '-' {
				return fmt.Errorf("lan_mode contains invalid character: %q", val)
			}
		}
		return nil
	case "dns_zone":
		if val == "" {
			return nil
		}
		if len(val) > 253 || strings.HasPrefix(val, ".") || strings.HasPrefix(val, "-") || strings.Contains(val, "..") {
			return fmt.Errorf("invalid dns_zone: %q", val)
		}
		for i := range len(val) {
			c := val[i]
			isLower := c >= 'a' && c <= 'z'
			isUpper := c >= 'A' && c <= 'Z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isUpper && !isDigit && c != '.' && c != '-' {
				return fmt.Errorf("dns_zone contains invalid character: %q", val)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown setting key: %q", key)
	}
}

func validateSettingsUpdates(updates map[string]string) ([]string, error) {
	keys := make([]string, 0, len(updates))
	for k, v := range updates {
		if !slices.Contains(allowedSettingsKeys, k) {
			return nil, fmt.Errorf("unknown setting key %q", k)
		}
		if err := validateSettingValue(k, v); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, nil
}

func persistSettingsUpdates(database *db.Database, keys []string, updates map[string]string) error {
	for _, k := range keys {
		if err := database.PutKey(k, updates[k]); err != nil {
			return fmt.Errorf("persist setting %q: %w", k, err)
		}
	}
	return nil
}

func (h *ApiHandler) currentSettings() map[string]string {
	out := make(map[string]string, len(allowedSettingsKeys))
	for _, k := range allowedSettingsKeys {
		out[k] = h.db.GetKeyString(k)
	}
	return out
}

func (h *ApiHandler) settings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(h.currentSettings()); err != nil {
			log.Printf("Failed to encode settings response: %v", err)
		}

	case http.MethodPost:
		var updates map[string]string
		if err := decodeStrictJSONBody(r, maxSettingsBodyBytes, &updates, false); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		if updates == nil {
			writeJSONError(w, http.StatusBadRequest, "settings payload must be a JSON object")
			return
		}

		// Validate all keys and values before mutating SQLite so rejected
		// requests never leave partial updates behind.
		keys, err := validateSettingsUpdates(updates)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := persistSettingsUpdates(h.db, keys, updates); err != nil {
			log.Printf("Failed to persist settings: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to persist settings")
			return
		}

		cur := h.currentSettings()
		if fn := h.onSettingsChangedFn(); fn != nil {
			fn(cur["mgmt_ip"], cur["lan_mode"], cur["dns_zone"])
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(cur); err != nil {
			log.Printf("Failed to encode updated settings response: %v", err)
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func parseNATMappingsJSON(raw []NATMappingJSON) ([]wireguard.NATMapping, error) {
	if len(raw) > MaxNATMappings {
		return nil, fmt.Errorf("NAT mapping count %d exceeds maximum %d", len(raw), MaxNATMappings)
	}
	mappings := make([]wireguard.NATMapping, 0, len(raw))
	for _, entry := range raw {
		addr, err := netip.ParseAddr(entry.OverlayClientIP)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("%w: %q", nat.ErrInvalidOverlayIP, entry.OverlayClientIP)
		}
		b := addr.As4()
		mappings = append(mappings, wireguard.NATMapping{
			OverlayClientIP: keytable.IPv4(b[0], b[1], b[2], b[3]),
			LocalLANIP:      entry.LocalLANIP,
		})
	}
	if err := nat.ValidateMappings(mappings); err != nil {
		return nil, err
	}
	return nat.CloneMappings(mappings), nil
}

func natMappingsToJSON(mappings []wireguard.NATMapping) []NATMappingJSON {
	out := make([]NATMappingJSON, 0, len(mappings))
	for _, m := range mappings {
		out = append(out, NATMappingJSON{
			OverlayClientIP: keytable.FormatIPv4(m.OverlayClientIP),
			LocalLANIP:      m.LocalLANIP,
		})
	}
	return out
}

// LoadNATMappings loads and validates the persisted 1:1 NAT mappings stored in
// database under NATMappingsSettingKey. It returns an empty slice when no
// mappings have been configured yet.
func LoadNATMappings(database *db.Database) ([]wireguard.NATMapping, error) {
	if database == nil {
		return nil, nil
	}
	rawVal, _, err := database.GetKeyStringStrict(NATMappingsSettingKey)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", NATMappingsSettingKey, err)
	}
	rawStr := strings.TrimSpace(rawVal)
	if rawStr == "" {
		return nil, nil
	}
	var raw []NATMappingJSON
	if err := json.Unmarshal([]byte(rawStr), &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", NATMappingsSettingKey, err)
	}
	return parseNATMappingsJSON(raw)
}

func applyAndPersistNATMappings(database *db.Database, nb wireguard.NATBackend, validated []wireguard.NATMapping) ([]NATMappingJSON, error) {
	canonical := natMappingsToJSON(validated)
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return nil, fmt.Errorf("encode NAT mappings: %w", err)
	}

	if nb != nil {
		var applyErr error
		if len(validated) == 0 {
			applyErr = nb.PurgeAllMappings()
		} else {
			applyErr = nb.ApplyMappings(validated)
		}
		if applyErr != nil {
			return nil, fmt.Errorf("apply NAT mappings: %w", applyErr)
		}
	}

	if err := database.PutKey(NATMappingsSettingKey, string(encoded)); err != nil {
		return nil, fmt.Errorf("persist NAT mappings: %w", err)
	}
	return canonical, nil
}

func (h *ApiHandler) natMappings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		mappings, err := LoadNATMappings(h.db)
		if err != nil {
			log.Printf("Failed to load persisted NAT mappings: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to load NAT mappings")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(natMappingsToJSON(mappings)); err != nil {
			log.Printf("Failed to encode NAT mappings response: %v", err)
		}

	case http.MethodPost:
		var req []NATMappingJSON
		if err := decodeStrictJSONBody(r, maxNATBodyBytes, &req, true); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		if req == nil {
			writeJSONError(w, http.StatusBadRequest, "NAT mappings payload must be a JSON array")
			return
		}

		validated, err := parseNATMappingsJSON(req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		natMu := h.natLock()
		natMu.Lock()
		defer natMu.Unlock()

		canonical, err := applyAndPersistNATMappings(h.db, h.natBackendRef(), validated)
		if err != nil {
			log.Printf("Failed to update NAT mappings: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update NAT mappings")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(canonical); err != nil {
			log.Printf("Failed to encode applied NAT mappings response: %v", err)
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func validateDNSHostLabel(host string) error {
	if len(host) == 0 || len(host) > rcndns.MaxLabelLen {
		return fmt.Errorf("dns host label %q must be 1..%d characters", host, rcndns.MaxLabelLen)
	}
	if host[0] == '-' || host[len(host)-1] == '-' {
		return fmt.Errorf("dns host label %q must not start or end with a hyphen", host)
	}
	for i := range len(host) {
		c := host[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return fmt.Errorf("dns host label %q contains invalid character %q", host, c)
		}
	}
	return nil
}

func parseDNSRecordAddress(raw string) (uint32, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return 0, fmt.Errorf("dns address %q must be a valid IPv4 address", raw)
	}
	b := addr.As4()
	ip := keytable.IPv4(b[0], b[1], b[2], b[3])
	if !keytable.IsClientIP(ip) {
		return 0, fmt.Errorf("dns address %q must be within client subnet 10.128.0.0/10", raw)
	}
	return ip, nil
}

func validateDNSRecords(raw []DNSRecord) ([]DNSRecord, error) {
	if len(raw) > MaxDNSRecords {
		return nil, fmt.Errorf("DNS record count %d exceeds maximum %d", len(raw), MaxDNSRecords)
	}
	seen := make(map[DNSRecord]struct{}, len(raw))
	out := make([]DNSRecord, 0, len(raw))
	for _, entry := range raw {
		if err := validateDNSHostLabel(entry.Host); err != nil {
			return nil, err
		}
		ip, err := parseDNSRecordAddress(entry.Address)
		if err != nil {
			return nil, err
		}
		canon := DNSRecord{
			Host:    entry.Host,
			Address: keytable.FormatIPv4(ip),
		}
		if _, dup := seen[canon]; dup {
			return nil, fmt.Errorf("duplicate dns record (%q, %q)", canon.Host, canon.Address)
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	slices.SortFunc(out, func(a, b DNSRecord) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return out, nil
}

// LoadDNSRecords loads and validates the persisted local DNS A records stored
// in database under DNSRecordsSettingKey. It returns an empty slice when no
// records have been configured yet.
func LoadDNSRecords(database *db.Database) ([]DNSRecord, error) {
	if database == nil {
		return []DNSRecord{}, nil
	}
	rawVal, _, err := database.GetKeyStringStrict(DNSRecordsSettingKey)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", DNSRecordsSettingKey, err)
	}
	rawStr := strings.TrimSpace(rawVal)
	if rawStr == "" {
		return []DNSRecord{}, nil
	}
	var raw []DNSRecord
	if err := json.Unmarshal([]byte(rawStr), &raw); err != nil {
		return nil, fmt.Errorf("parse %s: %w", DNSRecordsSettingKey, err)
	}
	return validateDNSRecords(raw)
}

// ApplyDNSRecordsToZone atomically replaces all A records in zone with
// <host>.<domain> entries from records.
func ApplyDNSRecordsToZone(zone *rcndns.ZoneStore, domain string, records []DNSRecord) {
	normDomain := rcndns.NormalizeName(domain)
	if zone == nil || normDomain == "" {
		return
	}
	zoneRecords := make([]rcndns.Record, 0, len(records))
	for _, rec := range records {
		ip, err := parseDNSRecordAddress(rec.Address)
		if err != nil {
			continue
		}
		fqdn := rec.Host + "." + normDomain
		zoneRecords = append(zoneRecords, rcndns.ARecord(fqdn, rcndns.DefaultServiceTTL, ip))
	}
	zone.ReplaceAllRecords(zoneRecords)
}

func persistAndApplyDNSRecords(database *db.Database, zone *rcndns.ZoneStore, domain string, canonical []DNSRecord) error {
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return fmt.Errorf("encode DNS records: %w", err)
	}
	if err := database.PutKey(DNSRecordsSettingKey, string(encoded)); err != nil {
		return fmt.Errorf("persist DNS records: %w", err)
	}
	if zone != nil && domain != "" {
		ApplyDNSRecordsToZone(zone, domain, canonical)
	}
	return nil
}

func (h *ApiHandler) dnsRecords(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		records, err := LoadDNSRecords(h.db)
		if err != nil {
			log.Printf("Failed to load persisted DNS records: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to load DNS records")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(records); err != nil {
			log.Printf("Failed to encode DNS records response: %v", err)
		}

	case http.MethodPost:
		var req []DNSRecord
		if err := decodeStrictJSONBody(r, maxDNSBodyBytes, &req, true); err != nil {
			writeDecodeJSONError(w, err)
			return
		}
		if req == nil {
			writeJSONError(w, http.StatusBadRequest, "DNS records payload must be a JSON array")
			return
		}

		canonical, err := validateDNSRecords(req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}

		dnsMu := h.dnsLock()
		dnsMu.Lock()
		defer dnsMu.Unlock()

		zone, domain := h.dnsZoneRef()
		if err := persistAndApplyDNSRecords(h.db, zone, domain, canonical); err != nil {
			log.Printf("Failed to update DNS records: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to persist DNS records")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(canonical); err != nil {
			log.Printf("Failed to encode updated DNS records response: %v", err)
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *ApiHandler) registerApiPaths(r *mux.Router) {
	r.HandleFunc("/api/v1/health", h.health)
	r.HandleFunc("/api/v1/status", h.status)
	r.HandleFunc("/api/v1/peers", h.peers)
	r.HandleFunc("/api/v1/settings", h.settings)
	r.HandleFunc("/api/v1/nat", h.natMappings)
	r.HandleFunc("/api/v1/dns", h.dnsRecords)
}

// NewApiHandler creates an ApiHandler backed by database. If r is non-nil, the
// /api/v1 routes are also registered directly on r.
func NewApiHandler(database *db.Database, r *mux.Router) *ApiHandler {
	handler := &ApiHandler{
		db:     database,
		router: mux.NewRouter(),
		natMu:  new(sync.Mutex),
		dnsMu:  new(sync.Mutex),
	}

	handler.registerApiPaths(handler.router)
	if r != nil {
		handler.registerApiPaths(r)
	}
	return handler
}
