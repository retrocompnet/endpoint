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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	"retrocomp.network/pkg/keytable"
)

func openControllerTestDB(t *testing.T) *db.Database {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(%q) unexpected error: %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() unexpected error: %v", err)
		}
	})
	return database
}

func TestDashboardHandler_ServeHTTP(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey("first_run", true); err != nil {
		t.Fatalf("PutKey(first_run) unexpected error: %v", err)
	}
	if err := database.PutKey("wg0.public_key", "test-wg-pub-dashboard"); err != nil {
		t.Fatalf("PutKey(wg0.public_key) unexpected error: %v", err)
	}
	if err := database.PutKey(wireguard.MLKEMFingerprintSettingKey, "test-mlkem-fp-44chars-base64=="); err != nil {
		t.Fatalf("PutKey(pq.mlkem1024_sha256) unexpected error: %v", err)
	}

	handler := NewDashboardHandler(database, os.DirFS(".."))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusOK; got != want {
		t.Fatalf("DashboardHandler GET / status = %d, want %d; body=%q", got, want, rec.Body.String())
	}

	body := rec.Body.String()
	wantSubstrings := []string{
		"<title>Retrocomp Network Endpoint -- RCN Endpoint</title>",
		"Welcome to RCN!",
		"test-wg-pub-dashboard",
		"test-mlkem-fp-44chars-base64==",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("DashboardHandler GET / body missing %q; body=%q", want, body)
		}
	}
}

func TestApiHandler_ServeHTTP(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey("first_run", true); err != nil {
		t.Fatalf("PutKey(first_run) unexpected error: %v", err)
	}
	if err := database.PutKey("wg0.public_key", "test-pubkey-123"); err != nil {
		t.Fatalf("PutKey(wg0.public_key) unexpected error: %v", err)
	}
	if err := database.PutKey(wireguard.MLKEMFingerprintSettingKey, "test-mlkem-fp-123"); err != nil {
		t.Fatalf("PutKey(pq.mlkem1024_sha256) unexpected error: %v", err)
	}

	t.Run("direct_ServeHTTP_health", func(t *testing.T) {
		t.Parallel()
		handler := NewApiHandler(database, nil)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got, want := rec.Code, http.StatusOK; got != want {
			t.Fatalf("GET /api/v1/health status = %d, want %d", got, want)
		}

		var resp struct {
			Ok bool
		}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode /api/v1/health body: %v", err)
		}
		if !resp.Ok {
			t.Errorf("GET /api/v1/health Ok = false, want true")
		}
	})

	t.Run("direct_ServeHTTP_status", func(t *testing.T) {
		t.Parallel()
		handler := NewApiHandler(database, nil)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got, want := rec.Code, http.StatusOK; got != want {
			t.Fatalf("GET /api/v1/status status = %d, want %d", got, want)
		}

		var resp struct {
			FirstTimeSetup   bool
			PublicKey        string
			MLKEMFingerprint string `json:"mlkem_fingerprint"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode /api/v1/status body: %v", err)
		}
		if !resp.FirstTimeSetup {
			t.Errorf("GET /api/v1/status FirstTimeSetup = false, want true")
		}
		if got, want := resp.PublicKey, "test-pubkey-123"; got != want {
			t.Errorf("GET /api/v1/status PublicKey = %q, want %q", got, want)
		}
		if got, want := resp.MLKEMFingerprint, "test-mlkem-fp-123"; got != want {
			t.Errorf("GET /api/v1/status MLKEMFingerprint = %q, want %q", got, want)
		}
	})

	t.Run("registered_on_parent_router", func(t *testing.T) {
		t.Parallel()
		router := mux.NewRouter()
		_ = NewApiHandler(database, router)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if got, want := rec.Code, http.StatusOK; got != want {
			t.Fatalf("parent router GET /api/v1/health status = %d, want %d", got, want)
		}
	})
}

type stubSyncStatusProvider struct {
	status syncer.SyncStatus
}

func (s stubSyncStatusProvider) Status() syncer.SyncStatus {
	return s.status
}

func TestApiHandler_SyncStatusAndPeers(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	handler := NewApiHandler(database, nil)

	// Without a SyncStatusProvider, /api/v1/peers returns an empty JSON array.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/peers (no provider) status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Fatalf("GET /api/v1/peers (no provider) body = %q, want %q", got, "[]")
	}

	var peerKey [32]byte
	peerKey[0] = 0x42
	expiresAt := time.Unix(1_700_003_600, 0).UTC()
	handler.SetSyncStatusProvider(stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:        7,
			PeerCount:    1,
			PSKPeerCount: 1,
			ExpiresAt:    expiresAt,
			LeaseExpired: false,
			Connected:    true,
			Peers: []wireguard.PeerConfig{{
				NodeID:      2,
				PublicKey:   peerKey,
				AllowedIPs:  []uint32{keytable.IPv4(10, 253, 0, 2), keytable.IPv4(10, 128, 0, 1)},
				Endpoints:   []string{"198.51.100.2:51820"},
				RelayRegion: "us-west",
			}},
		},
	})

	req = httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/status status = %d, want %d", rec.Code, http.StatusOK)
	}
	var statusResp struct {
		SyncEpoch          uint64 `json:"sync_epoch"`
		PeerCount          int    `json:"peer_count"`
		PQPSKPeers         int    `json:"pq_psk_peers"`
		LeaseExpired       bool   `json:"lease_expired"`
		LeaseExpiresAtUnix int64  `json:"lease_expires_at_unix"`
		CoordConnected     bool   `json:"coord_connected"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&statusResp); err != nil {
		t.Fatalf("decode /api/v1/status: %v", err)
	}
	if statusResp.SyncEpoch != 7 || statusResp.PeerCount != 1 || statusResp.PQPSKPeers != 1 || statusResp.LeaseExpired || statusResp.LeaseExpiresAtUnix != expiresAt.Unix() || !statusResp.CoordConnected {
		t.Errorf("GET /api/v1/status = %+v, want epoch=7 peer_count=1 pq_psk_peers=1 lease_expired=false expires=%d connected=true", statusResp, expiresAt.Unix())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/peers", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/peers status = %d, want %d", rec.Code, http.StatusOK)
	}
	var peersResp []struct {
		NodeID       uint64   `json:"node_id"`
		PublicKeyB64 string   `json:"public_key_b64"`
		AllowedIPs   []string `json:"allowed_ips"`
		Endpoints    []string `json:"endpoints"`
		RelayRegion  string   `json:"relay_region"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&peersResp); err != nil {
		t.Fatalf("decode /api/v1/peers: %v", err)
	}
	if len(peersResp) != 1 {
		t.Fatalf("len(/api/v1/peers) = %d, want 1", len(peersResp))
	}
	wantKeyB64 := base64.StdEncoding.EncodeToString(peerKey[:])
	if peersResp[0].NodeID != 2 || peersResp[0].PublicKeyB64 != wantKeyB64 || peersResp[0].RelayRegion != "us-west" {
		t.Errorf("peer[0] = %+v, want node_id=2 key=%q region=us-west", peersResp[0], wantKeyB64)
	}
	wantAllowed := []string{"10.253.0.2", "10.128.0.1"}
	if !slices.Equal(peersResp[0].AllowedIPs, wantAllowed) {
		t.Errorf("peer[0].allowed_ips = %v, want %v", peersResp[0].AllowedIPs, wantAllowed)
	}
	wantEndpoints := []string{"198.51.100.2:51820"}
	if !slices.Equal(peersResp[0].Endpoints, wantEndpoints) {
		t.Errorf("peer[0].endpoints = %v, want %v", peersResp[0].Endpoints, wantEndpoints)
	}
}

func TestDashboardHandler_NavigationPages(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey("mgmt_ip", "10.253.0.42"); err != nil {
		t.Fatalf("PutKey(mgmt_ip) error: %v", err)
	}
	if err := database.PutKey("lan_mode", "nat"); err != nil {
		t.Fatalf("PutKey(lan_mode) error: %v", err)
	}
	if err := database.PutKey("dns_zone", "retro.rcn."); err != nil {
		t.Fatalf("PutKey(dns_zone) error: %v", err)
	}
	if err := database.PutKey("wg0.public_key", "test-wg-pub-nav"); err != nil {
		t.Fatalf("PutKey(wg0.public_key) error: %v", err)
	}
	if err := database.PutKey(NATMappingsSettingKey, `[{"overlay_client_ip":"10.128.0.10","local_lan_ip":"192.168.1.50"}]`); err != nil {
		t.Fatalf("PutKey(nat.mappings_json) error: %v", err)
	}

	handler := NewDashboardHandler(database, os.DirFS(".."))
	handler.SetSyncStatusProvider(stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:     9,
			PeerCount: 1,
			Connected: true,
			Peers: []wireguard.PeerConfig{{
				NodeID:      5,
				AllowedIPs:  []uint32{keytable.IPv4(10, 253, 0, 5), keytable.IPv4(10, 128, 0, 77)},
				RelayRegion: "eu-west",
			}},
		},
	})

	router := mux.NewRouter()
	handler.RegisterPages(router)

	tests := []struct {
		name           string
		path           string
		wantSubstrings []string
	}{
		{
			name: "ip_page",
			path: "/ip",
			wantSubstrings: []string{
				"<title>IP &amp; NAT -- RCN Endpoint</title>",
				"10.128.0.10",
				"192.168.1.50",
				"10.128.0.77",
				"eu-west",
			},
		},
		{
			name: "dns_page",
			path: "/dns",
			wantSubstrings: []string{
				"<title>DNS -- RCN Endpoint</title>",
				"retro.rcn.",
				"10.254.254.253",
				"10.254.254.254",
			},
		},
		{
			name: "settings_page",
			path: "/settings",
			wantSubstrings: []string{
				"<title>Settings -- RCN Endpoint</title>",
				"10.253.0.42",
				"nat",
				"retro.rcn.",
				"test-wg-pub-nav",
				"Connected",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d; body=%q", tt.path, rec.Code, http.StatusOK, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("GET %s Content-Type = %q, want text/html prefix", tt.path, ct)
			}
			body := rec.Body.String()
			for _, want := range tt.wantSubstrings {
				if !strings.Contains(body, want) {
					t.Errorf("GET %s body missing %q", tt.path, want)
				}
			}
		})
	}
}

func TestApiHandler_Settings(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	handler := NewApiHandler(database, nil)

	// Initial GET returns allowlisted keys with empty defaults.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/settings status = %d, want %d", rec.Code, http.StatusOK)
	}
	var initial map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&initial); err != nil {
		t.Fatalf("decode GET /api/v1/settings: %v", err)
	}
	for _, k := range []string{"mgmt_ip", "lan_mode", "dns_zone"} {
		if _, ok := initial[k]; !ok {
			t.Errorf("GET /api/v1/settings missing key %q", k)
		}
	}

	// Valid POST updates allowlisted settings in SQLite.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(`{"mgmt_ip":"10.253.0.15","lan_mode":"nat","dns_zone":"lab.rcn."}`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/settings status = %d, want %d; body=%q", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := database.GetKeyString("mgmt_ip"); got != "10.253.0.15" {
		t.Errorf("SQLite mgmt_ip = %q, want %q", got, "10.253.0.15")
	}
	if got := database.GetKeyString("lan_mode"); got != "nat" {
		t.Errorf("SQLite lan_mode = %q, want %q", got, "nat")
	}
	if got := database.GetKeyString("dns_zone"); got != "lab.rcn." {
		t.Errorf("SQLite dns_zone = %q, want %q", got, "lab.rcn.")
	}

	// Reject unknown keys and invalid values with HTTP 400 without partial writes.
	badPayloads := []struct {
		name string
		body string
	}{
		{name: "unknown_key", body: `{"mgmt_ip":"10.253.0.99","wg0.private_key":"evil"}`},
		{name: "invalid_mgmt_ip", body: `{"mgmt_ip":"not-an-ip"}`},
		{name: "invalid_lan_mode", body: `{"lan_mode":"nat; rm -rf /"}`},
		{name: "invalid_dns_zone", body: `{"dns_zone":"..bad zone"}`},
		{name: "malformed_json", body: `{`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST /api/v1/settings (%s) status = %d, want %d; body=%q", tc.name, rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
	// Verify rejected unknown_key request did not partially overwrite mgmt_ip.
	if got := database.GetKeyString("mgmt_ip"); got != "10.253.0.15" {
		t.Errorf("SQLite mgmt_ip mutated after rejected POST: got %q, want %q", got, "10.253.0.15")
	}

	// Unsupported method returns 405.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/settings", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /api/v1/settings status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestApiHandler_NAT(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	natBackend := nat.NewMemoryBackend()
	handler := NewApiHandler(database, nil)
	handler.SetNATBackend(natBackend)

	// Empty initial GET returns [].
	req := httptest.NewRequest(http.MethodGet, "/api/v1/nat", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("GET /api/v1/nat (empty) = (%d, %q), want (200, \"[]\")", rec.Code, rec.Body.String())
	}

	// Valid POST applies to NATBackend, persists sorted JSON, and returns sorted entries.
	payload := `[{"overlay_client_ip":"10.128.0.20","local_lan_ip":"192.168.1.20"},{"overlay_client_ip":"10.128.0.2","local_lan_ip":"192.168.1.10"}]`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nat", strings.NewReader(payload))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/nat status = %d, want %d; body=%q", rec.Code, http.StatusOK, rec.Body.String())
	}
	var got []NATMappingJSON
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode POST /api/v1/nat: %v", err)
	}
	want := []NATMappingJSON{
		{OverlayClientIP: "10.128.0.2", LocalLANIP: "192.168.1.10"},
		{OverlayClientIP: "10.128.0.20", LocalLANIP: "192.168.1.20"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("POST /api/v1/nat = %+v, want %+v", got, want)
	}
	if natBackend.ApplyCount() != 1 || len(natBackend.Mappings()) != 2 {
		t.Fatalf("natBackend state = (apply=%d, len=%d), want (1, 2)", natBackend.ApplyCount(), len(natBackend.Mappings()))
	}

	// Reject invalid/non-client-subnet/duplicate payloads with HTTP 400.
	badPayloads := []struct {
		name string
		body string
	}{
		{name: "non_client_subnet", body: `[{"overlay_client_ip":"10.253.0.1","local_lan_ip":"192.168.1.10"}]`},
		{name: "invalid_overlay_ip", body: `[{"overlay_client_ip":"bad","local_lan_ip":"192.168.1.10"}]`},
		{name: "invalid_local_ip", body: `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"2001:db8::1"}]`},
		{name: "duplicate_overlay", body: `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.10"},{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.11"}]`},
		{name: "duplicate_local", body: `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.10"},{"overlay_client_ip":"10.128.0.2","local_lan_ip":"192.168.1.10"}]`},
		{name: "unknown_field", body: `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.10","extra":1}]`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/nat", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST /api/v1/nat (%s) status = %d, want %d; body=%q", tc.name, rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
	if natBackend.ApplyCount() != 1 {
		t.Errorf("natBackend.ApplyCount() after rejected POSTs = %d, want 1", natBackend.ApplyCount())
	}

	// Clearing with [] purges NATBackend and persists [].
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nat", strings.NewReader(`[]`))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/nat ([]) status = %d, want %d", rec.Code, http.StatusOK)
	}
	if natBackend.PurgeCount() != 1 || len(natBackend.Mappings()) != 0 {
		t.Errorf("natBackend after clear = (purge=%d, len=%d), want (1, 0)", natBackend.PurgeCount(), len(natBackend.Mappings()))
	}

	// Unsupported method returns 405.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/nat", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /api/v1/nat status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestMetricsHandler(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey(NATMappingsSettingKey, `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.10"},{"overlay_client_ip":"10.128.0.2","local_lan_ip":"192.168.1.11"}]`); err != nil {
		t.Fatalf("PutKey(nat.mappings_json) error: %v", err)
	}

	h := NewMetricsHandler(database, stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:        12,
			PeerCount:    3,
			PSKPeerCount: 2,
			LeaseExpired: false,
			Connected:    true,
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != openMetricsContentType {
		t.Errorf("GET /metrics Content-Type = %q, want %q", ct, openMetricsContentType)
	}
	body := rec.Body.String()
	wantLines := []string{
		"rcn_up 1",
		"rcn_sync_epoch 12",
		"rcn_peer_count 3",
		"rcn_pq_psk_peers 2",
		"rcn_lease_expired 0",
		"rcn_coord_connected 1",
		"rcn_nat_mapping_count 2",
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("GET /metrics missing line %q in:\n%s", want, body)
		}
	}

	// Lease expired state is reflected as 1.
	h.SetSyncStatusProvider(stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:        12,
			PeerCount:    0,
			LeaseExpired: true,
			Connected:    false,
		},
	})
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body = rec.Body.String()
	for _, want := range []string{"rcn_lease_expired 1", "rcn_coord_connected 0", "rcn_peer_count 0"} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("GET /metrics (expired) missing line %q in:\n%s", want, body)
		}
	}

	// POST /metrics returns 405.
	req = httptest.NewRequest(http.MethodPost, "/metrics", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}
