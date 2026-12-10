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
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/probe"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/traversal"
	"retrocomp.network/endpoint/wireguard"
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"

	rcnpb "retrocomp.network/librcn-api"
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

type stubTraversalStatusProvider struct {
	status traversal.Status
}

func (s stubTraversalStatusProvider) Status() traversal.Status {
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

	handler.SetTraversalStatusProvider(stubTraversalStatusProvider{
		status: traversal.Status{
			LastUnderlay:       "203.0.113.10:41820",
			STUNDiscoveries:    4,
			UnderlayUpdates:    2,
			RelayConnected:     true,
			RelayedPacketsSent: 7,
			RelayedPacketsRecv: 5,
			RelayedPeersCount:  1,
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
		STUNUnderlay       string `json:"stun_underlay"`
		RelayConnected     bool   `json:"relay_connected"`
		RelayedPacketsSent uint64 `json:"relayed_packets_sent"`
		RelayedPacketsRecv uint64 `json:"relayed_packets_recv"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&statusResp); err != nil {
		t.Fatalf("decode /api/v1/status: %v", err)
	}
	if statusResp.SyncEpoch != 7 || statusResp.PeerCount != 1 || statusResp.PQPSKPeers != 1 || statusResp.LeaseExpired || statusResp.LeaseExpiresAtUnix != expiresAt.Unix() || !statusResp.CoordConnected {
		t.Errorf("GET /api/v1/status = %+v, want epoch=7 peer_count=1 pq_psk_peers=1 lease_expired=false expires=%d connected=true", statusResp, expiresAt.Unix())
	}
	if statusResp.STUNUnderlay != "203.0.113.10:41820" || !statusResp.RelayConnected || statusResp.RelayedPacketsSent != 7 || statusResp.RelayedPacketsRecv != 5 {
		t.Errorf("GET /api/v1/status traversal = %+v, want underlay=203.0.113.10:41820 relay_connected=true sent=7 recv=5", statusResp)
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
	req.Header.Set("Content-Type", "application/json")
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
		{name: "non_mgmt_subnet_ip", body: `{"mgmt_ip":"192.168.1.5"}`},
		{name: "invalid_lan_mode", body: `{"lan_mode":"nat; rm -rf /"}`},
		{name: "invalid_dns_zone", body: `{"dns_zone":"..bad zone"}`},
		{name: "malformed_json", body: `{`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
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
	req.Header.Set("Content-Type", "application/json")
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
			req.Header.Set("Content-Type", "application/json")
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
	req.Header.Set("Content-Type", "application/json")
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
	h.SetTraversalStatusProvider(stubTraversalStatusProvider{
		status: traversal.Status{
			STUNDiscoveries:    3,
			RelayConnected:     true,
			RelayedPacketsSent: 11,
			RelayedPacketsRecv: 9,
		},
	})
	h.SetPQRegisteredPeersProvider(PQRegisteredPeersFunc(func() int { return 3 }))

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
		"rcn_pq_registered_peers 3",
		"rcn_lease_expired 0",
		"rcn_coord_connected 1",
		"rcn_nat_mapping_count 2",
		"rcn_stun_discoveries 3",
		"rcn_relay_connected 1",
		"rcn_relayed_packets_total 20",
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("GET /metrics missing line %q in:\n%s", want, body)
		}
	}

	// Lease expired state is reflected as 1 and zeroes rcn_pq_registered_peers fail-closed.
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
	for _, want := range []string{"rcn_lease_expired 1", "rcn_coord_connected 0", "rcn_peer_count 0", "rcn_pq_registered_peers 0"} {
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

func TestMetricsHandler_PQRegisteredPeersGatingAndClamping(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		syncProvider   SyncStatusProvider
		pqRegistered   int
		wantPeerCount  string
		wantRegistered string
	}{
		{
			name: "self_revocation_race_zero_peers_forces_zero",
			syncProvider: stubSyncStatusProvider{
				status: syncer.SyncStatus{
					Epoch:        15,
					PeerCount:    0,
					LeaseExpired: false,
					Connected:    true,
				},
			},
			pqRegistered:   3,
			wantPeerCount:  "rcn_peer_count 0",
			wantRegistered: "rcn_pq_registered_peers 0",
		},
		{
			name: "clamps_registered_to_peer_count",
			syncProvider: stubSyncStatusProvider{
				status: syncer.SyncStatus{
					Epoch:        16,
					PeerCount:    2,
					LeaseExpired: false,
					Connected:    true,
				},
			},
			pqRegistered:   5,
			wantPeerCount:  "rcn_peer_count 2",
			wantRegistered: "rcn_pq_registered_peers 2",
		},
		{
			name: "clamps_negative_to_zero",
			syncProvider: stubSyncStatusProvider{
				status: syncer.SyncStatus{
					Epoch:        17,
					PeerCount:    2,
					LeaseExpired: false,
					Connected:    true,
				},
			},
			pqRegistered:   -4,
			wantPeerCount:  "rcn_peer_count 2",
			wantRegistered: "rcn_pq_registered_peers 0",
		},
		{
			name: "within_bounds_unchanged",
			syncProvider: stubSyncStatusProvider{
				status: syncer.SyncStatus{
					Epoch:        18,
					PeerCount:    4,
					LeaseExpired: false,
					Connected:    true,
				},
			},
			pqRegistered:   2,
			wantPeerCount:  "rcn_peer_count 4",
			wantRegistered: "rcn_pq_registered_peers 2",
		},
		{
			name:           "nil_sync_provider_negative_clamped_to_zero",
			syncProvider:   nil,
			pqRegistered:   -1,
			wantPeerCount:  "rcn_peer_count 0",
			wantRegistered: "rcn_pq_registered_peers 0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			database := openControllerTestDB(t)
			h := NewMetricsHandler(database, tc.syncProvider)
			h.SetPQRegisteredPeersProvider(PQRegisteredPeersFunc(func() int {
				return tc.pqRegistered
			}))

			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /metrics status = %d, want %d", rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			for _, want := range []string{tc.wantPeerCount, tc.wantRegistered} {
				if !strings.Contains(body, want+"\n") {
					t.Errorf("GET /metrics missing %q in:\n%s", want, body)
				}
			}
		})
	}
}

func TestApiHandler_DNS(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	zone := rcndns.NewZoneStore()
	h := NewApiHandler(database, nil)
	h.SetDNSZone(zone, "bob.user.i.retrocomp.network.")

	// 1. Initial GET returns empty JSON array.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dns", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/dns status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Fatalf("GET /api/v1/dns = %q, want %q", got, "[]")
	}

	// 2. Reject invalid labels and non-client IPs with HTTP 400.
	badPayloads := []struct {
		name string
		body string
	}{
		{name: "null_payload", body: `null`},
		{name: "empty_host", body: `[{"host":"","address":"10.128.0.2"}]`},
		{name: "leading_hyphen", body: `[{"host":"-bad","address":"10.128.0.2"}]`},
		{name: "trailing_hyphen", body: `[{"host":"bad-","address":"10.128.0.2"}]`},
		{name: "dot_in_host", body: `[{"host":"a.b","address":"10.128.0.2"}]`},
		{name: "uppercase_host", body: `[{"host":"Apple2","address":"10.128.0.2"}]`},
		{name: "too_long_host", body: `[{"host":"` + strings.Repeat("a", 64) + `","address":"10.128.0.2"}]`},
		{name: "non_client_mgmt_ip", body: `[{"host":"bbs","address":"10.253.0.2"}]`},
		{name: "non_client_service_ip", body: `[{"host":"bbs","address":"10.254.254.254"}]`},
		{name: "ipv6_address", body: `[{"host":"bbs","address":"::1"}]`},
		{name: "duplicate_entry", body: `[{"host":"bbs","address":"10.128.0.2"},{"host":"bbs","address":"10.128.0.2"}]`},
		{name: "unknown_field", body: `[{"host":"bbs","address":"10.128.0.2","extra":1}]`},
	}
	for _, tt := range badPayloads {
		t.Run("reject_"+tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/dns", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST /api/v1/dns (%s) status = %d, want %d; body=%q", tt.name, rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}

	// 3. POST valid records updates SQLite and live ZoneStore atomically.
	payload := `[{"host":"crystaldragon","address":"10.128.0.2"},{"host":"apple-2","address":"10.128.0.10"}]`
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dns", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/dns status = %d, want %d; body=%q", rec.Code, http.StatusOK, rec.Body.String())
	}

	var got []DNSRecord
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode POST /api/v1/dns: %v", err)
	}
	want := []DNSRecord{
		{Host: "apple-2", Address: "10.128.0.10"},
		{Host: "crystaldragon", Address: "10.128.0.2"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("POST /api/v1/dns = %+v, want %+v", got, want)
	}

	recs, found := zone.Lookup("crystaldragon.bob.user.i.retrocomp.network.", rcndns.TypeA)
	if !found || len(recs) != 1 {
		t.Fatalf("zone.Lookup(crystaldragon) = (%+v, %v), want 1 record", recs, found)
	}
	if ip := binary.BigEndian.Uint32(recs[0].RData); ip != keytable.IPv4(10, 128, 0, 2) {
		t.Errorf("zone crystaldragon IP = %s, want 10.128.0.2", keytable.FormatIPv4(ip))
	}

	// 4. Replacing with empty array clears both SQLite and live ZoneStore.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dns", strings.NewReader(`[]`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/dns ([]) status = %d, want %d", rec.Code, http.StatusOK)
	}
	if _, found := zone.Lookup("crystaldragon.bob.user.i.retrocomp.network.", rcndns.TypeA); found {
		t.Error("crystaldragon still in live ZoneStore after clearing /api/v1/dns")
	}

	// 5. Unsupported HTTP method returns 405.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/dns", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /api/v1/dns status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

type stubIPAllocationClient struct {
	resp *rcnpb.AllocationResponse
	err  error
}

func (s stubIPAllocationClient) Request(_ context.Context, _ *rcnpb.Nothing, _ ...grpc.CallOption) (*rcnpb.AllocationResponse, error) {
	return s.resp, s.err
}

func (s stubIPAllocationClient) Release(_ context.Context, _ *rcnpb.ReleaseRequest, _ ...grpc.CallOption) (*rcnpb.Nothing, error) {
	return &rcnpb.Nothing{}, nil
}

func (s stubIPAllocationClient) GetAll(_ context.Context, _ *rcnpb.Nothing, _ ...grpc.CallOption) (grpc.ServerStreamingClient[rcnpb.AllocationResponse], error) {
	return nil, errors.New("not implemented")
}

func postFormRequest(router *mux.Router, path string, values url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestDashboardHandler_FullPagesHTMXAndBS5(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey("wg0.public_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
		t.Fatalf("PutKey(wg0.public_key) error: %v", err)
	}
	if err := database.PutKey(wireguard.MLKEMFingerprintSettingKey, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="); err != nil {
		t.Fatalf("PutKey(mlkem_fp) error: %v", err)
	}

	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetIPAllocationClient(stubIPAllocationClient{
		resp: &rcnpb.AllocationResponse{
			Allocation:     &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 128, 0, 42)},
			TimeToLiveDays: 30,
		},
	})
	router := mux.NewRouter()
	dh.RegisterPages(router)

	tests := []struct {
		name           string
		path           string
		wantSubstrings []string
	}{
		{
			name: "dashboard_first_run",
			path: "/",
			wantSubstrings: []string{
				`/static/js/htmx.min.js`,
				`/static/js/bootstrap.bundle.min.js`,
				`/static/css/font-awesome.min.css`,
				`/static/images/favicon.ico`,
				`data-bs-toggle="collapse"`,
				`data-bs-target="#navbarSupportedContent"`,
				`me-auto`,
				`hx-post="/ui/settings"`,
				`hx-target="#quick-activate-feedback"`,
				`hx-get="/ui/partials/status"`,
				`hx-get="/ui/partials/peers"`,
				`rcnCopy(`,
			},
		},
		{
			name: "ip_page",
			path: "/ip",
			wantSubstrings: []string{
				`/static/js/htmx.min.js`,
				`hx-post="/ui/nat/add"`,
				`hx-target="#nat-panel"`,
				`hx-post="/ui/ip/request"`,
				`hx-target="#alloc-feedback"`,
				`Request New Client IP`,
			},
		},
		{
			name: "dns_page",
			path: "/dns",
			wantSubstrings: []string{
				`/static/js/htmx.min.js`,
				`hx-post="/ui/dns/add"`,
				`hx-target="#dns-panel"`,
				`ndots:2`,
				`10.254.254.253`,
				`10.254.254.254`,
			},
		},
		{
			name: "settings_page",
			path: "/settings",
			wantSubstrings: []string{
				`/static/js/htmx.min.js`,
				`hx-post="/ui/settings"`,
				`hx-target="#settings-feedback"`,
				`name="mgmt_ip"`,
				`name="lan_mode"`,
				`name="dns_zone"`,
				`Schema Version`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d", tt.path, rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			if strings.Contains(body, "popper.min.js") {
				t.Errorf("GET %s should not load redundant popper.min.js", tt.path)
			}
			for _, want := range tt.wantSubstrings {
				if !strings.Contains(body, want) {
					t.Errorf("GET %s missing %q", tt.path, want)
				}
			}
		})
	}
}

func TestDashboardHandler_HTMXPartials(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	if err := database.PutKey(NATMappingsSettingKey, `[{"overlay_client_ip":"10.128.0.10","local_lan_ip":"192.168.1.35"}]`); err != nil {
		t.Fatalf("PutKey(nat) error: %v", err)
	}
	if err := database.PutKey(DNSRecordsSettingKey, `[{"host":"crystaldragon","address":"10.128.0.10"}]`); err != nil {
		t.Fatalf("PutKey(dns) error: %v", err)
	}
	if err := database.PutKey("dns_zone", "alice.user.i.retrocomp.network."); err != nil {
		t.Fatalf("PutKey(dns_zone) error: %v", err)
	}

	var peerKey, psk [32]byte
	peerKey[0] = 0x55
	peerKey[31] = 0xAA
	psk[0] = 0x77
	peerKeyB64 := base64.StdEncoding.EncodeToString(peerKey[:])

	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetSyncStatusProvider(stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:        14,
			PeerCount:    1,
			PSKPeerCount: 1,
			ExpiresAt:    time.Unix(1_700_003_600, 0).UTC(),
			LeaseExpired: false,
			Connected:    true,
			Peers: []wireguard.PeerConfig{{
				NodeID:       9,
				PublicKey:    peerKey,
				PresharedKey: psk,
				AllowedIPs:   []uint32{keytable.IPv4(10, 253, 0, 9), keytable.IPv4(10, 128, 0, 99)},
				Endpoints:    []string{"203.0.113.9:51820"},
				RelayRegion:  "us-west",
			}},
		},
	})
	dh.SetTraversalStatusProvider(stubTraversalStatusProvider{
		status: traversal.Status{
			LastUnderlay:       "198.51.100.7:51820",
			RelayConnected:     true,
			RelayedPacketsSent: 12,
			RelayedPacketsRecv: 8,
		},
	})

	router := mux.NewRouter()
	dh.RegisterPages(router)

	tests := []struct {
		name           string
		path           string
		wantSubstrings []string
	}{
		{
			name: "status_partial_valid",
			path: "/ui/partials/status",
			wantSubstrings: []string{
				"Connected",
				"<code>14</code>",
				"Valid",
				"PQ-PSK: 1",
				"198.51.100.7:51820",
				"<code>12</code>",
				"<code>8</code>",
			},
		},
		{
			name: "peers_partial",
			path: "/ui/partials/peers",
			wantSubstrings: []string{
				"<code>9</code>",
				`title="` + peerKeyB64 + `"`,
				truncatePublicKey(peerKeyB64),
				"10.253.0.9",
				"10.128.0.99",
				"203.0.113.9:51820",
				"Active",
				"us-west",
			},
		},
		{
			name: "nat_partial",
			path: "/ui/partials/nat",
			wantSubstrings: []string{
				"10.128.0.10",
				"192.168.1.35",
				`hx-post="/ui/nat/add"`,
				`hx-post="/ui/nat/delete"`,
			},
		},
		{
			name: "dns_partial",
			path: "/ui/partials/dns",
			wantSubstrings: []string{
				"crystaldragon",
				"crystaldragon.alice.user.i.retrocomp.network.",
				"10.128.0.10",
				`hx-post="/ui/dns/add"`,
				`hx-post="/ui/dns/delete"`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d", tt.path, rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			for _, want := range tt.wantSubstrings {
				if !strings.Contains(body, want) {
					t.Errorf("GET %s missing %q; body=%q", tt.path, want, body)
				}
			}
		})
	}

	// Verify expired lease renders red warning badge in status and peers partials.
	dh.SetSyncStatusProvider(stubSyncStatusProvider{
		status: syncer.SyncStatus{
			Epoch:        14,
			PeerCount:    0,
			LeaseExpired: true,
			Connected:    false,
		},
	})
	for _, path := range []string{"/ui/partials/status", "/ui/partials/peers"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (expired) status = %d, want %d", path, rec.Code, http.StatusOK)
		}
		if !strings.Contains(rec.Body.String(), "Lease Expired — Peers Purged") {
			t.Errorf("GET %s (expired) missing lease expired warning", path)
		}
	}
}

func TestDashboardHandler_HTMXNATMutations(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	natBackend := nat.NewMemoryBackend()
	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetNATBackend(natBackend)

	router := mux.NewRouter()
	dh.RegisterPages(router)

	// Valid add applies to NATBackend and persists to SQLite.
	rec := postFormRequest(router, "/ui/nat/add", url.Values{
		"overlay_client_ip": {"10.128.0.15"},
		"local_lan_ip":      {"192.168.1.35"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /ui/nat/add status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	for _, want := range []string{"alert-success", "10.128.0.15", "192.168.1.35"} {
		if !strings.Contains(body, want) {
			t.Errorf("POST /ui/nat/add missing %q; body=%q", want, body)
		}
	}
	if natBackend.ApplyCount() != 1 || len(natBackend.Mappings()) != 1 {
		t.Fatalf("natBackend = (apply=%d, len=%d), want (1, 1)", natBackend.ApplyCount(), len(natBackend.Mappings()))
	}

	// Invalid NAT submissions return alert-danger and HTML-escape XSS payloads.
	badCases := []struct {
		name    string
		overlay string
		local   string
	}{
		{name: "non_client_subnet", overlay: "10.253.0.1", local: "192.168.1.36"},
		{name: "duplicate_overlay", overlay: "10.128.0.15", local: "192.168.1.37"},
		{name: "xss_payload", overlay: `<script>alert(1)</script>`, local: "192.168.1.38"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postFormRequest(router, "/ui/nat/add", url.Values{
				"overlay_client_ip": {tc.overlay},
				"local_lan_ip":      {tc.local},
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /ui/nat/add (%s) status = %d, want %d", tc.name, rec.Code, http.StatusOK)
			}
			got := rec.Body.String()
			if !strings.Contains(got, "alert-danger") {
				t.Errorf("POST /ui/nat/add (%s) missing alert-danger; body=%q", tc.name, got)
			}
			if strings.Contains(got, "<script>alert(1)</script>") {
				t.Errorf("POST /ui/nat/add (%s) rendered unescaped script tag", tc.name)
			}
		})
	}
	if natBackend.ApplyCount() != 1 {
		t.Errorf("natBackend.ApplyCount() after invalid adds = %d, want 1", natBackend.ApplyCount())
	}

	// Deleting nonexistent entry returns alert-danger.
	rec = postFormRequest(router, "/ui/nat/delete", url.Values{"overlay_client_ip": {"10.128.9.9"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") {
		t.Errorf("POST /ui/nat/delete (missing) = (%d, %q), want alert-danger", rec.Code, rec.Body.String())
	}

	// Valid delete purges NATBackend and persists empty list.
	rec = postFormRequest(router, "/ui/nat/delete", url.Values{"overlay_client_ip": {"10.128.0.15"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-success") {
		t.Fatalf("POST /ui/nat/delete = (%d, %q), want alert-success", rec.Code, rec.Body.String())
	}
	if natBackend.PurgeCount() != 1 || len(natBackend.Mappings()) != 0 {
		t.Errorf("natBackend after delete = (purge=%d, len=%d), want (1, 0)", natBackend.PurgeCount(), len(natBackend.Mappings()))
	}

	// GET on POST-only routes returns 405.
	for _, path := range []string{"/ui/nat/add", "/ui/nat/delete"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s status = %d, want %d", path, rec.Code, http.StatusMethodNotAllowed)
		}
	}
}

func TestDashboardHandler_HTMXDNSMutations(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	zone := rcndns.NewZoneStore()
	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetDNSZone(zone, "bob.user.i.retrocomp.network.")

	router := mux.NewRouter()
	dh.RegisterPages(router)

	// Valid add persists to SQLite and updates live ZoneStore.
	rec := postFormRequest(router, "/ui/dns/add", url.Values{
		"host":    {"crystaldragon"},
		"address": {"10.128.0.22"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /ui/dns/add status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	for _, want := range []string{"alert-success", "crystaldragon", "10.128.0.22"} {
		if !strings.Contains(body, want) {
			t.Errorf("POST /ui/dns/add missing %q; body=%q", want, body)
		}
	}
	recs, found := zone.Lookup("crystaldragon.bob.user.i.retrocomp.network.", rcndns.TypeA)
	if !found || len(recs) != 1 || binary.BigEndian.Uint32(recs[0].RData) != keytable.IPv4(10, 128, 0, 22) {
		t.Fatalf("zone.Lookup(crystaldragon) = (%+v, %v), want 10.128.0.22", recs, found)
	}

	// Invalid host, non-client IP, duplicate, and XSS payload all return alert-danger with escaping.
	badCases := []struct {
		name    string
		host    string
		address string
	}{
		{name: "invalid_host", host: "-bad", address: "10.128.0.23"},
		{name: "non_client_ip", host: "apple2", address: "10.253.0.2"},
		{name: "duplicate", host: "crystaldragon", address: "10.128.0.22"},
		{name: "xss_host", host: `<script>alert(1)</script>`, address: "10.128.0.24"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := postFormRequest(router, "/ui/dns/add", url.Values{
				"host":    {tc.host},
				"address": {tc.address},
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /ui/dns/add (%s) status = %d, want %d", tc.name, rec.Code, http.StatusOK)
			}
			got := rec.Body.String()
			if !strings.Contains(got, "alert-danger") {
				t.Errorf("POST /ui/dns/add (%s) missing alert-danger; body=%q", tc.name, got)
			}
			if strings.Contains(got, "<script>alert(1)</script>") {
				t.Errorf("POST /ui/dns/add (%s) rendered unescaped script tag", tc.name)
			}
		})
	}

	// Delete nonexistent record returns alert-danger.
	rec = postFormRequest(router, "/ui/dns/delete", url.Values{"host": {"nonexistent"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") {
		t.Errorf("POST /ui/dns/delete (missing) = (%d, %q), want alert-danger", rec.Code, rec.Body.String())
	}

	// Valid delete removes from SQLite and live ZoneStore.
	rec = postFormRequest(router, "/ui/dns/delete", url.Values{"host": {"crystaldragon"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-success") {
		t.Fatalf("POST /ui/dns/delete = (%d, %q), want alert-success", rec.Code, rec.Body.String())
	}
	if _, found := zone.Lookup("crystaldragon.bob.user.i.retrocomp.network.", rcndns.TypeA); found {
		t.Error("crystaldragon still present in live ZoneStore after /ui/dns/delete")
	}

	// GET on POST-only routes returns 405.
	for _, path := range []string{"/ui/dns/add", "/ui/dns/delete"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s status = %d, want %d", path, rec.Code, http.StatusMethodNotAllowed)
		}
	}
}

func TestDashboardHandler_HTMXSettingsAndIPRequest(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	dh := NewDashboardHandler(database, os.DirFS(".."))
	router := mux.NewRouter()
	dh.RegisterPages(router)

	// Valid full settings POST persists all fields.
	rec := postFormRequest(router, "/ui/settings", url.Values{
		"mgmt_ip":  {"10.253.0.77"},
		"lan_mode": {"static"},
		"dns_zone": {"alice.user.i.retrocomp.network."},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-success") {
		t.Fatalf("POST /ui/settings = (%d, %q), want alert-success", rec.Code, rec.Body.String())
	}
	if got := database.GetKeyString("mgmt_ip"); got != "10.253.0.77" {
		t.Errorf("mgmt_ip = %q, want 10.253.0.77", got)
	}
	if got := database.GetKeyString("lan_mode"); got != "static" {
		t.Errorf("lan_mode = %q, want static", got)
	}
	if got := database.GetKeyString("dns_zone"); got != "alice.user.i.retrocomp.network." {
		t.Errorf("dns_zone = %q, want alice.user.i.retrocomp.network.", got)
	}

	// Quick activation form submitting only mgmt_ip preserves existing lan_mode and dns_zone.
	rec = postFormRequest(router, "/ui/settings", url.Values{
		"mgmt_ip": {"10.253.1.5"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-success") {
		t.Fatalf("POST /ui/settings (quick activate) = (%d, %q), want alert-success", rec.Code, rec.Body.String())
	}
	if got := database.GetKeyString("lan_mode"); got != "static" {
		t.Errorf("lan_mode overwritten by partial form: got %q, want static", got)
	}

	// Reject non-10.253.0.0/16 mgmt_ip, invalid dns_zone, XSS payload, and empty submission.
	badSettings := []struct {
		name   string
		values url.Values
	}{
		{name: "non_mgmt_subnet", values: url.Values{"mgmt_ip": {"10.128.0.5"}}},
		{name: "invalid_mgmt_ip", values: url.Values{"mgmt_ip": {"not-an-ip"}}},
		{name: "xss_dns_zone", values: url.Values{"dns_zone": {`<script>alert(1)</script>`}}},
		{name: "invalid_lan_mode", values: url.Values{"lan_mode": {"dhcp; evil"}}},
		{name: "no_fields", values: url.Values{}},
	}
	for _, tc := range badSettings {
		t.Run("settings_"+tc.name, func(t *testing.T) {
			rec := postFormRequest(router, "/ui/settings", tc.values)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /ui/settings (%s) status = %d, want %d", tc.name, rec.Code, http.StatusOK)
			}
			got := rec.Body.String()
			if !strings.Contains(got, "alert-danger") {
				t.Errorf("POST /ui/settings (%s) missing alert-danger; body=%q", tc.name, got)
			}
			if strings.Contains(got, "<script>alert(1)</script>") {
				t.Errorf("POST /ui/settings (%s) rendered unescaped script tag", tc.name)
			}
		})
	}

	// /ui/ip/request while disconnected returns alert-danger.
	rec = postFormRequest(router, "/ui/ip/request", url.Values{})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") {
		t.Errorf("POST /ui/ip/request (disconnected) = (%d, %q), want alert-danger", rec.Code, rec.Body.String())
	}

	// /ui/ip/request when RPC fails returns alert-danger.
	dh.SetIPAllocationClient(stubIPAllocationClient{err: errors.New("quota exceeded")})
	rec = postFormRequest(router, "/ui/ip/request", url.Values{})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") || !strings.Contains(rec.Body.String(), "quota exceeded") {
		t.Errorf("POST /ui/ip/request (error) = (%d, %q), want alert-danger with error text", rec.Code, rec.Body.String())
	}

	// /ui/ip/request when RPC succeeds returns alert-success with allocated IP and TTL.
	dh.SetIPAllocationClient(stubIPAllocationClient{
		resp: &rcnpb.AllocationResponse{
			Allocation:     &rcnpb.Ipv4Address{Address: keytable.IPv4(10, 128, 0, 88)},
			TimeToLiveDays: 90,
		},
	})
	rec = postFormRequest(router, "/ui/ip/request", url.Values{})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /ui/ip/request (ok) status = %d, want %d", rec.Code, http.StatusOK)
	}
	got := rec.Body.String()
	for _, want := range []string{"alert-success", "10.128.0.88", "90 days"} {
		if !strings.Contains(got, want) {
			t.Errorf("POST /ui/ip/request (ok) missing %q; body=%q", want, got)
		}
	}

	// GET on POST-only routes returns 405.
	for _, path := range []string{"/ui/settings", "/ui/ip/request"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s status = %d, want %d", path, rec.Code, http.StatusMethodNotAllowed)
		}
	}
}

type stubAllocationStatsProvider struct {
	stats []probe.AllocationStats
}

func (s stubAllocationStatsProvider) Snapshot() []probe.AllocationStats {
	return s.stats
}

func TestMetricsHandler_AllocationStats(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	h := NewMetricsHandler(database, nil)
	h.SetAllocationStatsProvider(stubAllocationStatsProvider{
		stats: []probe.AllocationStats{
			{
				OverlayIP:  keytable.IPv4(10, 128, 0, 5),
				LocalLANIP: "192.168.1.5",
				PingsOK:    7,
				PingsTotal: 10,
				RxPackets:  420,
			},
			{
				OverlayIP:  keytable.IPv4(10, 128, 0, 9),
				LocalLANIP: "192.168.1.9",
				PingsOK:    0,
				PingsTotal: 3,
				RxPackets:  0,
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	wantLines := []string{
		"rcn_pq_registered_peers 0",
		`rcn_allocation_pings_ok{ip="10.128.0.5"} 7`,
		`rcn_allocation_pings_ok{ip="10.128.0.9"} 0`,
		`rcn_allocation_pings_total{ip="10.128.0.5"} 10`,
		`rcn_allocation_pings_total{ip="10.128.0.9"} 3`,
		`rcn_allocation_rx_packets{ip="10.128.0.5"} 420`,
		`rcn_allocation_rx_packets{ip="10.128.0.9"} 0`,
	}
	for _, want := range wantLines {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("GET /metrics missing line %q in:\n%s", want, body)
		}
	}
}

func TestSettingsChangedHooks(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)

	var (
		apiCalls                   int
		apiMgmt, apiLAN, apiDNS    string
		dashCalls                  int
		dashMgmt, dashLAN, dashDNS string
	)

	apiHandler := NewApiHandler(database, nil)
	apiHandler.SetOnSettingsChanged(func(mgmtIP, lanMode, dnsZone string) {
		apiCalls++
		apiMgmt, apiLAN, apiDNS = mgmtIP, lanMode, dnsZone
	})

	// Invalid API POST must NOT invoke hook.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(`{"mgmt_ip":"192.168.1.1"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || apiCalls != 0 {
		t.Fatalf("invalid API settings POST = (code=%d, calls=%d), want (400, 0)", rec.Code, apiCalls)
	}

	// Valid API POST invokes hook with persisted settings.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(`{"mgmt_ip":"10.253.0.12","lan_mode":"nat","dns_zone":"alice.user.i.retrocomp.network."}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid API settings POST status = %d, want 200", rec.Code)
	}
	if apiCalls != 1 || apiMgmt != "10.253.0.12" || apiLAN != "nat" || apiDNS != "alice.user.i.retrocomp.network." {
		t.Errorf("API OnSettingsChanged = (calls=%d, mgmt=%q, lan=%q, dns=%q), want (1, 10.253.0.12, nat, alice.user.i.retrocomp.network.)", apiCalls, apiMgmt, apiLAN, apiDNS)
	}

	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetOnSettingsChanged(func(mgmtIP, lanMode, dnsZone string) {
		dashCalls++
		dashMgmt, dashLAN, dashDNS = mgmtIP, lanMode, dnsZone
	})
	router := mux.NewRouter()
	dh.RegisterPages(router)

	// Invalid UI POST must NOT invoke hook.
	rec = postFormRequest(router, "/ui/settings", url.Values{"mgmt_ip": {"10.128.0.1"}})
	if rec.Code != http.StatusOK || dashCalls != 0 {
		t.Fatalf("invalid UI settings POST = (code=%d, calls=%d), want (200, 0)", rec.Code, dashCalls)
	}

	// Valid UI POST invokes hook with updated persisted values.
	rec = postFormRequest(router, "/ui/settings", url.Values{
		"mgmt_ip":  {"10.253.0.13"},
		"lan_mode": {"static"},
		"dns_zone": {"carol.user.i.retrocomp.network."},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-success") {
		t.Fatalf("valid UI settings POST = (code=%d, body=%q), want 200 alert-success", rec.Code, rec.Body.String())
	}
	if dashCalls != 1 || dashMgmt != "10.253.0.13" || dashLAN != "static" || dashDNS != "carol.user.i.retrocomp.network." {
		t.Errorf("UI OnSettingsChanged = (calls=%d, mgmt=%q, lan=%q, dns=%q), want (1, 10.253.0.13, static, carol.user.i.retrocomp.network.)", dashCalls, dashMgmt, dashLAN, dashDNS)
	}
}

func TestLoadNATMappingsAndDNSRecords_ClosedDBReturnsError(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "closed.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(%q) unexpected error: %v", dbPath, err)
	}
	if err := database.PutKey(NATMappingsSettingKey, `[{"overlay_client_ip":"10.128.0.1","local_lan_ip":"192.168.1.10"}]`); err != nil {
		t.Fatalf("PutKey(%s) error: %v", NATMappingsSettingKey, err)
	}
	if err := database.PutKey(DNSRecordsSettingKey, `[{"host":"bbs","address":"10.128.0.1"}]`); err != nil {
		t.Fatalf("PutKey(%s) error: %v", DNSRecordsSettingKey, err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error: %v", err)
	}

	if mappings, err := LoadNATMappings(database); err == nil || mappings != nil {
		t.Fatalf("LoadNATMappings(closed DB) = (%+v, %v), want (nil, non-nil error)", mappings, err)
	}
	if records, err := LoadDNSRecords(database); err == nil || records != nil {
		t.Fatalf("LoadDNSRecords(closed DB) = (%+v, %v), want (nil, non-nil error)", records, err)
	}
}

func TestApiHandler_ContentTypeAndResourceCaps(t *testing.T) {
	t.Parallel()

	database := openControllerTestDB(t)
	natBackend := nat.NewMemoryBackend()
	apiHandler := NewApiHandler(database, nil)
	apiHandler.SetNATBackend(natBackend)

	// Reject non-JSON Content-Type with 415 Unsupported Media Type.
	for _, tc := range []struct {
		path string
		ct   string
		body string
	}{
		{path: "/api/v1/settings", ct: "text/plain", body: `{"lan_mode":"nat"}`},
		{path: "/api/v1/nat", ct: "application/x-www-form-urlencoded", body: `[]`},
		{path: "/api/v1/dns", ct: "", body: `[]`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		if tc.ct != "" {
			req.Header.Set("Content-Type", tc.ct)
		}
		rec := httptest.NewRecorder()
		apiHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("POST %s (Content-Type=%q) status = %d, want %d", tc.path, tc.ct, rec.Code, http.StatusUnsupportedMediaType)
		}
	}

	// Enforce MaxNATMappings across /api/v1/nat and /ui/nat/add.
	tooManyNAT := make([]NATMappingJSON, MaxNATMappings+1)
	for i := range tooManyNAT {
		tooManyNAT[i] = NATMappingJSON{
			OverlayClientIP: fmt.Sprintf("10.128.%d.%d", (i+1)/250, ((i+1)%250)+1),
			LocalLANIP:      fmt.Sprintf("192.168.%d.%d", (i+1)/250, ((i+1)%250)+1),
		}
	}
	rawTooManyNAT, err := json.Marshal(tooManyNAT)
	if err != nil {
		t.Fatalf("marshal tooManyNAT: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nat", strings.NewReader(string(rawTooManyNAT)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/nat (%d entries) status = %d, want 400", len(tooManyNAT), rec.Code)
	}

	// Populate exactly MaxNATMappings, then verify /ui/nat/add rejects the next one.
	maxNATRaw, err := json.Marshal(tooManyNAT[:MaxNATMappings])
	if err != nil {
		t.Fatalf("marshal maxNAT: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/nat", strings.NewReader(string(maxNATRaw)))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/nat (%d entries) status = %d, want 200; body=%q", MaxNATMappings, rec.Code, rec.Body.String())
	}

	dh := NewDashboardHandler(database, os.DirFS(".."))
	dh.SetNATBackend(natBackend)
	uiRouter := mux.NewRouter()
	dh.RegisterPages(uiRouter)

	rec = postFormRequest(uiRouter, "/ui/nat/add", url.Values{
		"overlay_client_ip": {"10.128.99.99"},
		"local_lan_ip":      {"192.168.99.99"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") {
		t.Errorf("POST /ui/nat/add over MaxNATMappings = (%d, %q), want alert-danger", rec.Code, rec.Body.String())
	}

	// Enforce MaxDNSRecords across /api/v1/dns and /ui/dns/add.
	tooManyDNS := make([]DNSRecord, MaxDNSRecords+1)
	for i := range tooManyDNS {
		tooManyDNS[i] = DNSRecord{
			Host:    fmt.Sprintf("host-%d", i),
			Address: fmt.Sprintf("10.128.%d.%d", (i+1)/250, ((i+1)%250)+1),
		}
	}
	rawTooManyDNS, err := json.Marshal(tooManyDNS)
	if err != nil {
		t.Fatalf("marshal tooManyDNS: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dns", strings.NewReader(string(rawTooManyDNS)))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/dns (%d entries) status = %d, want 400", len(tooManyDNS), rec.Code)
	}

	maxDNSRaw, err := json.Marshal(tooManyDNS[:MaxDNSRecords])
	if err != nil {
		t.Fatalf("marshal maxDNS: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/dns", strings.NewReader(string(maxDNSRaw)))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	apiHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/dns (%d entries) status = %d, want 200; body=%q", MaxDNSRecords, rec.Code, rec.Body.String())
	}

	rec = postFormRequest(uiRouter, "/ui/dns/add", url.Values{
		"host":    {"overflow-host"},
		"address": {"10.128.99.99"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "alert-danger") {
		t.Errorf("POST /ui/dns/add over MaxDNSRecords = (%d, %q), want alert-danger", rec.Code, rec.Body.String())
	}

	// Missing HX-Request and Sec-Fetch-Site on /ui/nat/add returns 403.
	noHXReq := httptest.NewRequest(http.MethodPost, "/ui/nat/add", strings.NewReader("overlay_client_ip=10.128.0.1&local_lan_ip=192.168.1.1"))
	noHXReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noHXRec := httptest.NewRecorder()
	uiRouter.ServeHTTP(noHXRec, noHXReq)
	if noHXRec.Code != http.StatusForbidden {
		t.Errorf("POST /ui/nat/add without HX-Request status = %d, want 403", noHXRec.Code)
	}
}
