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

// Package controllers implements the HTTP dashboard, web pages, JSON API, and
// OpenMetrics handlers for the RCN endpoint web interface.
package controllers

import (
	"bytes"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/mux"

	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	"retrocomp.network/pkg/keytable"
)

const (
	defaultDashboardTitle = "Retrocomp Network Endpoint"
	ipPageTitle           = "IP & NAT"
	dnsPageTitle          = "DNS"
	settingsPageTitle     = "Settings"
)

// DashboardHandler renders the HTML status dashboard and navigation pages
// (`/`, `/ip`, `/dns`, `/settings`).
type DashboardHandler struct {
	t  *template.Template
	db *db.Database

	mu           sync.RWMutex
	syncProvider SyncStatusProvider
}

// SetSyncStatusProvider attaches an optional SyncStatusProvider used to display
// live peer allocations and coordination sync state on web pages.
func (dh *DashboardHandler) SetSyncStatusProvider(p SyncStatusProvider) {
	dh.mu.Lock()
	dh.syncProvider = p
	dh.mu.Unlock()
}

func (dh *DashboardHandler) syncStatusProvider() SyncStatusProvider {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.syncProvider
}

func (dh *DashboardHandler) render(w http.ResponseWriter, tmplName string, data any) {
	var buf bytes.Buffer
	if err := dh.t.ExecuteTemplate(&buf, tmplName, data); err != nil {
		log.Printf("Failed to render %s template: %v", tmplName, err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := buf.WriteTo(w); err != nil {
		log.Printf("Failed to write %s response: %v", tmplName, err)
	}
}

// RegisterPages registers `/`, `/ip`, `/dns`, and `/settings` on r.
func (dh *DashboardHandler) RegisterPages(r *mux.Router) {
	r.Handle("/", dh)
	r.HandleFunc("/ip", dh.ServeIP)
	r.HandleFunc("/dns", dh.ServeDNS)
	r.HandleFunc("/settings", dh.ServeSettings)
}

// ServeHTTP renders the root status dashboard template with current endpoint state.
func (dh *DashboardHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title            string
		ActiveNav        string
		FirstRun         bool
		PublicKey        string
		MLKEMFingerprint string
	}

	data := templateData{
		Title:            defaultDashboardTitle,
		ActiveNav:        "status",
		FirstRun:         dh.db.GetKeyBool("first_run"),
		PublicKey:        dh.db.GetKeyString("wg0.public_key"),
		MLKEMFingerprint: dh.db.GetKeyString(wireguard.MLKEMFingerprintSettingKey),
	}
	dh.render(w, "dashboard", data)
}

// ServeIP renders the `/ip` page showing configured 1:1 NAT mappings and active
// peer client IP allocations.
func (dh *DashboardHandler) ServeIP(w http.ResponseWriter, r *http.Request) {
	type peerClientRow struct {
		NodeID      uint64
		IP          string
		RelayRegion string
	}
	type templateData struct {
		Title         string
		ActiveNav     string
		NATMappings   []NATMappingJSON
		PeerClientIPs []peerClientRow
	}

	mappings, err := LoadNATMappings(dh.db)
	if err != nil {
		log.Printf("Failed to load NAT mappings for /ip page: %v", err)
	}

	var peerClients []peerClientRow
	if p := dh.syncStatusProvider(); p != nil {
		st := p.Status()
		for _, peer := range st.Peers {
			for _, ip := range peer.AllowedIPs {
				if !keytable.IsClientIP(ip) {
					continue
				}
				peerClients = append(peerClients, peerClientRow{
					NodeID:      peer.NodeID,
					IP:          keytable.FormatIPv4(ip),
					RelayRegion: peer.RelayRegion,
				})
			}
		}
	}

	data := templateData{
		Title:         ipPageTitle,
		ActiveNav:     "ip",
		NATMappings:   natMappingsToJSON(mappings),
		PeerClientIPs: peerClients,
	}
	dh.render(w, "ip", data)
}

// ServeDNS renders the `/dns` page showing delegated DNS zone configuration and
// fixed RCN overlay service addresses.
func (dh *DashboardHandler) ServeDNS(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title       string
		ActiveNav   string
		DNSZone     string
		DNSServerIP string
		RPCServerIP string
	}

	data := templateData{
		Title:       dnsPageTitle,
		ActiveNav:   "dns",
		DNSZone:     dh.db.GetKeyString("dns_zone"),
		DNSServerIP: keytable.FormatIPv4(keytable.DNSServerIP),
		RPCServerIP: keytable.FormatIPv4(keytable.RPCServerIP),
	}
	dh.render(w, "dns", data)
}

// ServeSettings renders the `/settings` page showing endpoint and coordination
// configuration stored in SQLite and live sync status.
func (dh *DashboardHandler) ServeSettings(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title          string
		ActiveNav      string
		MgmtIP         string
		LANMode        string
		DNSZone        string
		PublicKey      string
		SyncEpoch      uint64
		CoordConnected bool
	}

	var syncEpoch uint64
	var coordConnected bool
	if p := dh.syncStatusProvider(); p != nil {
		st := p.Status()
		syncEpoch = st.Epoch
		coordConnected = st.Connected
	} else if raw := strings.TrimSpace(dh.db.GetKeyString(syncer.LastSeenEpochSettingKey)); raw != "" {
		if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
			syncEpoch = parsed
		}
	}

	data := templateData{
		Title:          settingsPageTitle,
		ActiveNav:      "settings",
		MgmtIP:         dh.db.GetKeyString("mgmt_ip"),
		LANMode:        dh.db.GetKeyString("lan_mode"),
		DNSZone:        dh.db.GetKeyString("dns_zone"),
		PublicKey:      dh.db.GetKeyString("wg0.public_key"),
		SyncEpoch:      syncEpoch,
		CoordConnected: coordConnected,
	}
	dh.render(w, "settings", data)
}

// NewDashboardHandler parses dashboard templates from templateFS and returns a
// DashboardHandler backed by database.
func NewDashboardHandler(database *db.Database, templateFS fs.FS) *DashboardHandler {
	tmpl, err := template.New("dashboard").ParseFS(templateFS, "tmpl/*.tmpl")
	if err != nil {
		log.Fatal("Failed to instantiate templates: ", err)
	}

	return &DashboardHandler{
		t:  tmpl,
		db: database,
	}
}
