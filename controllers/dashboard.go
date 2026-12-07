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
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"

	rcnpb "retrocomp.network/librcn-api"
)

const (
	defaultDashboardTitle = "Retrocomp Network Endpoint"
	ipPageTitle           = "IP & NAT"
	dnsPageTitle          = "DNS"
	settingsPageTitle     = "Settings"
)

// DashboardHandler renders the HTML status dashboard, navigation pages
// (`/`, `/ip`, `/dns`, `/settings`), and HTMX partial/mutation endpoints.
type DashboardHandler struct {
	t  *template.Template
	db *db.Database

	natMu *sync.Mutex
	dnsMu *sync.Mutex

	mu                sync.RWMutex
	syncProvider      SyncStatusProvider
	traversalProvider TraversalStatusProvider
	natBackend        wireguard.NATBackend
	dnsZone           *rcndns.ZoneStore
	dnsDomain         string
	ipAllocClient     rcnpb.IPAllocationClient
	onSettingsChanged func(mgmtIP, lanMode, dnsZone string)
}

// SetSharedLocks configures shared mutexes used to serialize NAT and DNS
// mutations across DashboardHandler and ApiHandler. Nil arguments default to
// fresh mutexes.
func (dh *DashboardHandler) SetSharedLocks(natMu, dnsMu *sync.Mutex) {
	if natMu == nil {
		natMu = new(sync.Mutex)
	}
	if dnsMu == nil {
		dnsMu = new(sync.Mutex)
	}
	dh.mu.Lock()
	dh.natMu = natMu
	dh.dnsMu = dnsMu
	dh.mu.Unlock()
}

func (dh *DashboardHandler) natLock() *sync.Mutex {
	dh.mu.RLock()
	m := dh.natMu
	dh.mu.RUnlock()
	if m != nil {
		return m
	}
	dh.mu.Lock()
	if dh.natMu == nil {
		dh.natMu = new(sync.Mutex)
	}
	m = dh.natMu
	dh.mu.Unlock()
	return m
}

func (dh *DashboardHandler) dnsLock() *sync.Mutex {
	dh.mu.RLock()
	m := dh.dnsMu
	dh.mu.RUnlock()
	if m != nil {
		return m
	}
	dh.mu.Lock()
	if dh.dnsMu == nil {
		dh.dnsMu = new(sync.Mutex)
	}
	m = dh.dnsMu
	dh.mu.Unlock()
	return m
}

// SetSyncStatusProvider attaches an optional SyncStatusProvider used to display
// live peer allocations and coordination sync state on web pages and partials.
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

// SetTraversalStatusProvider attaches an optional TraversalStatusProvider used
// to display STUN underlay and blind relay status on the dashboard.
func (dh *DashboardHandler) SetTraversalStatusProvider(p TraversalStatusProvider) {
	dh.mu.Lock()
	dh.traversalProvider = p
	dh.mu.Unlock()
}

func (dh *DashboardHandler) traversalStatusProvider() TraversalStatusProvider {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.traversalProvider
}

// SetNATBackend attaches an optional wireguard.NATBackend invoked when adding
// or deleting 1:1 NAT mappings from the web UI.
func (dh *DashboardHandler) SetNATBackend(b wireguard.NATBackend) {
	dh.mu.Lock()
	dh.natBackend = b
	dh.mu.Unlock()
}

func (dh *DashboardHandler) natBackendRef() wireguard.NATBackend {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.natBackend
}

// SetDNSZone attaches an optional live DNS ZoneStore and authoritative domain
// updated atomically whenever local DNS records are modified from the web UI.
func (dh *DashboardHandler) SetDNSZone(zone *rcndns.ZoneStore, domain string) {
	norm := rcndns.NormalizeName(domain)
	if zone != nil && norm != "" {
		zone.SetAuthoritativeZone(norm)
	}
	dh.mu.Lock()
	dh.dnsZone = zone
	dh.dnsDomain = norm
	dh.mu.Unlock()
}

func (dh *DashboardHandler) dnsZoneRef() (*rcndns.ZoneStore, string) {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.dnsZone, dh.dnsDomain
}

// SetIPAllocationClient attaches an optional coordination IPAllocationClient
// enabling one-click RCN client IP allocation from `/ip`.
func (dh *DashboardHandler) SetIPAllocationClient(c rcnpb.IPAllocationClient) {
	dh.mu.Lock()
	dh.ipAllocClient = c
	dh.mu.Unlock()
}

func (dh *DashboardHandler) ipAllocationClient() rcnpb.IPAllocationClient {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.ipAllocClient
}

// SetOnSettingsChanged registers an optional callback invoked after a valid
// POST /ui/settings form submission is persisted to SQLite.
func (dh *DashboardHandler) SetOnSettingsChanged(fn func(mgmtIP, lanMode, dnsZone string)) {
	dh.mu.Lock()
	dh.onSettingsChanged = fn
	dh.mu.Unlock()
}

func (dh *DashboardHandler) onSettingsChangedFn() func(mgmtIP, lanMode, dnsZone string) {
	dh.mu.RLock()
	defer dh.mu.RUnlock()
	return dh.onSettingsChanged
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

// RegisterPages registers full HTML pages (`/`, `/ip`, `/dns`, `/settings`)
// and HTMX partial/mutation endpoints under `/ui/` on r.
func (dh *DashboardHandler) RegisterPages(r *mux.Router) {
	r.Handle("/", dh)
	r.HandleFunc("/ip", dh.ServeIP)
	r.HandleFunc("/dns", dh.ServeDNS)
	r.HandleFunc("/settings", dh.ServeSettings)

	r.HandleFunc("/ui/partials/status", dh.ServeStatusPartial)
	r.HandleFunc("/ui/partials/peers", dh.ServePeersPartial)
	r.HandleFunc("/ui/partials/nat", dh.ServeNATPartial)
	r.HandleFunc("/ui/partials/dns", dh.ServeDNSPartial)

	r.HandleFunc("/ui/nat/add", dh.HandleNATAdd)
	r.HandleFunc("/ui/nat/delete", dh.HandleNATDelete)
	r.HandleFunc("/ui/dns/add", dh.HandleDNSAdd)
	r.HandleFunc("/ui/dns/delete", dh.HandleDNSDelete)
	r.HandleFunc("/ui/settings", dh.HandleSettingsUpdate)
	r.HandleFunc("/ui/ip/request", dh.HandleIPRequest)
}

// ServeHTTP renders the root status dashboard template with initial server-side
// status and peer panels plus HTMX auto-refresh attributes.
func (dh *DashboardHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title            string
		ActiveNav        string
		FirstRun         bool
		MgmtIP           string
		PublicKey        string
		MLKEMFingerprint string
		Status           statusPanelData
		Peers            peersPanelData
	}

	data := templateData{
		Title:            defaultDashboardTitle,
		ActiveNav:        "status",
		FirstRun:         dh.db.GetKeyBool("first_run"),
		MgmtIP:           dh.db.GetKeyString("mgmt_ip"),
		PublicKey:        dh.db.GetKeyString("wg0.public_key"),
		MLKEMFingerprint: dh.db.GetKeyString(wireguard.MLKEMFingerprintSettingKey),
		Status:           dh.buildStatusPanelData(),
		Peers:            dh.buildPeersPanelData(),
	}
	dh.render(w, "dashboard", data)
}

// ServeIP renders the `/ip` page showing the HTMX 1:1 NAT manager, client IP
// allocation control, and active mesh peer client IP allocations.
func (dh *DashboardHandler) ServeIP(w http.ResponseWriter, r *http.Request) {
	type peerClientRow struct {
		NodeID      uint64
		IP          string
		RelayRegion string
	}
	type templateData struct {
		Title            string
		ActiveNav        string
		NAT              natPanelData
		IPAllocAvailable bool
		PeerClientIPs    []peerClientRow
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
		Title:            ipPageTitle,
		ActiveNav:        "ip",
		NAT:              dh.buildNATPanelData(alertFeedback{}, "", ""),
		IPAllocAvailable: dh.ipAllocationClient() != nil,
		PeerClientIPs:    peerClients,
	}
	dh.render(w, "ip", data)
}

// ServeDNS renders the `/dns` page showing the HTMX local DNS A record manager
// and split-horizon DNS configuration details.
func (dh *DashboardHandler) ServeDNS(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title       string
		ActiveNav   string
		DNS         dnsPanelData
		DNSZone     string
		DNSServerIP string
		RPCServerIP string
	}

	dnsPanel := dh.buildDNSPanelData(alertFeedback{}, "", "")
	data := templateData{
		Title:       dnsPageTitle,
		ActiveNav:   "dns",
		DNS:         dnsPanel,
		DNSZone:     dnsPanel.DNSZone,
		DNSServerIP: keytable.FormatIPv4(keytable.DNSServerIP),
		RPCServerIP: keytable.FormatIPv4(keytable.RPCServerIP),
	}
	dh.render(w, "dns", data)
}

// ServeSettings renders the `/settings` page showing the HTMX configuration
// form and read-only node identity/telemetry summary.
func (dh *DashboardHandler) ServeSettings(w http.ResponseWriter, r *http.Request) {
	type templateData struct {
		Title            string
		ActiveNav        string
		MgmtIP           string
		LANMode          string
		DNSZone          string
		PublicKey        string
		MLKEMFingerprint string
		SyncEpoch        uint64
		CoordConnected   bool
		SchemaVersion    int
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
		Title:            settingsPageTitle,
		ActiveNav:        "settings",
		MgmtIP:           dh.db.GetKeyString("mgmt_ip"),
		LANMode:          dh.db.GetKeyString("lan_mode"),
		DNSZone:          dh.db.GetKeyString("dns_zone"),
		PublicKey:        dh.db.GetKeyString("wg0.public_key"),
		MLKEMFingerprint: dh.db.GetKeyString(wireguard.MLKEMFingerprintSettingKey),
		SyncEpoch:        syncEpoch,
		CoordConnected:   coordConnected,
		SchemaVersion:    dh.db.SchemaVersion,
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
		t:     tmpl,
		db:    database,
		natMu: new(sync.Mutex),
		dnsMu: new(sync.Mutex),
	}
}
