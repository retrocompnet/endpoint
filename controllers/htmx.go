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
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"retrocomp.network/endpoint/syncer"
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"

	rcnpb "retrocomp.network/librcn-api"
)

const (
	maxFormBodyBytes = 64 * 1024
	ipAllocTimeout   = 5 * time.Second
)

type alertFeedback struct {
	IsError bool
	Message string
}

type statusPanelData struct {
	CoordConnected     bool
	SyncEpoch          uint64
	LeaseExpired       bool
	LeaseExpiresAt     string
	PeerCount          int
	PQPSKPeers         int
	STUNUnderlay       string
	RelayConnected     bool
	RelayedPacketsSent uint64
	RelayedPacketsRecv uint64
}

type peerRowData struct {
	NodeID         uint64
	PublicKeyB64   string
	PublicKeyShort string
	AllowedIPs     []string
	Endpoint       string
	HasPSK         bool
	RelayRegion    string
}

type peersPanelData struct {
	LeaseExpired bool
	Peers        []peerRowData
}

type natPanelData struct {
	Feedback       alertFeedback
	NATMappings    []NATMappingJSON
	FormOverlayIP  string
	FormLocalLANIP string
}

type dnsPanelData struct {
	Feedback    alertFeedback
	DNSZone     string
	Records     []DNSRecord
	FormHost    string
	FormAddress string
}

func truncatePublicKey(pubB64 string) string {
	if len(pubB64) <= 20 {
		return pubB64
	}
	return pubB64[:12] + "…" + pubB64[len(pubB64)-4:]
}

func (dh *DashboardHandler) buildStatusPanelData() statusPanelData {
	data := statusPanelData{}
	if p := dh.syncStatusProvider(); p != nil {
		st := p.Status()
		data.CoordConnected = st.Connected
		data.SyncEpoch = st.Epoch
		data.LeaseExpired = st.LeaseExpired
		data.PeerCount = st.PeerCount
		data.PQPSKPeers = st.PSKPeerCount
		if !st.ExpiresAt.IsZero() {
			data.LeaseExpiresAt = st.ExpiresAt.UTC().Format(time.RFC3339)
		}
	} else if raw := strings.TrimSpace(dh.db.GetKeyString(syncer.LastSeenEpochSettingKey)); raw != "" {
		if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
			data.SyncEpoch = parsed
		}
	}

	if tp := dh.traversalStatusProvider(); tp != nil {
		ts := tp.Status()
		data.STUNUnderlay = ts.LastUnderlay
		data.RelayConnected = ts.RelayConnected
		data.RelayedPacketsSent = ts.RelayedPacketsSent
		data.RelayedPacketsRecv = ts.RelayedPacketsRecv
	}
	return data
}

func (dh *DashboardHandler) buildPeersPanelData() peersPanelData {
	data := peersPanelData{}
	p := dh.syncStatusProvider()
	if p == nil {
		return data
	}

	st := p.Status()
	data.LeaseExpired = st.LeaseExpired
	data.Peers = make([]peerRowData, 0, len(st.Peers))
	for _, peer := range st.Peers {
		pubB64 := base64.StdEncoding.EncodeToString(peer.PublicKey[:])
		allowed := make([]string, len(peer.AllowedIPs))
		for i, ip := range peer.AllowedIPs {
			allowed[i] = keytable.FormatIPv4(ip)
		}
		data.Peers = append(data.Peers, peerRowData{
			NodeID:         peer.NodeID,
			PublicKeyB64:   pubB64,
			PublicKeyShort: truncatePublicKey(pubB64),
			AllowedIPs:     allowed,
			Endpoint:       strings.Join(peer.Endpoints, ", "),
			HasPSK:         peer.HasPresharedKey(),
			RelayRegion:    peer.RelayRegion,
		})
	}
	return data
}

func (dh *DashboardHandler) buildNATPanelData(feedback alertFeedback, formOverlay, formLocal string) natPanelData {
	mappings, err := LoadNATMappings(dh.db)
	if err != nil {
		log.Printf("Failed to load NAT mappings for UI panel: %v", err)
		if feedback.Message == "" {
			feedback = alertFeedback{IsError: true, Message: "Failed to load persisted NAT mappings."}
		}
	}
	return natPanelData{
		Feedback:       feedback,
		NATMappings:    natMappingsToJSON(mappings),
		FormOverlayIP:  formOverlay,
		FormLocalLANIP: formLocal,
	}
}

func (dh *DashboardHandler) effectiveDNSZone() string {
	if z := strings.TrimSpace(dh.db.GetKeyString("dns_zone")); z != "" {
		return z
	}
	_, domain := dh.dnsZoneRef()
	return domain
}

func (dh *DashboardHandler) buildDNSPanelData(feedback alertFeedback, formHost, formAddr string) dnsPanelData {
	records, err := LoadDNSRecords(dh.db)
	if err != nil {
		log.Printf("Failed to load DNS records for UI panel: %v", err)
		if feedback.Message == "" {
			feedback = alertFeedback{IsError: true, Message: "Failed to load persisted DNS records."}
		}
	}
	return dnsPanelData{
		Feedback:    feedback,
		DNSZone:     dh.effectiveDNSZone(),
		Records:     records,
		FormHost:    formHost,
		FormAddress: formAddr,
	}
}

func parseLimitedPostForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBodyBytes)
	return r.ParseForm()
}

func requireHTMXOrSameOrigin(w http.ResponseWriter, r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request")), "true") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin") {
		return true
	}
	http.Error(w, "forbidden", http.StatusForbidden)
	return false
}

// ServeStatusPartial renders the live status panel HTMX fragment.
func (dh *DashboardHandler) ServeStatusPartial(w http.ResponseWriter, r *http.Request) {
	dh.render(w, "status_panel", dh.buildStatusPanelData())
}

// ServePeersPartial renders the live connected mesh peers HTMX fragment.
func (dh *DashboardHandler) ServePeersPartial(w http.ResponseWriter, r *http.Request) {
	dh.render(w, "peers_panel", dh.buildPeersPanelData())
}

// ServeNATPartial renders the 1:1 NAT management panel HTMX fragment.
func (dh *DashboardHandler) ServeNATPartial(w http.ResponseWriter, r *http.Request) {
	dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{}, "", ""))
}

// ServeDNSPartial renders the local DNS record management panel HTMX fragment.
func (dh *DashboardHandler) ServeDNSPartial(w http.ResponseWriter, r *http.Request) {
	dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{}, "", ""))
}

// HandleNATAdd validates and adds a 1:1 NAT mapping, applying it to the active
// NATBackend and persisting it to SQLite, then re-renders the NAT panel.
func (dh *DashboardHandler) HandleNATAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}
	if err := parseLimitedPostForm(w, r); err != nil {
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid form submission: %v", err),
		}, "", ""))
		return
	}

	overlayIP := strings.TrimSpace(r.PostFormValue("overlay_client_ip"))
	localIP := strings.TrimSpace(r.PostFormValue("local_lan_ip"))

	natMu := dh.natLock()
	natMu.Lock()
	defer natMu.Unlock()

	existing, err := LoadNATMappings(dh.db)
	if err != nil {
		log.Printf("Failed to load NAT mappings before add: %v", err)
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to load existing NAT mappings.",
		}, overlayIP, localIP))
		return
	}

	combined := append(natMappingsToJSON(existing), NATMappingJSON{
		OverlayClientIP: overlayIP,
		LocalLANIP:      localIP,
	})
	validated, err := parseNATMappingsJSON(combined)
	if err != nil {
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid NAT mapping: %v", err),
		}, overlayIP, localIP))
		return
	}

	canonical, err := applyAndPersistNATMappings(dh.db, dh.natBackendRef(), validated)
	if err != nil {
		log.Printf("Failed to apply/persist NAT mapping: %v", err)
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to apply NAT mapping.",
		}, overlayIP, localIP))
		return
	}

	dh.render(w, "nat_panel", natPanelData{
		Feedback: alertFeedback{
			Message: fmt.Sprintf("Added 1:1 NAT mapping %s ↔ %s.", overlayIP, localIP),
		},
		NATMappings: canonical,
	})
}

// HandleNATDelete removes an existing 1:1 NAT mapping by overlay_client_ip,
// updates the active NATBackend and SQLite, then re-renders the NAT panel.
func (dh *DashboardHandler) HandleNATDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}
	if err := parseLimitedPostForm(w, r); err != nil {
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid form submission: %v", err),
		}, "", ""))
		return
	}

	overlayIP := strings.TrimSpace(r.PostFormValue("overlay_client_ip"))

	natMu := dh.natLock()
	natMu.Lock()
	defer natMu.Unlock()

	existing, err := LoadNATMappings(dh.db)
	if err != nil {
		log.Printf("Failed to load NAT mappings before delete: %v", err)
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to load existing NAT mappings.",
		}, "", ""))
		return
	}

	remaining := make([]NATMappingJSON, 0, len(existing))
	removed := false
	for _, m := range natMappingsToJSON(existing) {
		if m.OverlayClientIP == overlayIP {
			removed = true
			continue
		}
		remaining = append(remaining, m)
	}
	if !removed {
		dh.render(w, "nat_panel", natPanelData{
			Feedback: alertFeedback{
				IsError: true,
				Message: fmt.Sprintf("NAT mapping for %q not found.", overlayIP),
			},
			NATMappings: natMappingsToJSON(existing),
		})
		return
	}

	validated, err := parseNATMappingsJSON(remaining)
	if err != nil {
		log.Printf("Failed to revalidate remaining NAT mappings: %v", err)
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to validate remaining NAT mappings.",
		}, "", ""))
		return
	}

	canonical, err := applyAndPersistNATMappings(dh.db, dh.natBackendRef(), validated)
	if err != nil {
		log.Printf("Failed to apply/persist NAT mapping deletion: %v", err)
		dh.render(w, "nat_panel", dh.buildNATPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to remove NAT mapping.",
		}, "", ""))
		return
	}

	dh.render(w, "nat_panel", natPanelData{
		Feedback: alertFeedback{
			Message: fmt.Sprintf("Removed 1:1 NAT mapping for %s.", overlayIP),
		},
		NATMappings: canonical,
	})
}

// HandleDNSAdd validates and adds a local DNS A record, persists it to SQLite,
// updates the live ZoneStore if wired, and re-renders the DNS panel.
func (dh *DashboardHandler) HandleDNSAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}
	if err := parseLimitedPostForm(w, r); err != nil {
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid form submission: %v", err),
		}, "", ""))
		return
	}

	host := strings.TrimSpace(r.PostFormValue("host"))
	address := strings.TrimSpace(r.PostFormValue("address"))

	dnsMu := dh.dnsLock()
	dnsMu.Lock()
	defer dnsMu.Unlock()

	existing, err := LoadDNSRecords(dh.db)
	if err != nil {
		log.Printf("Failed to load DNS records before add: %v", err)
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to load existing DNS records.",
		}, host, address))
		return
	}

	combined := append(existing, DNSRecord{
		Host:    host,
		Address: address,
	})
	canonical, err := validateDNSRecords(combined)
	if err != nil {
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid DNS record: %v", err),
		}, host, address))
		return
	}

	zone, domain := dh.dnsZoneRef()
	if zone != nil && domain == "" {
		domain = rcndns.NormalizeName(dh.db.GetKeyString("dns_zone"))
	}
	if err := persistAndApplyDNSRecords(dh.db, zone, domain, canonical); err != nil {
		log.Printf("Failed to persist DNS record: %v", err)
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to save DNS record.",
		}, host, address))
		return
	}

	dh.render(w, "dns_panel", dnsPanelData{
		Feedback: alertFeedback{
			Message: fmt.Sprintf("Added DNS A record %s → %s.", host, address),
		},
		DNSZone: dh.effectiveDNSZone(),
		Records: canonical,
	})
}

// HandleDNSDelete removes a local DNS A record by host, persists to SQLite,
// updates the live ZoneStore if wired, and re-renders the DNS panel.
func (dh *DashboardHandler) HandleDNSDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}
	if err := parseLimitedPostForm(w, r); err != nil {
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid form submission: %v", err),
		}, "", ""))
		return
	}

	host := strings.TrimSpace(r.PostFormValue("host"))
	address := strings.TrimSpace(r.PostFormValue("address"))

	dnsMu := dh.dnsLock()
	dnsMu.Lock()
	defer dnsMu.Unlock()

	existing, err := LoadDNSRecords(dh.db)
	if err != nil {
		log.Printf("Failed to load DNS records before delete: %v", err)
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to load existing DNS records.",
		}, "", ""))
		return
	}

	remaining := make([]DNSRecord, 0, len(existing))
	removed := false
	for _, rec := range existing {
		if rec.Host == host && (address == "" || rec.Address == address) {
			removed = true
			continue
		}
		remaining = append(remaining, rec)
	}
	if !removed {
		dh.render(w, "dns_panel", dnsPanelData{
			Feedback: alertFeedback{
				IsError: true,
				Message: fmt.Sprintf("DNS record for %q not found.", host),
			},
			DNSZone: dh.effectiveDNSZone(),
			Records: existing,
		})
		return
	}

	zone, domain := dh.dnsZoneRef()
	if zone != nil && domain == "" {
		domain = rcndns.NormalizeName(dh.db.GetKeyString("dns_zone"))
	}
	if err := persistAndApplyDNSRecords(dh.db, zone, domain, remaining); err != nil {
		log.Printf("Failed to persist DNS record deletion: %v", err)
		dh.render(w, "dns_panel", dh.buildDNSPanelData(alertFeedback{
			IsError: true,
			Message: "Failed to remove DNS record.",
		}, "", ""))
		return
	}

	dh.render(w, "dns_panel", dnsPanelData{
		Feedback: alertFeedback{
			Message: fmt.Sprintf("Removed DNS record for %s.", host),
		},
		DNSZone: dh.effectiveDNSZone(),
		Records: remaining,
	})
}

// HandleSettingsUpdate validates and persists allowlisted settings submitted
// via HTMX form POST and returns an inline Bootstrap alert fragment.
func (dh *DashboardHandler) HandleSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}
	if err := parseLimitedPostForm(w, r); err != nil {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Invalid form submission: %v", err),
		})
		return
	}

	updates := make(map[string]string, len(allowedSettingsKeys))
	for _, key := range allowedSettingsKeys {
		if r.PostForm.Has(key) {
			updates[key] = strings.TrimSpace(r.PostFormValue(key))
		}
	}
	if len(updates) == 0 {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: "No recognized settings fields were submitted.",
		})
		return
	}

	keys, err := validateSettingsUpdates(updates)
	if err != nil {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: err.Error(),
		})
		return
	}
	if err := persistSettingsUpdates(dh.db, keys, updates); err != nil {
		log.Printf("Failed to persist UI settings: %v", err)
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: "Failed to persist settings.",
		})
		return
	}

	if fn := dh.onSettingsChangedFn(); fn != nil {
		fn(dh.db.GetKeyString("mgmt_ip"), dh.db.GetKeyString("lan_mode"), dh.db.GetKeyString("dns_zone"))
	}

	msg := "Settings saved."
	if len(updates) == 1 && updates["mgmt_ip"] != "" {
		msg = fmt.Sprintf("Management IP %s saved.", updates["mgmt_ip"])
	}
	dh.render(w, "alert_feedback", alertFeedback{Message: msg})
}

// HandleIPRequest calls the wired coordination IPAllocationClient.Request RPC
// and returns an inline Bootstrap alert fragment showing the allocated IP and TTL.
func (dh *DashboardHandler) HandleIPRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireHTMXOrSameOrigin(w, r) {
		return
	}

	client := dh.ipAllocationClient()
	if client == nil {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: "Coordination client IP allocation service is not connected.",
		})
		return
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), ipAllocTimeout)
	defer cancel()

	resp, err := client.Request(reqCtx, &rcnpb.Nothing{})
	if err != nil {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: fmt.Sprintf("Client IP allocation failed: %v", err),
		})
		return
	}
	if resp == nil || resp.GetAllocation() == nil {
		dh.render(w, "alert_feedback", alertFeedback{
			IsError: true,
			Message: "Coordination server returned an empty IP allocation.",
		})
		return
	}

	ipStr := keytable.FormatIPv4(resp.GetAllocation().GetAddress())
	ttlDays := resp.GetTimeToLiveDays()
	dh.render(w, "alert_feedback", alertFeedback{
		Message: fmt.Sprintf("Allocated client IP %s (TTL: %d days).", ipStr, ttlDays),
	})
}
