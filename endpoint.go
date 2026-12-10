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

// The endpoint command runs the Retrocomp Network (RCN) Endpoint daemon,
// serving the web UI, JSON APIs, OpenMetrics endpoint, WireGuard KeyTable
// syncer, and 1:1 nftables NAT manager.
package main

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"retrocomp.network/endpoint/controllers"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/pqdaemon"
	"retrocomp.network/endpoint/probe"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/traversal"
	"retrocomp.network/endpoint/updater"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"
)

var (
	//go:embed static
	statics embed.FS
	//go:embed tmpl
	templates embed.FS

	flagListen           = flag.String("listen", ":80", "HTTP listen address")
	flagDataPath         = flag.String("data-path", "/data/user", "Path to persistent user data storage")
	flagCoordAddr        = flag.String("coord-addr", "", "Optional gRPC address of the coordination server")
	flagCoordPubFile     = flag.String("coord-pub-file", "", "Path to pinned coordination PublicKeyV1 JSON file")
	flagWGIface          = flag.String("wg-iface", "wg0", "WireGuard interface name")
	flagWGListenPort     = flag.Int("wg-listen-port", int(wireguard.DefaultListenPort), "UDP listen port for local WireGuard interface")
	flagWGSyncDebounce   = flag.Duration("wg-sync-debounce", time.Second, "Debounce window for coalescing rapid WireGuard peer PSK syncconf updates (0 disables)")
	flagLazyKeepalive    = flag.Bool("lazy-keepalive", true, "Emit WireGuard PersistentKeepalive only for active peers")
	flagLazyPQRotation   = flag.Bool("lazy-pq-rotation", false, "Initiate periodic ML-KEM-1024 PSK rotations only for active peers")
	flagDeltaSync        = flag.Bool("delta-sync", true, "Stream signed incremental KeyTable deltas via WatchKeyTableUpdates")
	flagLANIface         = flag.String("lan-iface", "eth0", "Local retro LAN interface name")
	flagNATTable         = flag.String("nat-table", "rcn_nat", "nftables IPv4 NAT table name")
	flagPQListen         = flag.String("pq-listen", ":51821", "UDP listen address for live ML-KEM-1024 PSK daemon (empty disables)")
	flagPQRotateInterval = flag.Duration("pq-rotate-interval", pqdaemon.DefaultRotateInterval, "Interval between pairwise ML-KEM-1024 PSK rotations")
	flagDNSListen        = flag.String("dns-listen", "", "UDP listen address for authoritative/forwarding endpoint DNS server (empty disables)")
	flagDNSDomain        = flag.String("dns-domain", "user.i.retrocomp.network.", "Authoritative DNS domain for local endpoint A records")
	flagUpstreamDNS      = flag.String("upstream-dns", "10.254.254.253:53", "Upstream RCN DNS UDP address for forwarding non-local queries")
	flagSTUNAddr         = flag.String("stun-addr", "", "Optional UDP address of STUN server for underlay discovery")
	flagSTUNInterval     = flag.Duration("stun-interval", traversal.DefaultSTUNInterval, "Interval between periodic STUN underlay probes")
	flagRelayAddr        = flag.String("relay-addr", "", "Optional UDP address of blind relay server for automatic fallback")
	flagTLSCA            = flag.String("tls-ca", "", "Path to CA PEM bundle for verifying coordination server TLS certificate")
	flagTLSCert          = flag.String("tls-cert", "", "Path to optional client TLS certificate PEM for mTLS to coordination server")
	flagTLSKey           = flag.String("tls-key", "", "Path to optional client TLS private key PEM for mTLS to coordination server")
	flagTLSServerName    = flag.String("tls-server-name", "", "Optional TLS SNI server name override for coordination server")
	flagUbootDat         = flag.String("uboot-dat", "", "Path to U-Boot A/B boot state file (e.g. /uboot/uboot.dat)")
	flagConfirmBoot      = flag.Bool("confirm-boot", false, "Reset U-Boot A/B boot counter after startup checks and HTTP listener bind succeed")
	flagOTAPubFile       = flag.String("ota-pub-file", "", "Path to pinned OTA PublicKeyV1 JSON file (defaults to --coord-pub-file when set)")
	flagOTAArtifactName  = flag.String("ota-artifact-name", "rcn_os_update.img.gz", "Expected signed OTA release artifact filename")
	flagOTAOSVersionFile = flag.String("ota-os-version-file", "/etc/rcn/version", "Path to file containing the currently running OS version string")
	flagOTAAutoApply     = flag.Bool("ota-auto-apply", false, "Automatically flash verified OTA updates to the inactive A/B slot (disabled under --use-mock-backends)")
	flagOTAAutoReboot    = flag.Bool("ota-auto-reboot", false, "Trigger /sbin/reboot after --ota-auto-apply succeeds")
	flagOTACheckInterval = flag.Duration("ota-check-interval", time.Hour, "Interval between signed OTA update checks")
	flagUseMockBackends  = flag.Bool("use-mock-backends", false, "Use in-memory WireGuard and NAT backends for non-root local testing")
)

const (
	defaultEndpointVersion = "0.0.1-dev"

	httpShutdownTimeout   = 5 * time.Second
	wgBridgePruneInterval = time.Minute
)

// RcnEndpointVersion is the reported endpoint daemon version.
// Release builds stamp this via Bazel x_defs (-X).
var RcnEndpointVersion = defaultEndpointVersion

func resolveEndpointVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || strings.HasPrefix(v, "{") {
		return defaultEndpointVersion
	}
	return v
}

func endpointVersion() string {
	return resolveEndpointVersion(RcnEndpointVersion)
}

type endpointConfig struct {
	listen           string
	dataPath         string
	coordAddr        string
	coordPubFile     string
	wgIface          string
	wgListenPort     int
	wgSyncDebounce   time.Duration
	lazyKeepalive    bool
	lazyPQRotation   bool
	deltaSync        bool
	lanIface         string
	natTable         string
	pqListen         string
	pqRotateInterval time.Duration
	dnsListen        string
	dnsDomain        string
	upstreamDNS      string
	dnsReady         chan<- string
	stunAddr         string
	stunInterval     time.Duration
	stunDiscoverFn   func(ctx context.Context, addr string) (netip.AddrPort, error)
	relayAddr        string
	tlsCA            string
	tlsCert          string
	tlsKey           string
	tlsServerName    string
	cmdlinePath      string
	ubootDatPath     string
	confirmBoot      bool
	remountBootRW    func() error
	remountBootRO    func() error
	otaUpdateURL     string
	otaPubFile       string
	otaArtifactName  string
	otaOSVersionFile string
	otaAutoApply     bool
	otaAutoReboot    bool
	otaCheckInterval time.Duration
	otaHTTPClient    *http.Client
	otaABFlashConfig *updater.ABFlashConfig
	otaRebootFn      func() error
	onOTAStaged      func(manifest *updater.ReleaseManifest, stagedPath string)
	onOTAApplied     func(version string)
	useMockBackends  bool
	wgBackend        wireguard.Backend
	probeInterval    time.Duration
	probePingFn      func(ctx context.Context, lanIP string) bool
	probeCounterFn   func(ctx context.Context) (map[uint32]uint64, error)
}

func buildCoordDialOption(cfg endpointConfig) (grpc.DialOption, error) {
	if (cfg.tlsCert == "") != (cfg.tlsKey == "") {
		return nil, errors.New("both --tls-cert and --tls-key must be provided together")
	}
	if cfg.tlsCA == "" && cfg.tlsCert == "" && cfg.tlsServerName == "" {
		return grpc.WithTransportCredentials(insecure.NewCredentials()), nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: cfg.tlsServerName,
	}
	if cfg.tlsCA != "" {
		caPEM, err := os.ReadFile(cfg.tlsCA)
		if err != nil {
			return nil, fmt.Errorf("read --tls-ca %q: %w", cfg.tlsCA, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse --tls-ca %q: no valid PEM certificates found", cfg.tlsCA)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
		if err != nil {
			return nil, fmt.Errorf("load client TLS keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)), nil
}

var (
	mgmtOverlayPrefix = netip.MustParsePrefix("10.253.0.0/16")

	overlayClientSubnets = []netip.Prefix{
		netip.MustParsePrefix("10.253.0.0/16"),
		netip.MustParsePrefix("10.128.0.0/10"),
		netip.MustParsePrefix("10.254.0.0/16"),
	}

	rfc1918LANSubnets = []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}

	ipv6TrustedLANSubnets = []netip.Prefix{
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
)

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = strings.TrimPrefix(strings.TrimSuffix(remoteAddr, "]"), "[")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

func isTrustedLANAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		return true
	}
	if addr.Is4() {
		for _, overlay := range overlayClientSubnets {
			if overlay.Contains(addr) {
				return false
			}
		}
		for _, lan := range rfc1918LANSubnets {
			if lan.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, lan6 := range ipv6TrustedLANSubnets {
		if lan6.Contains(addr) {
			return true
		}
	}
	return false
}

func isTrustedLANClientAddr(remoteAddr string) bool {
	addr, ok := parseRemoteAddr(remoteAddr)
	if !ok {
		return false
	}
	return isTrustedLANAddr(addr)
}

func parseHostHeaderHostname(hostHeader string) (string, bool) {
	hostHeader = strings.TrimSpace(hostHeader)
	if hostHeader == "" {
		return "", false
	}
	if h, port, err := net.SplitHostPort(hostHeader); err == nil {
		if h == "" || port == "" {
			return "", false
		}
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", false
		}
		return h, true
	}
	if strings.HasPrefix(hostHeader, "[") && strings.HasSuffix(hostHeader, "]") {
		inner := hostHeader[1 : len(hostHeader)-1]
		if _, err := netip.ParseAddr(inner); err == nil {
			return inner, true
		}
		return "", false
	}
	if strings.ContainsAny(hostHeader, ":/ \t\r\n") {
		return "", false
	}
	return hostHeader, true
}

func isValidDNSNameChars(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func isAllowedHostHeader(hostHeader string) bool {
	host, ok := parseHostHeaderHostname(hostHeader)
	if !ok {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	lower := strings.TrimSuffix(strings.ToLower(host), ".")
	if !isValidDNSNameChars(lower) {
		return false
	}
	if lower == "localhost" {
		return true
	}
	if strings.HasSuffix(lower, ".local") && len(lower) > len(".local") {
		return true
	}
	if strings.HasSuffix(lower, ".i.retrocomp.network") && len(lower) > len(".i.retrocomp.network") {
		return true
	}
	return false
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func canonicalHostPort(hostport, scheme string) string {
	hostport = strings.ToLower(strings.TrimSpace(hostport))
	h, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.TrimSuffix(hostport, ".")
	}
	h = strings.TrimSuffix(h, ".")
	isDefault := (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
	if isDefault {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return net.JoinHostPort(h, port)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func checkCSRFHeaders(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") && !strings.EqualFold(sfs, "none") {
			return false
		}
	}

	reqScheme := requestScheme(r)
	reqHost := canonicalHostPort(r.Host, reqScheme)
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Scheme, reqScheme) || u.Host == "" {
			return false
		}
		if canonicalHostPort(u.Host, reqScheme) != reqHost {
			return false
		}
		return true
	}

	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		u, err := url.Parse(referer)
		if err != nil || !strings.EqualFold(u.Scheme, reqScheme) || u.Host == "" {
			return false
		}
		if canonicalHostPort(u.Host, reqScheme) != reqHost {
			return false
		}
	}
	return true
}

func hasHTMXOrSameOriginHeader(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request")), "true") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin")
}

func accessControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := parseRemoteAddr(r.RemoteAddr)
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !isTrustedLANAddr(addr) {
			isMgmtOverlay := mgmtOverlayPrefix.Contains(addr)
			allowedMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
			allowedPath := r.URL.Path == "/metrics" || r.URL.Path == "/api/v1/health"
			if !isMgmtOverlay || !allowedMethod || !allowedPath {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}

		if !isAllowedHostHeader(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		if isMutatingMethod(r.Method) {
			if !checkCSRFHeaders(r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			cleanPath := path.Clean(r.URL.Path)
			if strings.HasPrefix(r.URL.Path, "/ui/") || strings.HasPrefix(cleanPath, "/ui/") {
				if !hasHTMXOrSameOriginHeader(r) {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		log.Printf("%s %s", r.Method, r.RequestURI)
	})
}

type routerDeps struct {
	database                  *db.Database
	syncProvider              controllers.SyncStatusProvider
	traversalProvider         controllers.TraversalStatusProvider
	allocStatsProvider        controllers.AllocationStatsProvider
	pqRegisteredPeersProvider controllers.PQRegisteredPeersProvider
	natBackend                wireguard.NATBackend
	wgBackend                 wireguard.Backend
	dnsZone                   *rcndns.ZoneStore
	dnsDomain                 string
	ipAllocClient             rcnpb.IPAllocationClient
	natMu                     *sync.Mutex
	dnsMu                     *sync.Mutex
	onSettingsChanged         func(mgmtIP, lanMode, dnsZone string)
}

func newRouter(deps routerDeps) http.Handler {
	router := mux.NewRouter()
	router.PathPrefix("/static/").Handler(
		http.FileServer(http.FS(statics)))
	router.Handle("/favicon.ico",
		http.RedirectHandler("/static/images/favicon.ico", http.StatusFound))

	natMu := deps.natMu
	if natMu == nil {
		natMu = new(sync.Mutex)
	}
	dnsMu := deps.dnsMu
	if dnsMu == nil {
		dnsMu = new(sync.Mutex)
	}

	dashboardHandler := controllers.NewDashboardHandler(deps.database, templates)
	dashboardHandler.SetSharedLocks(natMu, dnsMu)
	if deps.syncProvider != nil {
		dashboardHandler.SetSyncStatusProvider(deps.syncProvider)
	}
	if deps.traversalProvider != nil {
		dashboardHandler.SetTraversalStatusProvider(deps.traversalProvider)
	}
	if deps.natBackend != nil {
		dashboardHandler.SetNATBackend(deps.natBackend)
	}
	if deps.dnsZone != nil {
		dashboardHandler.SetDNSZone(deps.dnsZone, deps.dnsDomain)
	}
	if deps.ipAllocClient != nil {
		dashboardHandler.SetIPAllocationClient(deps.ipAllocClient)
	}
	dashboardHandler.RegisterPages(router)

	apiHandler := controllers.NewApiHandler(deps.database, nil)
	apiHandler.SetSharedLocks(natMu, dnsMu)
	if deps.syncProvider != nil {
		apiHandler.SetSyncStatusProvider(deps.syncProvider)
	}
	if deps.traversalProvider != nil {
		apiHandler.SetTraversalStatusProvider(deps.traversalProvider)
	}
	if deps.natBackend != nil {
		apiHandler.SetNATBackend(deps.natBackend)
	}
	if deps.dnsZone != nil {
		apiHandler.SetDNSZone(deps.dnsZone, deps.dnsDomain)
	}

	var (
		reloadMu          sync.Mutex
		lastAppliedMgmtIP uint32
	)
	handleSettingsChanged := func(mgmtIP, lanMode, newDNSZone string) {
		if deps.dnsZone != nil && newDNSZone != "" {
			if norm := rcndns.NormalizeName(newDNSZone); norm != "" {
				func() {
					dnsMu.Lock()
					defer dnsMu.Unlock()
					deps.dnsZone.ReplaceAuthoritativeZone(norm)
					dashboardHandler.SetDNSZone(deps.dnsZone, norm)
					apiHandler.SetDNSZone(deps.dnsZone, norm)
					if recs, loadErr := controllers.LoadDNSRecords(deps.database); loadErr != nil {
						log.Printf("Failed to reload persisted DNS records for zone %q: %v", norm, loadErr)
					} else {
						controllers.ApplyDNSRecordsToZone(deps.dnsZone, norm, recs)
					}
				}()
			}
		}
		if deps.wgBackend != nil && mgmtIP != "" {
			if addr, parseErr := netip.ParseAddr(mgmtIP); parseErr == nil && addr.Is4() {
				b := addr.As4()
				ip := keytable.IPv4(b[0], b[1], b[2], b[3])
				if keytable.IsMgmtIP(ip) {
					reloadMu.Lock()
					if ip != lastAppliedMgmtIP {
						if ensureErr := deps.wgBackend.EnsureInterface(ip); ensureErr != nil {
							log.Printf("Failed to hot-reload WireGuard management IP %s: %v", mgmtIP, ensureErr)
						} else {
							lastAppliedMgmtIP = ip
						}
					}
					reloadMu.Unlock()
				}
			}
		}
		if deps.onSettingsChanged != nil {
			deps.onSettingsChanged(mgmtIP, lanMode, newDNSZone)
		}
	}
	dashboardHandler.SetOnSettingsChanged(handleSettingsChanged)
	apiHandler.SetOnSettingsChanged(handleSettingsChanged)

	metricsHandler := controllers.NewMetricsHandler(deps.database, deps.syncProvider)
	if deps.traversalProvider != nil {
		metricsHandler.SetTraversalStatusProvider(deps.traversalProvider)
	}
	if deps.allocStatsProvider != nil {
		metricsHandler.SetAllocationStatsProvider(deps.allocStatsProvider)
	}
	if deps.pqRegisteredPeersProvider != nil {
		metricsHandler.SetPQRegisteredPeersProvider(deps.pqRegisteredPeersProvider)
	}

	router.PathPrefix("/api/v1/").Handler(apiHandler)
	router.Handle("/metrics", metricsHandler)
	return accessControlMiddleware(loggingMiddleware(router))
}

func run(ctx context.Context, logger *slog.Logger, cfg endpointConfig) error {
	if cfg.coordAddr != "" && cfg.coordPubFile == "" {
		return errors.New("--coord-pub-file is required when --coord-addr is set")
	}
	if cfg.wgListenPort < 0 || cfg.wgListenPort > 65535 {
		return fmt.Errorf("--wg-listen-port must be between 1 and 65535, got %d", cfg.wgListenPort)
	}
	if cfg.wgSyncDebounce < 0 {
		return fmt.Errorf("--wg-sync-debounce must be non-negative, got %v", cfg.wgSyncDebounce)
	}
	if cfg.otaCheckInterval < 0 {
		return fmt.Errorf("--ota-check-interval must be non-negative, got %v", cfg.otaCheckInterval)
	}
	wgListenPort := uint16(cfg.wgListenPort)
	if wgListenPort == 0 {
		wgListenPort = wireguard.DefaultListenPort
	}
	wgIface := cfg.wgIface
	if wgIface == "" {
		wgIface = "wg0"
	}

	if cfg.dataPath != "" {
		if err := os.MkdirAll(cfg.dataPath, 0o700); err != nil {
			return fmt.Errorf("create data directory %q: %w", cfg.dataPath, err)
		}
		if err := os.Chmod(cfg.dataPath, 0o700); err != nil {
			return fmt.Errorf("chmod data directory %q: %w", cfg.dataPath, err)
		}
	}

	dbPath := filepath.Join(cfg.dataPath, "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		return fmt.Errorf("open database %q: %w", dbPath, err)
	}

	var (
		syncProvider      controllers.SyncStatusProvider
		keySyncer         *syncer.Syncer
		keySyncerRef      atomic.Pointer[syncer.Syncer]
		pqRegisteredPeers atomic.Int64
		traversalProvider controllers.TraversalStatusProvider
		syncWG            sync.WaitGroup
		dnsConn           net.PacketConn
		coordConn         *grpc.ClientConn
		pqConn            net.PacketConn
		coordClient       rcnpb.CoordinationClient
		ipAllocClient     rcnpb.IPAllocationClient
		coordVerifier     *keytable.Verifier
		coordKeyID        string
		stunRefresher     *traversal.STUNRefresher
		relayFallback     *traversal.RelayFallback
		wgBridge          *traversal.WGBridge
		dnsZone           *rcndns.ZoneStore
		dnsDomain         string
	)

	runCtx, cancelRun := context.WithCancel(ctx)

	// Register resource closes FIRST so they run LAST in LIFO defer order,
	// strictly after cancelRun() + syncWG.Wait() stop every background goroutine.
	defer func() {
		if keySyncer != nil {
			if closeErr := keySyncer.Close(); closeErr != nil {
				logger.Warn("close keytable syncer", "err", closeErr)
			}
		}
		if wgBridge != nil {
			if closeErr := wgBridge.Close(); closeErr != nil {
				logger.Warn("close WireGuard relay bridge", "err", closeErr)
			}
		}
		if pqConn != nil {
			if closeErr := pqConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				logger.Warn("close PQ UDP listener", "err", closeErr)
			}
		}
		if coordConn != nil {
			if closeErr := coordConn.Close(); closeErr != nil {
				logger.Warn("close coordination gRPC connection", "err", closeErr)
			}
		}
		if dnsConn != nil {
			if closeErr := dnsConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				logger.Warn("close DNS UDP listener", "err", closeErr)
			}
		}
		if closeErr := database.Close(); closeErr != nil {
			logger.Warn("close database", "err", closeErr)
		}
	}()
	defer func() {
		cancelRun()
		syncWG.Wait()
	}()

	mlkemKP, err := wireguard.EnsureMLKEMKeyPair(database)
	if err != nil {
		return fmt.Errorf("ensure ML-KEM-1024 keypair: %w", err)
	}

	var wgBackend wireguard.Backend
	switch {
	case cfg.wgBackend != nil:
		wgBackend = cfg.wgBackend
	case cfg.useMockBackends:
		wgBackend = wireguard.NewPersistentMemoryBackend(database)
	default:
		cmdBackend, initErr := wireguard.NewWGCommandBackend(wgIface, database)
		if initErr != nil {
			return fmt.Errorf("initialize wireguard backend: %w", initErr)
		}
		cmdBackend.SetListenPort(wgListenPort)
		wgBackend = cmdBackend
	}

	selfPub, err := wgBackend.EnsureKeyPair()
	if err != nil {
		return fmt.Errorf("ensure wireguard keypair: %w", err)
	}
	if cfg.wgBackend != nil {
		pubB64 := base64.StdEncoding.EncodeToString(selfPub[:])
		if err := database.PutKey(wireguard.PublicKeySettingKey, pubB64); err != nil {
			return fmt.Errorf("persist mock public key: %w", err)
		}
	}

	var selfPriv [32]byte
	if pkp, ok := wgBackend.(interface{ PrivateKey() ([32]byte, bool) }); ok {
		if priv, hasPriv := pkp.PrivateKey(); hasPriv {
			selfPriv = priv
		}
	}

	var natBackend wireguard.NATBackend
	if cfg.useMockBackends {
		natBackend = nat.NewMemoryBackend()
	} else {
		nb, err := nat.NewNFTablesBackend(cfg.natTable, wgIface, cfg.lanIface)
		if err != nil {
			return fmt.Errorf("initialize nftables backend: %w", err)
		}
		natBackend = nb
	}

	if persistedNAT, err := controllers.LoadNATMappings(database); err != nil {
		logger.Warn("load persisted NAT mappings", "err", err)
	} else if len(persistedNAT) > 0 {
		if applyErr := natBackend.ApplyMappings(persistedNAT); applyErr != nil {
			logger.Warn("re-apply persisted NAT mappings", "err", applyErr)
		} else {
			logger.Info("applied persisted 1:1 NAT mappings", "count", len(persistedNAT))
		}
	}

	if cfg.dnsListen != "" {
		dnsDomain = cfg.dnsDomain
		if dnsDomain == "" {
			dnsDomain = database.GetKeyString("dns_zone")
		}
		if dnsDomain == "" {
			dnsDomain = "user.i.retrocomp.network."
		}
		normDomain := rcndns.NormalizeName(dnsDomain)
		if normDomain == "" {
			return fmt.Errorf("invalid --dns-domain %q", dnsDomain)
		}
		dnsDomain = normDomain
		dnsZone = rcndns.NewZoneStore(dnsDomain)

		if persistedDNS, loadErr := controllers.LoadDNSRecords(database); loadErr != nil {
			logger.Warn("load persisted DNS records", "err", loadErr)
		} else if len(persistedDNS) > 0 {
			controllers.ApplyDNSRecordsToZone(dnsZone, dnsDomain, persistedDNS)
			logger.Info("loaded persisted local DNS records", "domain", dnsDomain, "count", len(persistedDNS))
		}

		var lc net.ListenConfig
		var listenErr error
		dnsConn, listenErr = lc.ListenPacket(runCtx, "udp", cfg.dnsListen)
		if listenErr != nil {
			return fmt.Errorf("listen DNS UDP on %q: %w", cfg.dnsListen, listenErr)
		}

		dnsSrv := rcndns.NewServer(rcndns.Config{
			Zone:         dnsZone,
			UpstreamAddr: cfg.upstreamDNS,
		})
		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			if dnsErr := dnsSrv.Serve(runCtx, dnsConn); dnsErr != nil && !errors.Is(dnsErr, context.Canceled) {
				logger.Error("endpoint DNS server exited with error", "err", dnsErr)
			}
		}()
		boundDNSAddr := dnsConn.LocalAddr().String()
		if cfg.dnsReady != nil {
			select {
			case cfg.dnsReady <- boundDNSAddr:
			default:
			}
		}
		logger.Info("started endpoint DNS server",
			"dns_listen", boundDNSAddr,
			"dns_domain", dnsDomain,
			"upstream_dns", cfg.upstreamDNS,
		)
	}

	if cfg.coordAddr != "" && cfg.coordPubFile != "" {
		pubKey, err := keytable.LoadPublicKeyV1(cfg.coordPubFile)
		if err != nil {
			return fmt.Errorf("load pinned coord public key %q: %w", cfg.coordPubFile, err)
		}
		verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, pubKey)
		if err != nil {
			return fmt.Errorf("initialize keytable verifier: %w", err)
		}
		coordVerifier = verifier
		coordKeyID = pubKey.KeyID

		dialOpt, err := buildCoordDialOption(cfg)
		if err != nil {
			return fmt.Errorf("configure coordination TLS: %w", err)
		}
		coordConn, err = grpc.NewClient(cfg.coordAddr, dialOpt)
		if err != nil {
			return fmt.Errorf("dial coordination server %q: %w", cfg.coordAddr, err)
		}

		coordClient = rcnpb.NewCoordinationClient(coordConn)
		ipAllocClient = rcnpb.NewIPAllocationClient(coordConn)
		syncerCfg := syncer.Config{
			Client:           coordClient,
			Verifier:         verifier,
			Backend:          wgBackend,
			DB:               database,
			SelfPubKey:       selfPub,
			SelfMLKEM:        mlkemKP,
			Logger:           logger,
			UseDeltaSync:     cfg.deltaSync,
			PSKApplyDebounce: cfg.wgSyncDebounce,
			LazyKeepalive:    cfg.lazyKeepalive,
		}

		var (
			relayPeersMu      sync.Mutex
			knownRelayPeers   = make(map[[32]byte]struct{})
			wgBridgeReapplyCh chan struct{}
		)
		if cfg.relayAddr != "" {
			relayFallback, err = traversal.NewRelayFallback(traversal.RelayConfig{
				RelayAddr: cfg.relayAddr,
				SelfWGPub: selfPub,
			})
			if err != nil {
				return fmt.Errorf("initialize blind relay fallback: %w", err)
			}
			wgBridgeReapplyCh = make(chan struct{}, 1)
			wgBridge, err = traversal.NewWGBridgeWithConfig(traversal.WGBridgeConfig{
				WGLocalAddr:  fmt.Sprintf("127.0.0.1:%d", wgListenPort),
				SendViaRelay: relayFallback.SendViaRelay,
				AuthorizePeer: func(peerWGPub [32]byte) bool {
					ks := keySyncerRef.Load()
					return ks != nil && ks.IsAuthorizedPeer(peerWGPub)
				},
				OnEvictedLocked: func(peers [][32]byte) {
					for _, pub := range peers {
						relayFallback.RemovePeer(pub)
					}
				},
				OnEvicted: func(_ [][32]byte) {
					select {
					case wgBridgeReapplyCh <- struct{}{}:
					default:
					}
				},
			})
			if err != nil {
				return fmt.Errorf("initialize local WireGuard relay bridge: %w", err)
			}
			syncerCfg.EndpointOverride = func(peer wireguard.PeerConfig) []string {
				ep, ok, ensureErr := wgBridge.EnsurePeerForVerifiedTableIf(peer.PublicKey, func() bool {
					return relayFallback.PathFor(peer.PublicKey) == traversal.PathBlindRelay
				})
				if ensureErr != nil {
					logger.Warn("ensure local WireGuard relay bridge", "node_id", peer.NodeID, "err", ensureErr)
					return nil
				}
				if !ok {
					return nil
				}
				return []string{ep}
			}
			syncerCfg.OnApplyFailed = func() {
				wgBridge.PruneUnauthorized()
			}
		}

		var (
			s   *syncer.Syncer
			pqd *pqdaemon.Daemon
		)
		if cfg.pqListen != "" {
			var lc net.ListenConfig
			pqConn, err = lc.ListenPacket(runCtx, "udp", cfg.pqListen)
			if err != nil {
				return fmt.Errorf("listen PQ UDP %q: %w", cfg.pqListen, err)
			}

			pqCfg := pqdaemon.Config{
				SelfWGPub:      selfPub,
				SelfWGPriv:     selfPriv,
				SelfMLKEM:      mlkemKP,
				RotateInterval: cfg.pqRotateInterval,
				LazyRotation:   cfg.lazyPQRotation,
				FetchMLKEMKey: func(fetchCtx context.Context, nodeID uint64, wgPub [32]byte) ([]byte, error) {
					resp, fetchErr := coordClient.GetPeerMLKEMKey(fetchCtx, &rcnpb.GetPeerMLKEMKeyRequest{
						NodeId:      nodeID,
						WgPublicKey: wgPub[:],
					})
					if fetchErr != nil {
						return nil, fetchErr
					}
					return resp.GetMlkemPublicKey(), nil
				},
				OnPSKUpdated: func(peerWGPub [32]byte, psk [32]byte) {
					if setErr := s.SetPeerPSK(peerWGPub, psk); setErr != nil {
						logger.Warn("apply negotiated PQ PSK", "err", setErr)
					}
				},
			}
			if relayFallback != nil {
				pqCfg.SendPacket = func(peerWGPub [32]byte, directAddr string, pkt []byte) error {
					relayPeersMu.Lock()
					knownRelayPeers[peerWGPub] = struct{}{}
					relayPeersMu.Unlock()

					prevMode := relayFallback.PathFor(peerWGPub)
					directSend := func(addr string, payload []byte) error {
						udpAddr, resolveErr := net.ResolveUDPAddr("udp", addr)
						if resolveErr != nil {
							return resolveErr
						}
						_, writeErr := pqConn.WriteTo(payload, udpAddr)
						return writeErr
					}
					_, sendErr := relayFallback.SendToPeer(peerWGPub, directAddr, directSend, pkt)
					newMode := relayFallback.PathFor(peerWGPub)
					needReapply := newMode != prevMode
					if newMode == traversal.PathBlindRelay && wgBridge != nil {
						wgBridge.TouchPeer(peerWGPub)
						if _, hasBridge := wgBridge.PeerEndpoint(peerWGPub); !hasBridge {
							needReapply = true
						}
					} else if newMode != prevMode && newMode == traversal.PathDirect && wgBridge != nil {
						wgBridge.RemovePeer(peerWGPub)
					}
					if needReapply && s != nil {
						if reapplyErr := s.ReapplyPeers(); reapplyErr != nil {
							logger.Warn("reapply WireGuard peer endpoints after path switch", "err", reapplyErr)
						}
					}
					return sendErr
				}
			}

			pqd, err = pqdaemon.New(pqCfg)
			if err != nil {
				return fmt.Errorf("initialize PQ PSK daemon: %w", err)
			}
		}

		pruneRelayState := func(kt *rcnpb.KeyTable) {
			if relayFallback != nil {
				allowed := make(map[[32]byte]struct{})
				ks := keySyncerRef.Load()
				if kt != nil {
					for _, p := range kt.Peers {
						if p == nil || len(p.WgPublicKey) != keytable.WGKeySize {
							continue
						}
						var pub [32]byte
						copy(pub[:], p.WgPublicKey)
						if pub == selfPub {
							continue
						}
						if ks != nil && !ks.IsAuthorizedPeer(pub) {
							continue
						}
						allowed[pub] = struct{}{}
					}
				}
				relayPeersMu.Lock()
				for pub := range knownRelayPeers {
					if _, ok := allowed[pub]; !ok {
						relayFallback.RemovePeer(pub)
						delete(knownRelayPeers, pub)
					}
				}
				for pub := range allowed {
					knownRelayPeers[pub] = struct{}{}
				}
				relayPeersMu.Unlock()
			}
			if wgBridge != nil {
				if kt == nil {
					wgBridge.PurgeAll()
				} else {
					wgBridge.PruneUnauthorized()
				}
			}
		}

		syncerCfg.OnKeyTableApplied = func(kt *rcnpb.KeyTable) {
			if pqd != nil {
				if updErr := pqd.UpdateKeyTable(kt); updErr != nil {
					logger.Warn("update PQ PSK daemon key table", "err", updErr)
				} else {
					var isAuthorized func([keytable.WGKeySize]byte) bool
					if ks := keySyncerRef.Load(); ks != nil {
						isAuthorized = ks.IsAuthorizedPeer
					}
					pqRegisteredPeers.Store(int64(countPQRegisteredPeers(kt, selfPub, isAuthorized)))
				}
			} else {
				pqRegisteredPeers.Store(0)
			}
			pruneRelayState(kt)
		}
		syncerCfg.OnLeaseExpired = func() {
			pqRegisteredPeers.Store(0)
			if pqd != nil {
				pqd.PurgeAll()
			}
			pruneRelayState(nil)
		}
		syncerCfg.OnSelfRevoked = func() {
			pqRegisteredPeers.Store(0)
			if pqd != nil {
				pqd.PurgeAll()
			}
			pruneRelayState(nil)
		}

		s, err = syncer.New(syncerCfg)
		if err != nil {
			return fmt.Errorf("initialize keytable syncer: %w", err)
		}
		keySyncer = s
		keySyncerRef.Store(s)
		syncProvider = s

		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			if runErr := s.Run(runCtx); runErr != nil && !errors.Is(runErr, context.Canceled) {
				logger.Error("keytable syncer exited with error", "err", runErr)
			}
		}()

		if pqd != nil {
			syncWG.Add(1)
			go func() {
				defer syncWG.Done()
				if pqErr := pqd.Serve(runCtx, pqConn); pqErr != nil && !errors.Is(pqErr, context.Canceled) {
					logger.Error("PQ PSK daemon exited with error", "err", pqErr)
				}
			}()
			logger.Info("started PQ PSK UDP daemon",
				"pq_listen", pqConn.LocalAddr().String(),
				"pq_rotate_interval", cfg.pqRotateInterval,
				"mlkem_fingerprint", mlkemKP.FingerprintBase64(),
			)
		}

		if relayFallback != nil {
			syncWG.Add(1)
			go func() {
				defer syncWG.Done()
				onPacket := func(sender [32]byte, payload []byte) ([]byte, error) {
					if len(payload) >= 4 && string(payload[:4]) == "RCNP" {
						if pqd != nil {
							return pqd.HandleRelayedPacket(sender, payload)
						}
						return nil, nil
					}
					if wgBridge != nil {
						if deliverErr := wgBridge.DeliverFromRelay(sender, payload); deliverErr != nil {
							return nil, deliverErr
						}
					}
					return nil, nil
				}
				if relayErr := relayFallback.Run(runCtx, onPacket); relayErr != nil && !errors.Is(relayErr, context.Canceled) {
					logger.Error("blind relay fallback exited with error", "err", relayErr)
				}
			}()
			logger.Info("started blind relay fallback", "relay_addr", cfg.relayAddr)
		}

		if wgBridge != nil {
			syncWG.Add(1)
			go func() {
				defer syncWG.Done()
				ticker := time.NewTicker(wgBridgePruneInterval)
				defer ticker.Stop()
				for {
					select {
					case <-runCtx.Done():
						return
					case <-ticker.C:
						if evicted := wgBridge.PruneIdle(); evicted > 0 {
							logger.Info("pruned idle WireGuard relay bridge sockets", "evicted", evicted)
						}
					case <-wgBridgeReapplyCh:
						if runCtx.Err() != nil {
							return
						}
						if ks := keySyncerRef.Load(); ks != nil {
							if reapplyErr := ks.ReapplyPeers(); reapplyErr != nil {
								logger.Warn("reapply WireGuard peer endpoints after relay bridge eviction", "err", reapplyErr)
							}
						}
					}
				}
			}()
		}

		logger.Info("started coordination keytable syncer",
			"coord_addr", cfg.coordAddr,
			"coord_key_id", pubKey.KeyID,
			"wg_listen_port", wgListenPort,
			"use_mock_backends", cfg.useMockBackends,
		)
	} else if cfg.coordPubFile != "" {
		pubKey, err := keytable.LoadPublicKeyV1(cfg.coordPubFile)
		if err != nil {
			return fmt.Errorf("load pinned coord public key %q: %w", cfg.coordPubFile, err)
		}
		verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, pubKey)
		if err != nil {
			return fmt.Errorf("initialize keytable verifier: %w", err)
		}
		coordVerifier = verifier
		coordKeyID = pubKey.KeyID
		logger.Info("coordination sync disabled: --coord-addr is empty (loaded --coord-pub-file for OTA verification fallback)",
			"coord_pub_file", cfg.coordPubFile,
			"coord_key_id", coordKeyID,
		)
	}

	if cfg.stunAddr != "" {
		stunRefresher, err = traversal.NewSTUNRefresher(traversal.STUNConfig{
			STUNAddr:       cfg.stunAddr,
			CoordClient:    coordClient,
			Interval:       cfg.stunInterval,
			AdvertisedPort: wgListenPort,
			DiscoverFn:     cfg.stunDiscoverFn,
		})
		if err != nil {
			return fmt.Errorf("initialize STUN underlay refresher: %w", err)
		}
		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			if stunErr := stunRefresher.Run(runCtx); stunErr != nil && !errors.Is(stunErr, context.Canceled) {
				logger.Error("STUN underlay refresher exited with error", "err", stunErr)
			}
		}()
		logger.Info("started STUN underlay refresher",
			"stun_addr", cfg.stunAddr,
			"stun_interval", cfg.stunInterval,
		)
	}

	if stunRefresher != nil || relayFallback != nil {
		traversalProvider = &traversal.CombinedStatusProvider{
			STUN:  stunRefresher,
			Relay: relayFallback,
		}
	}

	probePingFn := cfg.probePingFn
	if probePingFn == nil && cfg.useMockBackends {
		probePingFn = func(context.Context, string) bool { return true }
	}
	probeCounterFn := cfg.probeCounterFn
	if probeCounterFn == nil && !cfg.useMockBackends && cfg.natTable != "" {
		probeCounterFn = probe.NFTablesCounterFn(cfg.natTable)
	}
	allocProber := probe.New(probe.Config{
		MappingsProvider: func() []wireguard.NATMapping {
			mappings, loadErr := controllers.LoadNATMappings(database)
			if loadErr != nil {
				logger.Warn("load NAT mappings for allocation prober", "err", loadErr)
				return nil
			}
			return mappings
		},
		PingFn:    probePingFn,
		CounterFn: probeCounterFn,
		Interval:  cfg.probeInterval,
	})
	syncWG.Add(1)
	go func() {
		defer syncWG.Done()
		if probeErr := allocProber.Run(runCtx); probeErr != nil && !errors.Is(probeErr, context.Canceled) {
			logger.Error("allocation prober exited with error", "err", probeErr)
		}
	}()

	otaUpdater, err := prepareSignedOTAUpdater(logger, cfg, coordVerifier, coordKeyID)
	if err != nil {
		return err
	}

	server := &http.Server{
		Handler: newRouter(routerDeps{
			database:           database,
			syncProvider:       syncProvider,
			traversalProvider:  traversalProvider,
			allocStatsProvider: allocProber,
			pqRegisteredPeersProvider: controllers.PQRegisteredPeersFunc(func() int {
				return int(pqRegisteredPeers.Load())
			}),
			natBackend:    natBackend,
			wgBackend:     wgBackend,
			dnsZone:       dnsZone,
			dnsDomain:     dnsDomain,
			ipAllocClient: ipAllocClient,
		}),
		Addr:         cfg.listen,
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}

	lis, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", cfg.listen, err)
	}

	if cfg.confirmBoot {
		if cfg.ubootDatPath == "" {
			logger.Error("confirm A/B boot requested with empty --uboot-dat; disabling --ota-auto-apply")
			otaUpdater.disableAutoApply()
		} else {
			cmdlinePath := cfg.cmdlinePath
			if cmdlinePath == "" {
				cmdlinePath = "/proc/cmdline"
			}
			remountRW, remountRO := bootRemountFuncs(cfg)
			if confirmErr := updater.ConfirmBootSerializedForSlot(cmdlinePath, cfg.ubootDatPath, remountRW, remountRO); confirmErr != nil {
				logger.Error("confirm A/B boot failed; disabling --ota-auto-apply", "uboot_dat", cfg.ubootDatPath, "cmdline", cmdlinePath, "err", confirmErr)
				otaUpdater.disableAutoApply()
			} else {
				logger.Info("confirmed A/B boot", "uboot_dat", cfg.ubootDatPath, "cmdline", cmdlinePath)
			}
		}
	}

	otaUpdater.start(runCtx, logger, &syncWG)

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- server.Serve(lis)
	}()

	logger.Info("RCN Endpoint HTTP server listening",
		"version", endpointVersion(),
		"addr", lis.Addr().String(),
		"use_mock_backends", cfg.useMockBackends,
	)

	var serveErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down RCN Endpoint")
		cancelRun()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
		if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
			logger.Warn("HTTP server shutdown error", "err", shutdownErr)
		}
		shutdownCancel()
		serveErr = <-serveErrCh
	case serveErr = <-serveErrCh:
		cancelRun()
	}

	syncWG.Wait()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("serve HTTP: %w", serveErr)
	}
	return nil
}

// isPQEligiblePeer reports whether p satisfies the same ML-KEM-1024 key
// registration eligibility checks enforced by pqdaemon.Daemon.UpdateKeyTable.
func isPQEligiblePeer(p *rcnpb.PeerRecord) bool {
	if p == nil || len(p.MlkemPubkeySha256) != sha256.Size {
		return false
	}
	switch {
	case len(p.MlkemPublicKey) == mlkem.EncapsulationKeySize1024:
		if _, err := mlkem.NewEncapsulationKey1024(p.MlkemPublicKey); err != nil {
			return false
		}
		sum := sha256.Sum256(p.MlkemPublicKey)
		return subtle.ConstantTimeCompare(sum[:], p.MlkemPubkeySha256) == 1
	case p.MlkemKeyRegistered && len(p.MlkemPublicKey) == 0:
		return true
	default:
		return false
	}
}

// countPQRegisteredPeers counts distinct authorized remote peers in kt that are
// eligible for ML-KEM-1024 PSK negotiation, returning 0 if selfPub is non-zero
// and absent from kt.
func countPQRegisteredPeers(kt *rcnpb.KeyTable, selfPub [keytable.WGKeySize]byte, isAuthorized func([keytable.WGKeySize]byte) bool) int {
	if kt == nil {
		return 0
	}
	selfPresent := selfPub == ([keytable.WGKeySize]byte{})
	seen := make(map[[keytable.WGKeySize]byte]struct{}, len(kt.Peers))
	count := 0
	for _, p := range kt.Peers {
		if p == nil || len(p.WgPublicKey) != keytable.WGKeySize {
			continue
		}
		var pub [keytable.WGKeySize]byte
		copy(pub[:], p.WgPublicKey)
		if pub == selfPub {
			selfPresent = true
			continue
		}
		if _, dup := seen[pub]; dup {
			continue
		}
		seen[pub] = struct{}{}
		if isAuthorized != nil && !isAuthorized(pub) {
			continue
		}
		if isPQEligiblePeer(p) {
			count++
		}
	}
	if !selfPresent {
		return 0
	}
	return count
}

func remountUboot(mode string) error {
	out, err := exec.Command("mount", "-o", "remount,"+mode, "/uboot").CombinedOutput()
	if err != nil {
		return fmt.Errorf("mount -o remount,%s /uboot: %w (%s)", mode, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func bootRemountFuncs(cfg endpointConfig) (func() error, func() error) {
	if cfg.remountBootRW != nil || cfg.remountBootRO != nil {
		return cfg.remountBootRW, cfg.remountBootRO
	}
	clean := filepath.Clean(cfg.ubootDatPath)
	if clean == "/uboot/uboot.dat" || strings.HasPrefix(clean, "/uboot/") {
		return func() error { return remountUboot("rw") }, func() error { return remountUboot("ro") }
	}
	return nil, nil
}

func readOSVersion(path string) string {
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				return trimmed
			}
		}
	}
	return endpointVersion()
}

func triggerSystemReboot() error {
	out, err := exec.Command("/sbin/reboot").CombinedOutput()
	if err != nil {
		return fmt.Errorf("/sbin/reboot: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type preparedOTAUpdater struct {
	cfg        updater.Config
	keyID      string
	autoReboot bool
}

func (p *preparedOTAUpdater) disableAutoApply() {
	if p == nil {
		return
	}
	p.cfg.AutoApply = false
	p.cfg.ABFlash = updater.ABFlashConfig{}
	p.cfg.ResolveABFlash = nil
	p.cfg.OnApplied = nil
	p.autoReboot = false
}

func (p *preparedOTAUpdater) start(ctx context.Context, logger *slog.Logger, wg *sync.WaitGroup) {
	if p == nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if otaErr := updater.Run(ctx, p.cfg); otaErr != nil && !errors.Is(otaErr, context.Canceled) {
			logger.Error("signed OTA updater exited with error", "err", otaErr)
		}
	}()

	logger.Info("started signed OTA updater",
		"update_url", p.cfg.ReleaseURL,
		"ota_key_id", p.keyID,
		"artifact_name", p.cfg.ArtifactName,
		"current_version", p.cfg.CurrentVersion,
		"auto_apply", p.cfg.AutoApply,
		"auto_reboot", p.cfg.AutoApply && p.autoReboot,
		"check_interval", p.cfg.PollInterval,
		"staging_dir", p.cfg.StagingDir,
	)
}

func prepareSignedOTAUpdater(
	logger *slog.Logger,
	cfg endpointConfig,
	coordVerifier *keytable.Verifier,
	coordKeyID string,
) (*preparedOTAUpdater, error) {
	otaPubFile := cfg.otaPubFile
	if otaPubFile == "" {
		otaPubFile = cfg.coordPubFile
	}
	if otaPubFile == "" {
		logger.Info("OTA updater disabled: no V1 public key file configured (--ota-pub-file / --coord-pub-file)")
		return nil, nil
	}
	if cfg.otaUpdateURL == "" {
		logger.Info("OTA updater disabled: empty --update-url")
		return nil, nil
	}

	var (
		otaVerifier *keytable.Verifier
		otaKeyID    string
	)
	if coordVerifier != nil && otaPubFile == cfg.coordPubFile {
		otaVerifier = coordVerifier
		otaKeyID = coordKeyID
	} else {
		pubKey, err := keytable.LoadPublicKeyV1(otaPubFile)
		if err != nil {
			return nil, fmt.Errorf("load pinned OTA public key %q: %w", otaPubFile, err)
		}
		verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, pubKey)
		if err != nil {
			return nil, fmt.Errorf("initialize OTA verifier: %w", err)
		}
		otaVerifier = verifier
		otaKeyID = pubKey.KeyID
	}

	artifactName := cfg.otaArtifactName
	if artifactName == "" {
		artifactName = "rcn_os_update.img.gz"
	}
	currentVersion := readOSVersion(cfg.otaOSVersionFile)
	stagingDir := filepath.Join(cfg.dataPath, "ota-staging")
	checkInterval := cfg.otaCheckInterval
	if checkInterval <= 0 {
		checkInterval = time.Hour
	}

	autoApply := cfg.otaAutoApply && !cfg.useMockBackends
	if cfg.otaAutoApply && cfg.useMockBackends {
		logger.Warn("--ota-auto-apply ignored in --use-mock-backends mode; staging updates only")
	}

	otaCfg := updater.Config{
		ReleaseURL:     cfg.otaUpdateURL,
		ArtifactName:   artifactName,
		CurrentVersion: currentVersion,
		StagingDir:     stagingDir,
		Verifier:       otaVerifier,
		Client:         cfg.otaHTTPClient,
		PollInterval:   checkInterval,
		AutoApply:      autoApply,
		OnStaged: func(manifest *updater.ReleaseManifest, stagedPath string) {
			logger.Info("OTA update verified and staged",
				"version", manifest.Version,
				"artifact", manifest.ArtifactName,
				"staged_path", stagedPath,
			)
			if cfg.onOTAStaged != nil {
				cfg.onOTAStaged(manifest, stagedPath)
			}
		},
	}

	if autoApply {
		if cfg.otaABFlashConfig != nil {
			abCfg := *cfg.otaABFlashConfig
			if abCfg.Verifier == nil {
				abCfg.Verifier = otaVerifier
			}
			otaCfg.ABFlash = abCfg
		} else {
			ubootPath := cfg.ubootDatPath
			if ubootPath == "" {
				ubootPath = "/uboot/uboot.dat"
			}
			cmdlinePath := cfg.cmdlinePath
			if cmdlinePath == "" {
				cmdlinePath = "/proc/cmdline"
			}
			remountRW, remountRO := bootRemountFuncs(endpointConfig{
				ubootDatPath:  ubootPath,
				remountBootRW: cfg.remountBootRW,
				remountBootRO: cfg.remountBootRO,
			})
			otaCfg.ResolveABFlash = func() (updater.ABFlashConfig, error) {
				return updater.ResolveLiveABFlashConfig(cmdlinePath, ubootPath, otaVerifier, remountRW, remountRO)
			}
		}
		otaCfg.OnApplied = func(version string) {
			logger.Info("OTA A/B update applied", "version", version)
			if cfg.onOTAApplied != nil {
				cfg.onOTAApplied(version)
			}
			if cfg.otaAutoReboot {
				rebootFn := cfg.otaRebootFn
				if rebootFn == nil {
					rebootFn = triggerSystemReboot
				}
				logger.Info("triggering system reboot after OTA A/B update", "version", version)
				if rebootErr := rebootFn(); rebootErr != nil {
					logger.Error("OTA auto-reboot failed", "version", version, "err", rebootErr)
				}
			}
		}
	}

	return &preparedOTAUpdater{
		cfg:        otaCfg,
		keyID:      otaKeyID,
		autoReboot: cfg.otaAutoReboot,
	}, nil
}

func startSignedOTAUpdater(
	ctx context.Context,
	logger *slog.Logger,
	wg *sync.WaitGroup,
	cfg endpointConfig,
	coordVerifier *keytable.Verifier,
	coordKeyID string,
) error {
	prepared, err := prepareSignedOTAUpdater(logger, cfg, coordVerifier, coordKeyID)
	if err != nil {
		return err
	}
	prepared.start(ctx, logger, wg)
	return nil
}

func main() {
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("RCN Endpoint starting", "version", endpointVersion())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	updateURL := *updater.Flag_UpdateUrl
	if *flagUseMockBackends {
		updateURLSet := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "update-url" {
				updateURLSet = true
			}
		})
		if !updateURLSet {
			updateURL = ""
		}
	}

	cfg := endpointConfig{
		listen:           *flagListen,
		dataPath:         *flagDataPath,
		coordAddr:        *flagCoordAddr,
		coordPubFile:     *flagCoordPubFile,
		wgIface:          *flagWGIface,
		wgListenPort:     *flagWGListenPort,
		wgSyncDebounce:   *flagWGSyncDebounce,
		lazyKeepalive:    *flagLazyKeepalive,
		lazyPQRotation:   *flagLazyPQRotation,
		deltaSync:        *flagDeltaSync,
		lanIface:         *flagLANIface,
		natTable:         *flagNATTable,
		pqListen:         *flagPQListen,
		pqRotateInterval: *flagPQRotateInterval,
		dnsListen:        *flagDNSListen,
		dnsDomain:        *flagDNSDomain,
		upstreamDNS:      *flagUpstreamDNS,
		stunAddr:         *flagSTUNAddr,
		stunInterval:     *flagSTUNInterval,
		relayAddr:        *flagRelayAddr,
		tlsCA:            *flagTLSCA,
		tlsCert:          *flagTLSCert,
		tlsKey:           *flagTLSKey,
		tlsServerName:    *flagTLSServerName,
		cmdlinePath:      "/proc/cmdline",
		ubootDatPath:     *flagUbootDat,
		confirmBoot:      *flagConfirmBoot,
		otaUpdateURL:     updateURL,
		otaPubFile:       *flagOTAPubFile,
		otaArtifactName:  *flagOTAArtifactName,
		otaOSVersionFile: *flagOTAOSVersionFile,
		otaAutoApply:     *flagOTAAutoApply,
		otaAutoReboot:    *flagOTAAutoReboot,
		otaCheckInterval: *flagOTACheckInterval,
		useMockBackends:  *flagUseMockBackends,
	}
	if err := run(ctx, logger, cfg); err != nil {
		logger.Error("RCN Endpoint exited with error", "err", err)
		os.Exit(1)
	}
}
