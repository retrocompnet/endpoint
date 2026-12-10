package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"retrocomp.network/coord/auth"
	"retrocomp.network/coord/server"
	"retrocomp.network/coord/store"
	"retrocomp.network/coord/stun"
	"retrocomp.network/endpoint/controllers"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/probe"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/updater"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	rcndns "retrocomp.network/pkg/dns"
	"retrocomp.network/pkg/keytable"
	"retrocomp.network/relay"
)

func startFunctionalEndpoint(t *testing.T) (*httptest.Server, *db.Database, *nat.MemoryBackend) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New(%q) error: %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	natBackend := nat.NewMemoryBackend()
	srv := httptest.NewServer(newRouter(routerDeps{
		database:   database,
		natBackend: natBackend,
	}))
	t.Cleanup(srv.Close)
	return srv, database, natBackend
}

func httpGetBody(t *testing.T, client *http.Client, url string) (int, http.Header, []byte) {
	t.Helper()

	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %q error: %v", url, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read body for GET %q: %v", url, readErr)
	}
	if closeErr != nil {
		t.Errorf("close body for GET %q: %v", url, closeErr)
	}
	return resp.StatusCode, resp.Header, body
}

func httpPostJSON(t *testing.T, client *http.Client, url, payload string) (int, http.Header, []byte) {
	t.Helper()

	resp, err := client.Post(url, "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("POST %q error: %v", url, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read body for POST %q: %v", url, readErr)
	}
	if closeErr != nil {
		t.Errorf("close body for POST %q: %v", url, closeErr)
	}
	return resp.StatusCode, resp.Header, body
}

func TestEndpointHTTPFunctional(t *testing.T) {
	t.Parallel()

	srv, database, natBackend := startFunctionalEndpoint(t)
	client := srv.Client()

	const initialPubKey = "rcn-wg-pubkey-initial-001"
	if err := database.PutKey("first_run", true); err != nil {
		t.Fatalf("PutKey(first_run) error: %v", err)
	}
	if err := database.PutKey("wg0.public_key", initialPubKey); err != nil {
		t.Fatalf("PutKey(wg0.public_key) error: %v", err)
	}

	t.Run("dashboard_root", func(t *testing.T) {
		code, hdr, body := httpGetBody(t, client, srv.URL+"/")
		if code != http.StatusOK {
			t.Fatalf("GET / status = %d, want %d; body=%q", code, http.StatusOK, string(body))
		}
		if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("GET / Content-Type = %q, want text/html prefix", ct)
		}
		html := string(body)
		if !strings.Contains(html, "Retrocomp Network Endpoint") {
			t.Errorf("GET / HTML missing title %q", "Retrocomp Network Endpoint")
		}
		if !strings.Contains(html, initialPubKey) {
			t.Errorf("GET / HTML missing public key %q", initialPubKey)
		}
	})

	t.Run("api_health", func(t *testing.T) {
		code, hdr, body := httpGetBody(t, client, srv.URL+"/api/v1/health")
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/health status = %d, want %d; body=%q", code, http.StatusOK, string(body))
		}
		if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET /api/v1/health Content-Type = %q, want application/json", ct)
		}
		var resp struct {
			Ok             bool
			CpuUsedPercent int
			MemUsedPercent int
			TxBytes        uint64
			RxBytes        uint64
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatalf("decode /api/v1/health JSON: %v (body=%q)", err, string(body))
		}
		if !resp.Ok {
			t.Errorf("GET /api/v1/health Ok = false, want true")
		}
	})

	t.Run("api_status_and_updates", func(t *testing.T) {
		type statusResp struct {
			CpuUsagePercent int
			FirstTimeSetup  bool
			PublicKey       string
		}

		code, hdr, body := httpGetBody(t, client, srv.URL+"/api/v1/status")
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/status status = %d, want %d; body=%q", code, http.StatusOK, string(body))
		}
		if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET /api/v1/status Content-Type = %q, want application/json", ct)
		}
		var got statusResp
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode /api/v1/status JSON: %v", err)
		}
		if !got.FirstTimeSetup || got.PublicKey != initialPubKey {
			t.Errorf("GET /api/v1/status = %+v, want FirstTimeSetup=true PublicKey=%q", got, initialPubKey)
		}

		// Update SQLite values and verify GET /api/v1/status reflects the changes.
		const rotatedPubKey = "rcn-wg-pubkey-rotated-002"
		if err := database.PutKey("first_run", false); err != nil {
			t.Fatalf("PutKey(first_run=false) error: %v", err)
		}
		if err := database.PutKey("wg0.public_key", rotatedPubKey); err != nil {
			t.Fatalf("PutKey(wg0.public_key=rotated) error: %v", err)
		}

		code, _, body = httpGetBody(t, client, srv.URL+"/api/v1/status")
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/status (after PutKey) status = %d, want %d", code, http.StatusOK)
		}
		var updated statusResp
		if err := json.Unmarshal(body, &updated); err != nil {
			t.Fatalf("decode updated /api/v1/status JSON: %v", err)
		}
		if updated.FirstTimeSetup || updated.PublicKey != rotatedPubKey {
			t.Errorf("GET /api/v1/status (after PutKey) = %+v, want FirstTimeSetup=false PublicKey=%q", updated, rotatedPubKey)
		}
	})

	t.Run("api_settings_and_ui_pages", func(t *testing.T) {
		// Reject unknown setting key with HTTP 400.
		code, _, body := httpPostJSON(t, client, srv.URL+"/api/v1/settings", `{"evil_key":"nope"}`)
		if code != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/settings (unknown) status = %d, want %d; body=%q", code, http.StatusBadRequest, string(body))
		}

		// Update allowlisted settings.
		code, _, body = httpPostJSON(t, client, srv.URL+"/api/v1/settings", `{"mgmt_ip":"10.253.0.10","lan_mode":"nat","dns_zone":"home.rcn."}`)
		if code != http.StatusOK {
			t.Fatalf("POST /api/v1/settings status = %d, want %d; body=%q", code, http.StatusOK, string(body))
		}
		var settingsResp map[string]string
		if err := json.Unmarshal(body, &settingsResp); err != nil {
			t.Fatalf("decode POST /api/v1/settings: %v", err)
		}
		if settingsResp["mgmt_ip"] != "10.253.0.10" || settingsResp["lan_mode"] != "nat" || settingsResp["dns_zone"] != "home.rcn." {
			t.Fatalf("POST /api/v1/settings = %+v, want updated values", settingsResp)
		}

		// Verify GET /api/v1/settings returns persisted values.
		code, _, body = httpGetBody(t, client, srv.URL+"/api/v1/settings")
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/settings status = %d, want %d", code, http.StatusOK)
		}
		var gotSettings map[string]string
		if err := json.Unmarshal(body, &gotSettings); err != nil {
			t.Fatalf("decode GET /api/v1/settings: %v", err)
		}
		if gotSettings["dns_zone"] != "home.rcn." || gotSettings["mgmt_ip"] != "10.253.0.10" {
			t.Errorf("GET /api/v1/settings = %+v, want mgmt_ip=10.253.0.10 dns_zone=home.rcn.", gotSettings)
		}

		// Verify /dns and /settings HTML pages render updated config.
		code, hdr, body := httpGetBody(t, client, srv.URL+"/dns")
		if code != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
			t.Fatalf("GET /dns = (%d, %q), want (200, text/html)", code, hdr.Get("Content-Type"))
		}
		if !strings.Contains(string(body), "home.rcn.") || !strings.Contains(string(body), "10.254.254.253") {
			t.Errorf("GET /dns missing expected zone or DNS server IP")
		}

		code, hdr, body = httpGetBody(t, client, srv.URL+"/settings")
		if code != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
			t.Fatalf("GET /settings = (%d, %q), want (200, text/html)", code, hdr.Get("Content-Type"))
		}
		if !strings.Contains(string(body), "10.253.0.10") || !strings.Contains(string(body), "home.rcn.") {
			t.Errorf("GET /settings missing expected settings")
		}
	})

	t.Run("api_nat_ip_page_and_metrics", func(t *testing.T) {
		// Reject non-client-subnet overlay IP with HTTP 400.
		code, _, body := httpPostJSON(t, client, srv.URL+"/api/v1/nat", `[{"overlay_client_ip":"10.253.0.9","local_lan_ip":"192.168.1.9"}]`)
		if code != http.StatusBadRequest {
			t.Fatalf("POST /api/v1/nat (non-client IP) status = %d, want %d; body=%q", code, http.StatusBadRequest, string(body))
		}

		// Apply two valid 1:1 NAT mappings.
		code, _, body = httpPostJSON(t, client, srv.URL+"/api/v1/nat", `[{"overlay_client_ip":"10.128.0.20","local_lan_ip":"192.168.1.20"},{"overlay_client_ip":"10.128.0.10","local_lan_ip":"192.168.1.10"}]`)
		if code != http.StatusOK {
			t.Fatalf("POST /api/v1/nat status = %d, want %d; body=%q", code, http.StatusOK, string(body))
		}
		if natBackend.ApplyCount() != 1 || len(natBackend.Mappings()) != 2 {
			t.Fatalf("natBackend = (apply=%d, len=%d), want (1, 2)", natBackend.ApplyCount(), len(natBackend.Mappings()))
		}

		// GET /api/v1/nat returns sorted mappings.
		code, _, body = httpGetBody(t, client, srv.URL+"/api/v1/nat")
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/nat status = %d, want %d", code, http.StatusOK)
		}
		var mappings []controllers.NATMappingJSON
		if err := json.Unmarshal(body, &mappings); err != nil {
			t.Fatalf("decode GET /api/v1/nat: %v", err)
		}
		want := []controllers.NATMappingJSON{
			{OverlayClientIP: "10.128.0.10", LocalLANIP: "192.168.1.10"},
			{OverlayClientIP: "10.128.0.20", LocalLANIP: "192.168.1.20"},
		}
		if !slices.Equal(mappings, want) {
			t.Fatalf("GET /api/v1/nat = %+v, want %+v", mappings, want)
		}

		// /ip page renders configured NAT mappings.
		code, hdr, body := httpGetBody(t, client, srv.URL+"/ip")
		if code != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
			t.Fatalf("GET /ip = (%d, %q), want (200, text/html)", code, hdr.Get("Content-Type"))
		}
		if !strings.Contains(string(body), "10.128.0.10") || !strings.Contains(string(body), "192.168.1.20") {
			t.Errorf("GET /ip missing configured NAT mappings")
		}

		// /metrics exports rcn_up 1 and rcn_nat_mapping_count 2.
		code, hdr, body = httpGetBody(t, client, srv.URL+"/metrics")
		if code != http.StatusOK {
			t.Fatalf("GET /metrics status = %d, want %d", code, http.StatusOK)
		}
		if ct := hdr.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
			t.Errorf("GET /metrics Content-Type = %q, want text/plain; version=0.0.4; charset=utf-8", ct)
		}
		metricsText := string(body)
		for _, line := range []string{"rcn_up 1", "rcn_nat_mapping_count 2"} {
			if !strings.Contains(metricsText, line+"\n") {
				t.Errorf("GET /metrics missing %q:\n%s", line, metricsText)
			}
		}
	})

	t.Run("static_base_css", func(t *testing.T) {
		code, _, body := httpGetBody(t, client, srv.URL+"/static/css/base.css")
		if code != http.StatusOK {
			t.Fatalf("GET /static/css/base.css status = %d, want %d", code, http.StatusOK)
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			t.Error("GET /static/css/base.css returned empty CSS body")
		}
	})

	t.Run("static_htmx_js", func(t *testing.T) {
		code, _, body := httpGetBody(t, client, srv.URL+"/static/js/htmx.min.js")
		if code != http.StatusOK {
			t.Fatalf("GET /static/js/htmx.min.js status = %d, want %d", code, http.StatusOK)
		}
		if len(body) == 0 || !strings.Contains(string(body), "htmx") {
			t.Errorf("GET /static/js/htmx.min.js returned unexpected body len=%d", len(body))
		}
	})

	t.Run("api_nonexistent_404", func(t *testing.T) {
		code, _, _ := httpGetBody(t, client, srv.URL+"/api/v1/nonexistent")
		if code != http.StatusNotFound {
			t.Errorf("GET /api/v1/nonexistent status = %d, want %d", code, http.StatusNotFound)
		}
	})
}

type functionalClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *functionalClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *functionalClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type functionalNoopAuth struct{}

func (functionalNoopAuth) AuthenticateNode(_ context.Context) (uint64, error) {
	return 0, errors.New("unauthenticated")
}

func TestEndpointLiveSyncAndPeersAPI(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const leaseTTL = 30 * time.Minute
	clk := &functionalClock{now: time.Unix(1_700_000_000, 0).UTC()}

	signer, err := keytable.GenerateSignerV1("coord-functional-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	coordStore, err := store.NewMemoryStore(signer, leaseTTL, clk.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	coordSrv, err := server.New(coordStore, functionalNoopAuth{}, server.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if serveErr := grpcServer.Serve(lis); serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			return
		}
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		grpcServer.Stop()
		_ = lis.Close() // Best-effort cleanup on dial failure.
		<-serveDone
		t.Fatalf("grpc.NewClient() error: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("conn.Close() error: %v", err)
		}
		grpcServer.GracefulStop()
		if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("lis.Close() error: %v", err)
		}
		<-serveDone
	})

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New() error: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	backend := wireguard.NewMemoryBackend()
	selfPub, err := backend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}

	s, err := syncer.New(syncer.Config{
		Client:           rcnpb.NewCoordinationClient(conn),
		Verifier:         verifier,
		Backend:          backend,
		DB:               database,
		SelfPubKey:       selfPub,
		Now:              clk.Now,
		WatchdogInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	natBackend := nat.NewMemoryBackend()
	httpSrv := httptest.NewServer(newRouter(routerDeps{
		database:     database,
		syncProvider: s,
		natBackend:   natBackend,
	}))
	t.Cleanup(httpSrv.Close)
	httpClient := httpSrv.Client()

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	// Enroll self (node 1) and remote peer (node 2) + allocate client IP for node 2 -> epoch 3.
	if _, err := coordStore.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := coordStore.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.2", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if _, err := coordStore.AllocateClientIP(2, keytable.IPv4(10, 128, 0, 1)); err != nil {
		t.Fatalf("AllocateClientIP(2) error: %v", err)
	}
	if err := s.WaitForEpoch(ctx, 3); err != nil {
		t.Fatalf("WaitForEpoch(3) error: %v", err)
	}

	// Configure a local 1:1 NAT mapping via HTTP API so /metrics and /ip include it.
	code, _, body := httpPostJSON(t, httpClient, httpSrv.URL+"/api/v1/nat", `[{"overlay_client_ip":"10.128.0.50","local_lan_ip":"192.168.50.10"}]`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/nat status = %d, want %d; body=%q", code, http.StatusOK, string(body))
	}

	type liveStatusResp struct {
		SyncEpoch          uint64 `json:"sync_epoch"`
		PeerCount          int    `json:"peer_count"`
		LeaseExpired       bool   `json:"lease_expired"`
		LeaseExpiresAtUnix int64  `json:"lease_expires_at_unix"`
		CoordConnected     bool   `json:"coord_connected"`
	}
	type peerResp struct {
		NodeID       uint64   `json:"node_id"`
		PublicKeyB64 string   `json:"public_key_b64"`
		AllowedIPs   []string `json:"allowed_ips"`
		Endpoints    []string `json:"endpoints"`
		RelayRegion  string   `json:"relay_region"`
	}

	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/api/v1/status")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/status code = %d, want %d", code, http.StatusOK)
	}
	var st liveStatusResp
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("unmarshal /api/v1/status: %v", err)
	}
	if st.SyncEpoch != 3 || st.PeerCount != 1 || st.LeaseExpired || st.LeaseExpiresAtUnix == 0 || !st.CoordConnected {
		t.Fatalf("GET /api/v1/status = %+v, want sync_epoch=3 peer_count=1 lease_expired=false lease_expires_at_unix>0 coord_connected=true", st)
	}

	// Verify /metrics reflects live sync epoch, peer count, connected stream, unexpired lease, and NAT mapping count.
	code, hdr, body := httpGetBody(t, httpClient, httpSrv.URL+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("GET /metrics code = %d, want %d", code, http.StatusOK)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("GET /metrics Content-Type = %q, want text/plain; version=0.0.4; charset=utf-8", ct)
	}
	metricsText := string(body)
	for _, wantLine := range []string{
		"rcn_up 1",
		"rcn_sync_epoch 3",
		"rcn_peer_count 1",
		"rcn_lease_expired 0",
		"rcn_coord_connected 1",
		"rcn_nat_mapping_count 1",
	} {
		if !strings.Contains(metricsText, wantLine+"\n") {
			t.Errorf("GET /metrics (live) missing %q in:\n%s", wantLine, metricsText)
		}
	}

	// Verify /ip renders both the live peer client IP and local NAT mapping.
	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/ip")
	if code != http.StatusOK {
		t.Fatalf("GET /ip code = %d, want %d", code, http.StatusOK)
	}
	if !strings.Contains(string(body), "10.128.0.1") || !strings.Contains(string(body), "10.128.0.50") {
		t.Errorf("GET /ip missing peer client IP or local NAT mapping")
	}

	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/api/v1/peers")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/peers code = %d, want %d", code, http.StatusOK)
	}
	var peers []peerResp
	if err := json.Unmarshal(body, &peers); err != nil {
		t.Fatalf("unmarshal /api/v1/peers: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("len(/api/v1/peers) = %d, want 1", len(peers))
	}
	wantKeyB64 := base64.StdEncoding.EncodeToString(peerPub[:])
	if peers[0].NodeID != 2 || peers[0].PublicKeyB64 != wantKeyB64 || peers[0].RelayRegion != "us-west" {
		t.Errorf("peer[0] = %+v, want node_id=2 key=%q region=us-west", peers[0], wantKeyB64)
	}
	wantAllowed := []string{"10.253.0.2", "10.128.0.1"}
	if !slices.Equal(peers[0].AllowedIPs, wantAllowed) {
		t.Errorf("peer[0].allowed_ips = %v, want %v", peers[0].AllowedIPs, wantAllowed)
	}
	wantEndpoints := []string{"198.51.100.2:51820"}
	if !slices.Equal(peers[0].Endpoints, wantEndpoints) {
		t.Errorf("peer[0].endpoints = %v, want %v", peers[0].Endpoints, wantEndpoints)
	}

	// Partition syncer, advance clock past lease expiry, and trigger CheckLease.
	runCancel()
	<-runDone

	clk.Advance(leaseTTL + time.Second)
	expired, err := s.CheckLease()
	if err != nil || !expired {
		t.Fatalf("CheckLease() = (%v, %v), want (true, nil)", expired, err)
	}

	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/api/v1/status")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/status (expired) code = %d, want %d", code, http.StatusOK)
	}
	var expiredStatus liveStatusResp
	if err := json.Unmarshal(body, &expiredStatus); err != nil {
		t.Fatalf("unmarshal expired /api/v1/status: %v", err)
	}
	if !expiredStatus.LeaseExpired || expiredStatus.PeerCount != 0 {
		t.Fatalf("GET /api/v1/status (expired) = %+v, want lease_expired=true peer_count=0", expiredStatus)
	}

	// Verify /metrics reflects lease expiry and peer purge fail-closed.
	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("GET /metrics (expired) code = %d, want %d", code, http.StatusOK)
	}
	expiredMetrics := string(body)
	for _, wantLine := range []string{
		"rcn_up 1",
		"rcn_sync_epoch 3",
		"rcn_peer_count 0",
		"rcn_lease_expired 1",
		"rcn_coord_connected 0",
		"rcn_nat_mapping_count 1",
	} {
		if !strings.Contains(expiredMetrics, wantLine+"\n") {
			t.Errorf("GET /metrics (expired) missing %q in:\n%s", wantLine, expiredMetrics)
		}
	}

	code, _, body = httpGetBody(t, httpClient, httpSrv.URL+"/api/v1/peers")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/peers (expired) code = %d, want %d", code, http.StatusOK)
	}
	if got := strings.TrimSpace(string(body)); got != "[]" {
		t.Fatalf("GET /api/v1/peers (expired) body = %q, want %q", got, "[]")
	}
}

func TestEndpointRunWithCoordAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("coord-run-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "coord-pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}

	coordStore, err := store.NewMemoryStore(signer, time.Hour, time.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	coordSrv, err := server.New(coordStore, functionalNoopAuth{})
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error: %v", err)
	}
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)
	grpcDone := make(chan struct{})
	go func() {
		defer close(grpcDone)
		_ = grpcServer.Serve(grpcLis) // Stops cleanly via GracefulStop in cleanup.
	}()
	t.Cleanup(func() {
		grpcServer.GracefulStop()
		<-grpcDone
	})

	// Pick a free loopback port for the endpoint HTTP server.
	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Validate mismatched coord flags fail fast.
	if err := run(t.Context(), logger, endpointConfig{
		listen:          httpAddr,
		dataPath:        t.TempDir(),
		coordAddr:       grpcLis.Addr().String(),
		useMockBackends: true,
	}); err == nil {
		t.Fatal("run() with --coord-addr but empty --coord-pub-file = nil, want error")
	}

	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:           httpAddr,
			dataPath:         t.TempDir(),
			coordAddr:        grpcLis.Addr().String(),
			coordPubFile:     pubPath,
			wgIface:          "wg0",
			lanIface:         "eth0",
			natTable:         "rcn_nat",
			pqListen:         "127.0.0.1:0",
			pqRotateInterval: time.Minute,
			useMockBackends:  true,
		})
	}()

	// Poll /metrics until the endpoint HTTP server is listening and connected.
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + httpAddr + "/metrics")
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close() // Best-effort close during readiness poll.
			if readErr == nil && resp.StatusCode == http.StatusOK &&
				strings.Contains(string(body), "rcn_coord_connected 1\n") &&
				strings.Contains(string(body), "rcn_pq_psk_peers 0\n") {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("endpoint failed to become ready and connect to coord within timeout")
	}

	// Verify /api/v1/status immediately exposes the ML-KEM-1024 fingerprint and pq_psk_peers.
	statusCode, _, statusBody := httpGetBody(t, client, "http://"+httpAddr+"/api/v1/status")
	if statusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET /api/v1/status status = %d, want %d", statusCode, http.StatusOK)
	}
	var statusResp struct {
		MLKEMFingerprint string `json:"mlkem_fingerprint"`
		PQPSKPeers       int    `json:"pq_psk_peers"`
	}
	if err := json.Unmarshal(statusBody, &statusResp); err != nil {
		cancel()
		t.Fatalf("unmarshal /api/v1/status: %v", err)
	}
	if len(statusResp.MLKEMFingerprint) != 44 {
		t.Errorf("GET /api/v1/status mlkem_fingerprint len = %d (%q), want 44", len(statusResp.MLKEMFingerprint), statusResp.MLKEMFingerprint)
	}
	if statusResp.PQPSKPeers != 0 {
		t.Errorf("GET /api/v1/status pq_psk_peers = %d, want 0", statusResp.PQPSKPeers)
	}

	cancel()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error after graceful cancellation: %v", err)
	}
}

func TestEndpointDNSAPIAndLiveUDP(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Start a central RCN DNS server to verify upstream forwarding as well.
	centralConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket(central DNS) error: %v", err)
	}
	centralSrv := rcndns.NewServer(rcndns.Config{Zone: rcndns.NewCentralRCNZone()})
	centralCtx, cancelCentral := context.WithCancel(ctx)
	var centralWG sync.WaitGroup
	centralWG.Add(1)
	go func() {
		defer centralWG.Done()
		_ = centralSrv.Serve(centralCtx, centralConn) // Exits cleanly on cancelCentral.
	}()
	t.Cleanup(func() {
		cancelCentral()
		if closeErr := centralConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("centralConn.Close() error: %v", closeErr)
		}
		centralWG.Wait()
	})

	// Pick a free loopback port for the endpoint HTTP server.
	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	dnsReady := make(chan string, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:          httpAddr,
			dataPath:        t.TempDir(),
			wgIface:         "wg0",
			lanIface:        "eth0",
			natTable:        "rcn_nat",
			dnsListen:       "127.0.0.1:0",
			dnsDomain:       "bob.user.i.retrocomp.network.",
			upstreamDNS:     centralConn.LocalAddr().String(),
			dnsReady:        dnsReady,
			useMockBackends: true,
		})
	}()

	var dnsAddr string
	select {
	case dnsAddr = <-dnsReady:
	case err := <-runErrCh:
		t.Fatalf("run() exited before DNS server started: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for endpoint DNS server")
	}

	// Wait for HTTP server readiness.
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, getErr := client.Get("http://" + httpAddr + "/api/v1/health")
		if getErr == nil {
			_ = resp.Body.Close() // Best-effort close during readiness poll.
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancelRun()
		t.Fatal("endpoint HTTP server failed to become ready within timeout")
	}

	// 1. GET /api/v1/dns initially returns empty JSON array.
	code, _, body := httpGetBody(t, client, "http://"+httpAddr+"/api/v1/dns")
	if code != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
		t.Fatalf("GET /api/v1/dns (initial) = (%d, %q), want (200, \"[]\")", code, string(body))
	}

	// 2. Reject invalid host label and non-client IP.
	code, _, _ = httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/dns", `[{"host":"-bad","address":"10.128.0.2"}]`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/dns (bad host) status = %d, want 400", code)
	}
	code, _, _ = httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/dns", `[{"host":"bbs","address":"10.253.0.2"}]`)
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/dns (non-client IP) status = %d, want 400", code)
	}

	// 3. POST valid local DNS A record and confirm GET returns it.
	code, _, body = httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/dns", `[{"host":"crystaldragon","address":"10.128.0.2"}]`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/dns status = %d, want 200; body=%q", code, string(body))
	}
	code, _, body = httpGetBody(t, client, "http://"+httpAddr+"/api/v1/dns")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/dns status = %d, want 200", code)
	}
	var records []controllers.DNSRecord
	if err := json.Unmarshal(body, &records); err != nil {
		t.Fatalf("unmarshal GET /api/v1/dns: %v", err)
	}
	wantRecords := []controllers.DNSRecord{{Host: "crystaldragon", Address: "10.128.0.2"}}
	if !slices.Equal(records, wantRecords) {
		t.Fatalf("GET /api/v1/dns = %+v, want %+v", records, wantRecords)
	}

	// 4. Live UDP DNS query resolves the posted A record immediately.
	ips, rcode, err := rcndns.QueryA(ctx, dnsAddr, "crystaldragon.bob.user.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(crystaldragon) error: %v", err)
	}
	if rcode != rcndns.RcodeNoError || !slices.Equal(ips, []uint32{keytable.IPv4(10, 128, 0, 2)}) {
		t.Fatalf("QueryA(crystaldragon) = (%v, %d), want ([10.128.0.2], NOERROR)", ips, rcode)
	}

	// 5. Non-local service query forwards upstream to central RCN DNS.
	ips, rcode, err = rcndns.QueryA(ctx, dnsAddr, "mgmt.svc.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(mgmt) error: %v", err)
	}
	if rcode != rcndns.RcodeNoError || !slices.Equal(ips, []uint32{keytable.RPCServerIP}) {
		t.Fatalf("QueryA(mgmt) = (%v, %d), want ([%s], NOERROR)", ips, rcode, keytable.FormatIPv4(keytable.RPCServerIP))
	}

	cancelRun()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error after graceful cancellation: %v", err)
	}
}

func TestEndpointTraversalTelemetryAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Start a real loopback coord server.
	signer, err := keytable.GenerateSignerV1("coord-traversal-func-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "coord-pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}
	coordStore, err := store.NewMemoryStore(signer, time.Hour, time.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	coordSrv, err := server.New(coordStore, functionalNoopAuth{})
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}
	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(grpc) error: %v", err)
	}
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)
	grpcDone := make(chan struct{})
	go func() {
		defer close(grpcDone)
		// Stops cleanly via GracefulStop in cleanup.
		_ = grpcServer.Serve(grpcLis)
	}()
	t.Cleanup(func() {
		grpcServer.GracefulStop()
		<-grpcDone
	})

	// Start a real loopback STUN server.
	stunPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(stun) error: %v", err)
	}
	stunUDP, ok := stunPC.(*net.UDPConn)
	if !ok {
		_ = stunPC.Close() // Non-UDP listener cannot serve STUN.
		t.Fatal("ListenPacket(stun) did not return *net.UDPConn")
	}
	stunSrv := stun.NewServer()
	stunCtx, cancelSTUN := context.WithCancel(ctx)
	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		_ = stunSrv.Serve(stunCtx, stunUDP) // Exits cleanly on cancelSTUN.
	}()

	// Start a real loopback blind relay server.
	relayPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		cancelSTUN()
		_ = stunUDP.Close()
		bgWG.Wait()
		t.Fatalf("ListenPacket(relay) error: %v", err)
	}
	relaySrv, err := relay.NewServer(relay.Config{PeerTTL: time.Minute})
	if err != nil {
		cancelSTUN()
		_ = stunUDP.Close()
		_ = relayPC.Close()
		bgWG.Wait()
		t.Fatalf("relay.NewServer() error: %v", err)
	}
	relayCtx, cancelRelay := context.WithCancel(ctx)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		_ = relaySrv.Serve(relayCtx, relayPC) // Exits cleanly on cancelRelay.
	}()
	t.Cleanup(func() {
		cancelSTUN()
		cancelRelay()
		if closeErr := stunUDP.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("stunUDP.Close() error: %v", closeErr)
		}
		if closeErr := relayPC.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("relayPC.Close() error: %v", closeErr)
		}
		bgWG.Wait()
	})

	// Reserve an ephemeral loopback HTTP port for run().
	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:           httpAddr,
			dataPath:         t.TempDir(),
			coordAddr:        grpcLis.Addr().String(),
			coordPubFile:     pubPath,
			wgIface:          "wg0",
			lanIface:         "eth0",
			natTable:         "rcn_nat",
			pqListen:         "127.0.0.1:0",
			pqRotateInterval: time.Minute,
			stunAddr:         stunUDP.LocalAddr().String(),
			stunInterval:     200 * time.Millisecond,
			stunDiscoverFn: func(probeCtx context.Context, addr string) (netip.AddrPort, error) {
				discovered, err := stun.DiscoverUnderlay(probeCtx, addr)
				if err != nil {
					return netip.AddrPort{}, err
				}
				if discovered.Addr().IsLoopback() {
					return netip.AddrPortFrom(netip.MustParseAddr("198.51.100.42"), discovered.Port()), nil
				}
				return discovered, nil
			},
			relayAddr:       relayPC.LocalAddr().String(),
			useMockBackends: true,
		})
	}()

	// Poll /metrics until STUN discovery has completed and the blind relay is connected.
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	var lastMetrics string
	for time.Now().Before(deadline) {
		resp, getErr := client.Get("http://" + httpAddr + "/metrics")
		if getErr == nil {
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close() // Best-effort close during readiness poll.
			if readErr == nil && resp.StatusCode == http.StatusOK {
				lastMetrics = string(body)
				if strings.Contains(lastMetrics, "rcn_relay_connected 1\n") &&
					strings.Contains(lastMetrics, "rcn_relayed_packets_total 0\n") &&
					!strings.Contains(lastMetrics, "rcn_stun_discoveries 0\n") &&
					strings.Contains(lastMetrics, "rcn_stun_discoveries ") {
					ready = true
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancelRun()
		t.Fatalf("endpoint traversal metrics did not become ready within timeout; last /metrics:\n%s", lastMetrics)
	}

	// Verify /api/v1/status exposes stun_underlay, relay_connected, and relayed packet counters.
	code, _, body := httpGetBody(t, client, "http://"+httpAddr+"/api/v1/status")
	if code != http.StatusOK {
		cancelRun()
		t.Fatalf("GET /api/v1/status status = %d, want 200", code)
	}
	var st struct {
		STUNUnderlay       string `json:"stun_underlay"`
		RelayConnected     bool   `json:"relay_connected"`
		RelayedPacketsSent uint64 `json:"relayed_packets_sent"`
		RelayedPacketsRecv uint64 `json:"relayed_packets_recv"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		cancelRun()
		t.Fatalf("unmarshal /api/v1/status: %v", err)
	}
	if st.STUNUnderlay != "198.51.100.42:51820" {
		t.Errorf("GET /api/v1/status stun_underlay = %q, want %q", st.STUNUnderlay, "198.51.100.42:51820")
	}
	if !st.RelayConnected {
		t.Errorf("GET /api/v1/status relay_connected = false, want true")
	}
	if st.RelayedPacketsSent != 0 || st.RelayedPacketsRecv != 0 {
		t.Errorf("GET /api/v1/status relayed packets = (%d, %d), want (0, 0)", st.RelayedPacketsSent, st.RelayedPacketsRecv)
	}

	cancelRun()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error after graceful cancellation: %v", err)
	}
}

func TestEndpointFirstBootKeygenAndCoordMTLS(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("first_boot_without_coord_generates_both_keys", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		probeLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(probe) error: %v", err)
		}
		httpAddr := probeLis.Addr().String()
		if err := probeLis.Close(); err != nil {
			t.Fatalf("probeLis.Close() error: %v", err)
		}

		dataDir := t.TempDir()
		runCtx, cancelRun := context.WithCancel(ctx)
		defer cancelRun()

		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- run(runCtx, logger, endpointConfig{
				listen:   httpAddr,
				dataPath: dataDir,
				wgIface:  "wg0",
				lanIface: "eth0",
				natTable: "rcn_nat",
			})
		}()

		client := &http.Client{Timeout: time.Second}
		deadline := time.Now().Add(5 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			resp, getErr := client.Get("http://" + httpAddr + "/api/v1/health")
			if getErr == nil {
				_ = resp.Body.Close() // Best-effort close during readiness poll.
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !ready {
			cancelRun()
			t.Fatal("endpoint HTTP server failed to become ready")
		}

		code, _, body := httpGetBody(t, client, "http://"+httpAddr+"/api/v1/status")
		if code != http.StatusOK {
			cancelRun()
			t.Fatalf("GET /api/v1/status status = %d, want 200", code)
		}
		var st struct {
			PublicKey        string `json:"PublicKey"`
			MLKEMFingerprint string `json:"mlkem_fingerprint"`
		}
		if err := json.Unmarshal(body, &st); err != nil {
			cancelRun()
			t.Fatalf("unmarshal /api/v1/status: %v", err)
		}
		if len(st.PublicKey) != 44 {
			t.Errorf("PublicKey len = %d (%q), want 44", len(st.PublicKey), st.PublicKey)
		}
		if len(st.MLKEMFingerprint) != 44 {
			t.Errorf("MLKEMFingerprint len = %d (%q), want 44", len(st.MLKEMFingerprint), st.MLKEMFingerprint)
		}

		// Dashboard HTML immediately displays both 44-char keys on first boot.
		dashCode, _, dashBody := httpGetBody(t, client, "http://"+httpAddr+"/")
		if dashCode != http.StatusOK {
			cancelRun()
			t.Fatalf("GET / status = %d, want 200", dashCode)
		}
		dashHTML := html.UnescapeString(string(dashBody))
		if !strings.Contains(dashHTML, st.PublicKey) || !strings.Contains(dashHTML, st.MLKEMFingerprint) {
			t.Errorf("GET / HTML missing generated WireGuard (%q) or ML-KEM (%q) key", st.PublicKey, st.MLKEMFingerprint)
		}

		cancelRun()
		if err := <-runErrCh; err != nil {
			t.Fatalf("run() exited with error: %v", err)
		}

		// Verify wg0.private_key was also persisted in SQLite on first boot.
		database, err := db.New(filepath.Join(dataDir, "endpoint.db"))
		if err != nil {
			t.Fatalf("reopen endpoint.db error: %v", err)
		}
		defer func() {
			if closeErr := database.Close(); closeErr != nil {
				t.Errorf("database.Close() error: %v", closeErr)
			}
		}()
		if priv := database.GetKeyString(wireguard.PrivateKeySettingKey); len(priv) != 44 {
			t.Errorf("persisted %s len = %d, want 44", wireguard.PrivateKeySettingKey, len(priv))
		}
	})

	t.Run("coord_mtls_tls13_connection", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		tmpDir := t.TempDir()
		ca, err := auth.GenerateCA("rcn-test-ca", time.Hour)
		if err != nil {
			t.Fatalf("GenerateCA() error: %v", err)
		}
		srvCertPEM, srvKeyPEM, err := ca.IssueServerCert([]string{"coord.test.rcn"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
		if err != nil {
			t.Fatalf("IssueServerCert() error: %v", err)
		}
		cliCertPEM, cliKeyPEM, err := ca.IssueNodeCert(1, time.Hour)
		if err != nil {
			t.Fatalf("IssueNodeCert() error: %v", err)
		}

		caPath := filepath.Join(tmpDir, "ca.pem")
		srvCertPath := filepath.Join(tmpDir, "srv.pem")
		srvKeyPath := filepath.Join(tmpDir, "srv.key")
		cliCertPath := filepath.Join(tmpDir, "cli.pem")
		cliKeyPath := filepath.Join(tmpDir, "cli.key")
		for path, data := range map[string][]byte{
			caPath:      ca.CertPEM,
			srvCertPath: srvCertPEM,
			srvKeyPath:  srvKeyPEM,
			cliCertPath: cliCertPEM,
			cliKeyPath:  cliKeyPEM,
		} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatalf("WriteFile(%q) error: %v", path, err)
			}
		}

		srvTLSCfg, err := auth.NewServerTLSConfig(srvCertPath, srvKeyPath, caPath)
		if err != nil {
			t.Fatalf("NewServerTLSConfig() error: %v", err)
		}

		signer, err := keytable.GenerateSignerV1("coord-mtls-test-v1")
		if err != nil {
			t.Fatalf("GenerateSignerV1() error: %v", err)
		}
		pubPath := filepath.Join(tmpDir, "coord-pub.json")
		if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
			t.Fatalf("SavePublicKeyV1() error: %v", err)
		}
		coordStore, err := store.NewMemoryStore(signer, time.Hour, time.Now)
		if err != nil {
			t.Fatalf("NewMemoryStore() error: %v", err)
		}
		mtlsAuth, err := auth.NewMTLSAuthenticator(coordStore)
		if err != nil {
			t.Fatalf("NewMTLSAuthenticator() error: %v", err)
		}
		coordSrv, err := server.New(coordStore, mtlsAuth)
		if err != nil {
			t.Fatalf("server.New() error: %v", err)
		}

		grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(grpc) error: %v", err)
		}
		grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLSCfg)))
		coordSrv.Register(grpcServer)
		grpcDone := make(chan struct{})
		go func() {
			defer close(grpcDone)
			_ = grpcServer.Serve(grpcLis) // Stops cleanly via GracefulStop in cleanup.
		}()
		t.Cleanup(func() {
			grpcServer.GracefulStop()
			<-grpcDone
		})

		probeLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(probe) error: %v", err)
		}
		httpAddr := probeLis.Addr().String()
		if err := probeLis.Close(); err != nil {
			t.Fatalf("probeLis.Close() error: %v", err)
		}

		// Validate mismatched --tls-cert/--tls-key fails fast.
		if _, err := buildCoordDialOption(endpointConfig{tlsCert: cliCertPath}); err == nil {
			t.Error("buildCoordDialOption(only tlsCert) = nil, want error")
		}
		// Validate out-of-range --wg-listen-port fails fast.
		if err := run(ctx, logger, endpointConfig{listen: httpAddr, dataPath: t.TempDir(), wgListenPort: 70000}); err == nil {
			t.Error("run(wgListenPort=70000) = nil, want error")
		}

		runCtx, cancelRun := context.WithCancel(ctx)
		defer cancelRun()
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- run(runCtx, logger, endpointConfig{
				listen:           httpAddr,
				dataPath:         t.TempDir(),
				coordAddr:        grpcLis.Addr().String(),
				coordPubFile:     pubPath,
				wgIface:          "wg0",
				wgListenPort:     51820,
				lanIface:         "eth0",
				natTable:         "rcn_nat",
				pqListen:         "127.0.0.1:0",
				pqRotateInterval: time.Minute,
				tlsCA:            caPath,
				tlsCert:          cliCertPath,
				tlsKey:           cliKeyPath,
				tlsServerName:    "coord.test.rcn",
				useMockBackends:  true,
			})
		}()

		client := &http.Client{Timeout: time.Second}
		deadline := time.Now().Add(5 * time.Second)
		connected := false
		for time.Now().Before(deadline) {
			resp, getErr := client.Get("http://" + httpAddr + "/metrics")
			if getErr == nil {
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close() // Best-effort close during readiness poll.
				if readErr == nil && resp.StatusCode == http.StatusOK && strings.Contains(string(body), "rcn_coord_connected 1\n") {
					connected = true
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !connected {
			cancelRun()
			t.Fatal("endpoint failed to connect to mTLS coord server within timeout")
		}

		cancelRun()
		if err := <-runErrCh; err != nil {
			t.Fatalf("run(mTLS) exited with error: %v", err)
		}
	})
}

type functionalStaticNodeAuth struct {
	nodeID uint64
}

func (a functionalStaticNodeAuth) AuthenticateNode(_ context.Context) (uint64, error) {
	return a.nodeID, nil
}

func httpPostForm(t *testing.T, client *http.Client, targetURL string, values url.Values) (int, http.Header, []byte) {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("NewRequest POST %q error: %v", targetURL, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %q error: %v", targetURL, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("read body for POST %q: %v", targetURL, readErr)
	}
	if closeErr != nil {
		t.Errorf("close body for POST %q: %v", targetURL, closeErr)
	}
	return resp.StatusCode, resp.Header, body
}

func TestEndpointHTMXEndToEndWorkflow(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const (
		leaseTTL  = 30 * time.Minute
		dnsDomain = "bob.user.i.retrocomp.network."
	)
	clk := &functionalClock{now: time.Unix(1_700_000_000, 0).UTC()}

	signer, err := keytable.GenerateSignerV1("coord-htmx-e2e-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	verifier, err := keytable.NewVerifier(rcnpb.CryptoSuiteVersion_CRYPTO_SUITE_VERSION_V1, signer.PublicKeyV1())
	if err != nil {
		t.Fatalf("NewVerifier() error: %v", err)
	}
	coordStore, err := store.NewMemoryStore(signer, leaseTTL, clk.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}
	coordSrv, err := server.New(coordStore, functionalStaticNodeAuth{nodeID: 1}, server.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = grpcServer.Serve(lis) // Stops cleanly via GracefulStop in cleanup.
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		grpcServer.Stop()
		_ = lis.Close() // Best-effort cleanup on dial failure.
		<-serveDone
		t.Fatalf("grpc.NewClient() error: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("conn.Close() error: %v", err)
		}
		grpcServer.GracefulStop()
		if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("lis.Close() error: %v", err)
		}
		<-serveDone
	})

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New() error: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	wgBackend := wireguard.NewMemoryBackend()
	selfPub, err := wgBackend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}
	if err := database.PutKey(wireguard.PublicKeySettingKey, base64.StdEncoding.EncodeToString(selfPub[:])); err != nil {
		t.Fatalf("PutKey(wg0.public_key) error: %v", err)
	}
	if _, err := wireguard.EnsureMLKEMKeyPair(database); err != nil {
		t.Fatalf("EnsureMLKEMKeyPair() error: %v", err)
	}

	s, err := syncer.New(syncer.Config{
		Client:           rcnpb.NewCoordinationClient(conn),
		Verifier:         verifier,
		Backend:          wgBackend,
		DB:               database,
		SelfPubKey:       selfPub,
		Now:              clk.Now,
		WatchdogInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("syncer.New() error: %v", err)
	}

	natBackend := nat.NewMemoryBackend()
	dnsZone := rcndns.NewZoneStore(dnsDomain)
	ipAllocClient := rcnpb.NewIPAllocationClient(conn)

	httpSrv := httptest.NewServer(newRouter(routerDeps{
		database:      database,
		syncProvider:  s,
		natBackend:    natBackend,
		dnsZone:       dnsZone,
		dnsDomain:     dnsDomain,
		ipAllocClient: ipAllocClient,
	}))
	t.Cleanup(httpSrv.Close)
	client := httpSrv.Client()

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = s.Run(runCtx) // Exits with context.Canceled on runCancel.
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	// Enroll self (node 1) and peer (node 2) -> epoch 2.
	if _, err := coordStore.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := coordStore.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), []*rcnpb.UnderlayEndpoint{{Host: "198.51.100.20", Port: 51820}}, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if err := s.WaitForEpoch(ctx, 2); err != nil {
		t.Fatalf("WaitForEpoch(2) error: %v", err)
	}

	// 1. Verify /static/js/htmx.min.js is served cleanly.
	code, _, body := httpGetBody(t, client, httpSrv.URL+"/static/js/htmx.min.js")
	if code != http.StatusOK || len(body) == 0 {
		t.Fatalf("GET /static/js/htmx.min.js = (%d, len=%d), want (200, >0)", code, len(body))
	}

	// 2. Verify HTMX live status & peers partials reflect synced coord state.
	code, _, body = httpGetBody(t, client, httpSrv.URL+"/ui/partials/status")
	if code != http.StatusOK || !strings.Contains(string(body), "Connected") || !strings.Contains(string(body), "Valid") {
		t.Fatalf("GET /ui/partials/status = (%d, %q), want Connected + Valid", code, string(body))
	}
	code, _, body = httpGetBody(t, client, httpSrv.URL+"/ui/partials/peers")
	if code != http.StatusOK || !strings.Contains(string(body), "198.51.100.20:51820") || !strings.Contains(string(body), "us-west") {
		t.Fatalf("GET /ui/partials/peers = (%d, %q), want peer endpoint and region", code, string(body))
	}

	// 3. Request a new RCN client IP through HTMX -> live coord IPAllocation.Request.
	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/ip/request", url.Values{})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") || !strings.Contains(string(body), "10.128.0.1") {
		t.Fatalf("POST /ui/ip/request = (%d, %q), want alert-success with 10.128.0.1", code, string(body))
	}

	// 4. Add & delete 1:1 NAT mapping via HTMX and verify live NATBackend updates.
	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/nat/add", url.Values{
		"overlay_client_ip": {"10.128.0.1"},
		"local_lan_ip":      {"192.168.1.35"},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/nat/add = (%d, %q), want alert-success", code, string(body))
	}
	if len(natBackend.Mappings()) != 1 || natBackend.Mappings()[0].LocalLANIP != "192.168.1.35" {
		t.Fatalf("natBackend.Mappings() = %+v, want 192.168.1.35", natBackend.Mappings())
	}

	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/nat/delete", url.Values{
		"overlay_client_ip": {"10.128.0.1"},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/nat/delete = (%d, %q), want alert-success", code, string(body))
	}
	if len(natBackend.Mappings()) != 0 || natBackend.PurgeCount() != 1 {
		t.Fatalf("natBackend after delete = (len=%d, purge=%d), want (0, 1)", len(natBackend.Mappings()), natBackend.PurgeCount())
	}

	// 5. Add & delete local DNS A record via HTMX and verify live ZoneStore updates.
	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/dns/add", url.Values{
		"host":    {"crystaldragon"},
		"address": {"10.128.0.1"},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/dns/add = (%d, %q), want alert-success", code, string(body))
	}
	recs, found := dnsZone.Lookup("crystaldragon."+dnsDomain, rcndns.TypeA)
	if !found || len(recs) != 1 || binary.BigEndian.Uint32(recs[0].RData) != keytable.IPv4(10, 128, 0, 1) {
		t.Fatalf("dnsZone.Lookup(crystaldragon) = (%+v, %v), want 10.128.0.1", recs, found)
	}

	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/dns/delete", url.Values{
		"host": {"crystaldragon"},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/dns/delete = (%d, %q), want alert-success", code, string(body))
	}
	if _, found := dnsZone.Lookup("crystaldragon."+dnsDomain, rcndns.TypeA); found {
		t.Error("crystaldragon still present in live dnsZone after /ui/dns/delete")
	}

	// 6. Save settings via HTMX and verify persistence across /settings and /api/v1/settings.
	code, _, body = httpPostForm(t, client, httpSrv.URL+"/ui/settings", url.Values{
		"mgmt_ip":  {"10.253.0.1"},
		"lan_mode": {"static"},
		"dns_zone": {dnsDomain},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/settings = (%d, %q), want alert-success", code, string(body))
	}

	code, _, body = httpGetBody(t, client, httpSrv.URL+"/api/v1/settings")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/settings status = %d, want 200", code)
	}
	var gotSettings map[string]string
	if err := json.Unmarshal(body, &gotSettings); err != nil {
		t.Fatalf("unmarshal /api/v1/settings: %v", err)
	}
	if gotSettings["mgmt_ip"] != "10.253.0.1" || gotSettings["lan_mode"] != "static" || gotSettings["dns_zone"] != dnsDomain {
		t.Errorf("GET /api/v1/settings = %+v, want persisted HTMX settings", gotSettings)
	}
}

func TestEndpointLiveSettingsHotReloadAndAllocationMetrics(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	wgBackend := wireguard.NewMemoryBackend()
	dnsReady := make(chan string, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	const (
		allocIPStr = "10.128.0.77"
		lanIPStr   = "192.168.77.10"
	)
	allocIP := keytable.IPv4(10, 128, 0, 77)

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:          httpAddr,
			dataPath:        t.TempDir(),
			wgIface:         "wg0",
			lanIface:        "eth0",
			natTable:        "rcn_nat",
			dnsListen:       "127.0.0.1:0",
			dnsDomain:       "bob.user.i.retrocomp.network.",
			dnsReady:        dnsReady,
			useMockBackends: true,
			wgBackend:       wgBackend,
			probeInterval:   25 * time.Millisecond,
			probePingFn: func(_ context.Context, ip string) bool {
				return ip == lanIPStr
			},
			probeCounterFn: func(_ context.Context) (map[uint32]uint64, error) {
				return map[uint32]uint64{allocIP: 123}, nil
			},
		})
	}()

	var dnsAddr string
	select {
	case dnsAddr = <-dnsReady:
	case err := <-runErrCh:
		t.Fatalf("run() exited before DNS server started: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for endpoint DNS server")
	}

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, getErr := client.Get("http://" + httpAddr + "/api/v1/health")
		if getErr == nil {
			_ = resp.Body.Close() // Best-effort close during readiness poll.
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancelRun()
		t.Fatal("endpoint HTTP server failed to become ready within timeout")
	}

	// 1. Add a local DNS A record under initial zone and verify live UDP resolution.
	code, _, body := httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/dns", `[{"host":"bbs","address":"10.128.0.77"}]`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/dns status = %d, want 200; body=%q", code, string(body))
	}
	ips, rcode, err := rcndns.QueryA(ctx, dnsAddr, "bbs.bob.user.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(initial zone) error: %v", err)
	}
	if rcode != rcndns.RcodeNoError || !slices.Equal(ips, []uint32{allocIP}) {
		t.Fatalf("QueryA(initial zone) = (%v, %d), want ([%s], NOERROR)", ips, rcode, allocIPStr)
	}

	// 2. Hot-reload dns_zone and mgmt_ip via POST /api/v1/settings without restart.
	code, _, body = httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/settings", `{"mgmt_ip":"10.253.0.44","dns_zone":"alice.user.i.retrocomp.network."}`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/settings status = %d, want 200; body=%q", code, string(body))
	}

	// Live UDP query resolves the record under the new dns_zone immediately!
	ips, rcode, err = rcndns.QueryA(ctx, dnsAddr, "bbs.alice.user.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(reloaded zone) error: %v", err)
	}
	if rcode != rcndns.RcodeNoError || !slices.Equal(ips, []uint32{allocIP}) {
		t.Fatalf("QueryA(reloaded zone) = (%v, %d), want ([%s], NOERROR)", ips, rcode, allocIPStr)
	}
	// Old zone FQDN no longer resolves.
	_, oldRcode, err := rcndns.QueryA(ctx, dnsAddr, "bbs.bob.user.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(old zone) error: %v", err)
	}
	if oldRcode != rcndns.RcodeNXDomain {
		t.Errorf("QueryA(old zone) rcode = %d, want NXDOMAIN (%d)", oldRcode, rcndns.RcodeNXDomain)
	}

	// WireGuard backend management IP updated immediately.
	if got, want := wgBackend.InterfaceMgmtIP(), keytable.IPv4(10, 253, 0, 44); got != want {
		t.Errorf("wgBackend.InterfaceMgmtIP() = %s, want %s", keytable.FormatIPv4(got), keytable.FormatIPv4(want))
	}

	// 3. Hot-reload via HTMX POST /ui/settings also updates live DNS zone and mgmt_ip.
	code, _, body = httpPostForm(t, client, "http://"+httpAddr+"/ui/settings", url.Values{
		"mgmt_ip":  {"10.253.0.55"},
		"dns_zone": {"carol.user.i.retrocomp.network."},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "alert-success") {
		t.Fatalf("POST /ui/settings = (%d, %q), want 200 alert-success", code, string(body))
	}
	ips, rcode, err = rcndns.QueryA(ctx, dnsAddr, "bbs.carol.user.i.retrocomp.network.")
	if err != nil {
		t.Fatalf("QueryA(ui reloaded zone) error: %v", err)
	}
	if rcode != rcndns.RcodeNoError || !slices.Equal(ips, []uint32{allocIP}) {
		t.Fatalf("QueryA(ui reloaded zone) = (%v, %d), want ([%s], NOERROR)", ips, rcode, allocIPStr)
	}
	if got, want := wgBackend.InterfaceMgmtIP(), keytable.IPv4(10, 253, 0, 55); got != want {
		t.Errorf("wgBackend.InterfaceMgmtIP() after /ui/settings = %s, want %s", keytable.FormatIPv4(got), keytable.FormatIPv4(want))
	}

	// 4. Configure a 1:1 NAT mapping and verify allocation metrics appear on GET /metrics.
	code, _, body = httpPostJSON(t, client, "http://"+httpAddr+"/api/v1/nat", `[{"overlay_client_ip":"10.128.0.77","local_lan_ip":"192.168.77.10"}]`)
	if code != http.StatusOK {
		t.Fatalf("POST /api/v1/nat status = %d, want 200; body=%q", code, string(body))
	}

	var lastMetrics string
	metricsReady := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, _, mBody := httpGetBody(t, client, "http://"+httpAddr+"/metrics")
		lastMetrics = string(mBody)
		if strings.Contains(lastMetrics, `rcn_allocation_pings_ok{ip="10.128.0.77"} `) &&
			strings.Contains(lastMetrics, `rcn_allocation_pings_total{ip="10.128.0.77"} `) &&
			strings.Contains(lastMetrics, `rcn_allocation_rx_packets{ip="10.128.0.77"} 123`+"\n") {
			metricsReady = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !metricsReady {
		t.Errorf("GET /metrics missing expected allocation metrics:\n%s", lastMetrics)
	}

	cancelRun()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error after graceful cancellation: %v", err)
	}
}

func TestEndpointConfirmBootAfterListenerBind(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("does_not_confirm_when_listener_bind_fails", func(t *testing.T) {
		t.Parallel()

		ubootPath := filepath.Join(t.TempDir(), "uboot.dat")
		cmdlinePath := filepath.Join(t.TempDir(), "cmdline")
		if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p3 ro rootwait\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(cmdline) error: %v", err)
		}
		initState := updater.UbootState{
			Version:     updater.UbootDatVersion,
			BootCounter: 2,
			ActiveSlot:  updater.SlotB,
		}
		if err := updater.WriteUbootDatAtomic(ubootPath, initState); err != nil {
			t.Fatalf("WriteUbootDatAtomic() error: %v", err)
		}

		// Hold a port open so endpoint's net.Listen fails.
		blocker, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(blocker) error: %v", err)
		}
		defer func() {
			_ = blocker.Close()
		}()

		remounted := false
		err = run(t.Context(), logger, endpointConfig{
			listen:          blocker.Addr().String(),
			dataPath:        t.TempDir(),
			cmdlinePath:     cmdlinePath,
			ubootDatPath:    ubootPath,
			confirmBoot:     true,
			remountBootRW:   func() error { remounted = true; return nil },
			remountBootRO:   func() error { remounted = true; return nil },
			useMockBackends: true,
		})
		if err == nil {
			t.Fatalf("run() on occupied port = nil, want listen error")
		}
		if remounted {
			t.Errorf("remount hook was called despite listener bind failure")
		}

		gotState, err := updater.ReadUbootDat(ubootPath)
		if err != nil {
			t.Fatalf("ReadUbootDat() error: %v", err)
		}
		if gotState != initState {
			t.Fatalf("uboot.dat state = %+v, want unchanged %+v", gotState, initState)
		}
	})

	t.Run("resets_boot_counter_after_http_listener_binds", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		ubootPath := filepath.Join(dir, "uboot.dat")
		cmdlinePath := filepath.Join(dir, "cmdline")
		if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p3 ro rootwait\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(cmdline) error: %v", err)
		}
		initState := updater.UbootState{
			Version:     updater.UbootDatVersion,
			BootCounter: 2,
			ActiveSlot:  updater.SlotB,
		}
		if err := updater.WriteUbootDatAtomic(ubootPath, initState); err != nil {
			t.Fatalf("WriteUbootDatAtomic() error: %v", err)
		}

		probeLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(probe) error: %v", err)
		}
		httpAddr := probeLis.Addr().String()
		if err := probeLis.Close(); err != nil {
			t.Fatalf("probeLis.Close() error: %v", err)
		}

		var (
			remountMu     sync.Mutex
			remountEvents []string
		)
		runCtx, cancelRun := context.WithCancel(t.Context())
		defer cancelRun()

		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- run(runCtx, logger, endpointConfig{
				listen:       httpAddr,
				dataPath:     t.TempDir(),
				cmdlinePath:  cmdlinePath,
				ubootDatPath: ubootPath,
				confirmBoot:  true,
				remountBootRW: func() error {
					remountMu.Lock()
					remountEvents = append(remountEvents, "rw")
					remountMu.Unlock()
					return nil
				},
				remountBootRO: func() error {
					remountMu.Lock()
					remountEvents = append(remountEvents, "ro")
					remountMu.Unlock()
					return nil
				},
				useMockBackends: true,
			})
		}()

		client := &http.Client{Timeout: time.Second}
		deadline := time.Now().Add(5 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			resp, reqErr := client.Get("http://" + httpAddr + "/api/v1/health")
			if reqErr == nil {
				_ = resp.Body.Close() // Best-effort close during readiness poll.
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !ready {
			cancelRun()
			t.Fatalf("endpoint HTTP server did not become ready within timeout")
		}

		gotState, err := updater.ReadUbootDat(ubootPath)
		if err != nil {
			cancelRun()
			t.Fatalf("ReadUbootDat() error: %v", err)
		}
		wantState := updater.UbootState{
			Version:     updater.UbootDatVersion,
			BootCounter: 0,
			ActiveSlot:  updater.SlotB,
		}
		if gotState != wantState {
			t.Errorf("uboot.dat after healthy start = %+v, want %+v", gotState, wantState)
		}

		remountMu.Lock()
		gotEvents := slices.Clone(remountEvents)
		remountMu.Unlock()
		if !slices.Equal(gotEvents, []string{"rw", "ro"}) {
			t.Errorf("remount events = %v, want [rw ro]", gotEvents)
		}

		cancelRun()
		if err := <-runErrCh; err != nil {
			t.Fatalf("run() exited with error after graceful cancellation: %v", err)
		}
	})
}

func TestRunMockBackendsPersistsWireGuardIdentityAcrossRestart(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	runOnceAndReadPubKey := func() string {
		t.Helper()

		probeLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(probe) error: %v", err)
		}
		httpAddr := probeLis.Addr().String()
		if err := probeLis.Close(); err != nil {
			t.Fatalf("probeLis.Close() error: %v", err)
		}

		runCtx, cancelRun := context.WithCancel(t.Context())
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- run(runCtx, logger, endpointConfig{
				listen:          httpAddr,
				dataPath:        dataDir,
				useMockBackends: true,
			})
		}()

		client := &http.Client{Timeout: time.Second}
		deadline := time.Now().Add(5 * time.Second)
		var pubKey string
		for time.Now().Before(deadline) {
			resp, reqErr := client.Get("http://" + httpAddr + "/api/v1/status")
			if reqErr == nil {
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close() // Best-effort close during readiness poll.
				if readErr == nil && resp.StatusCode == http.StatusOK {
					var st struct {
						PublicKey string `json:"PublicKey"`
					}
					if jsonErr := json.Unmarshal(body, &st); jsonErr == nil && st.PublicKey != "" {
						pubKey = st.PublicKey
						break
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}

		cancelRun()
		if err := <-runErrCh; err != nil {
			t.Fatalf("run() exited with error: %v", err)
		}
		if len(pubKey) != 44 {
			t.Fatalf("PublicKey len = %d (%q), want 44", len(pubKey), pubKey)
		}
		return pubKey
	}

	firstPub := runOnceAndReadPubKey()
	secondPub := runOnceAndReadPubKey()
	if secondPub != firstPub {
		t.Fatalf("--use-mock-backends restart changed WireGuard public key: got %q, want %q", secondPub, firstPub)
	}
}

func TestRunSignedOTAWiring(t *testing.T) {
	t.Parallel()

	t.Run("readOSVersion_file_and_fallback", func(t *testing.T) {
		t.Parallel()
		verFile := filepath.Join(t.TempDir(), "version")
		if err := os.WriteFile(verFile, []byte("  v2.1.0\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(version) error: %v", err)
		}
		if got := readOSVersion(verFile); got != "v2.1.0" {
			t.Errorf("readOSVersion(%q) = %q, want v2.1.0", verFile, got)
		}
		if got := readOSVersion(filepath.Join(t.TempDir(), "missing")); got != endpointVersion() {
			t.Errorf("readOSVersion(missing) = %q, want %q", got, endpointVersion())
		}
	})

	signer, err := keytable.GenerateSignerV1("endpoint-ota-test-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "ota-pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	wantRootfs := bytes.Repeat([]byte("RCN-OS-V3.0.0-ROOTFS-"), 512)
	if _, err := gz.Write(wantRootfs); err != nil {
		t.Fatalf("gzip.Write() error: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip.Close() error: %v", err)
	}
	gzBytes := gzBuf.Bytes()

	manifest, err := updater.SignReleaseManifest(signer, "v3.0.0", "rcn_os_update.img.gz", gzBytes)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal(manifest) error: %v", err)
	}

	t.Run("disabled_without_v1_pubkey_never_polls", func(t *testing.T) {
		t.Parallel()

		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		var wg sync.WaitGroup
		if err := startSignedOTAUpdater(t.Context(), logger, &wg, endpointConfig{
			dataPath:     t.TempDir(),
			otaUpdateURL: srv.URL + "/releases/latest",
		}, nil, ""); err != nil {
			t.Fatalf("startSignedOTAUpdater(no key) error: %v", err)
		}
		wg.Wait()
		if hits.Load() != 0 {
			t.Fatalf("unconfigured OTA updater made %d HTTP requests, want 0", hits.Load())
		}
		if !strings.Contains(logBuf.String(), "OTA updater disabled: no V1 public key file configured") {
			t.Errorf("log output %q missing disabled info message", logBuf.String())
		}
	})

	t.Run("run_stages_signed_release_in_mock_mode_and_stops_cleanly", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			resp := updater.GithubReleaseResult{
				Name:    "v3.0.0",
				TagName: "v3.0.0",
				Assets: []updater.GithubAsset{
					{Name: "rcn_os.img.gz", BrowserDownloadUrl: srv.URL + "/rcn_os.img.gz"},
					{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: srv.URL + "/rcn_os_update.img.gz"},
					{Name: "release-manifest.json", BrowserDownloadUrl: srv.URL + "/release-manifest.json"},
				},
			}
			_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
		})
		mux.HandleFunc("/rcn_os_update.img.gz", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(gzBytes) // Test fixture response writer.
		})
		mux.HandleFunc("/release-manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(manifestJSON) // Test fixture response writer.
		})
		srv = httptest.NewServer(mux)
		defer srv.Close()

		probeLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen(probe) error: %v", err)
		}
		httpAddr := probeLis.Addr().String()
		if err := probeLis.Close(); err != nil {
			t.Fatalf("probeLis.Close() error: %v", err)
		}

		dataDir := t.TempDir()
		verFile := filepath.Join(t.TempDir(), "version")
		if err := os.WriteFile(verFile, []byte("v2.0.0\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(version) error: %v", err)
		}

		stagedCh := make(chan string, 1)
		runCtx, cancelRun := context.WithCancel(t.Context())
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- run(runCtx, logger, endpointConfig{
				listen:           httpAddr,
				dataPath:         dataDir,
				otaUpdateURL:     srv.URL + "/releases/latest",
				otaPubFile:       pubPath,
				otaArtifactName:  "rcn_os_update.img.gz",
				otaOSVersionFile: verFile,
				otaAutoApply:     true, // Must be ignored under useMockBackends.
				otaCheckInterval: 50 * time.Millisecond,
				otaHTTPClient:    srv.Client(),
				useMockBackends:  true,
				onOTAStaged: func(m *updater.ReleaseManifest, path string) {
					select {
					case stagedCh <- path:
					default:
					}
				},
			})
		}()

		select {
		case stagedPath := <-stagedCh:
			wantPath := filepath.Join(dataDir, "ota-staging", updater.StagedArtifactFilename)
			if stagedPath != wantPath {
				cancelRun()
				t.Fatalf("stagedPath = %q, want %q", stagedPath, wantPath)
			}
			got, err := os.ReadFile(stagedPath)
			if err != nil {
				cancelRun()
				t.Fatalf("ReadFile(%q) error: %v", stagedPath, err)
			}
			if !bytes.Equal(got, gzBytes) {
				cancelRun()
				t.Fatalf("staged artifact bytes mismatch")
			}
		case <-time.After(5 * time.Second):
			cancelRun()
			t.Fatal("timed out waiting for signed OTA artifact staging")
		}

		cancelRun()
		if err := <-runErrCh; err != nil {
			t.Fatalf("run() exited with error: %v", err)
		}
	})

	t.Run("auto_apply_uses_coord_pub_fallback_and_triggers_reboot_hook", func(t *testing.T) {
		t.Parallel()

		var srv *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			resp := updater.GithubReleaseResult{
				Name:    "v3.0.0",
				TagName: "v3.0.0",
				Assets: []updater.GithubAsset{
					{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: srv.URL + "/rcn_os_update.img.gz"},
					{Name: "release-manifest.json", BrowserDownloadUrl: srv.URL + "/release-manifest.json"},
				},
			}
			_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
		})
		mux.HandleFunc("/rcn_os_update.img.gz", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(gzBytes) // Test fixture response writer.
		})
		mux.HandleFunc("/release-manifest.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(manifestJSON) // Test fixture response writer.
		})
		srv = httptest.NewServer(mux)
		defer srv.Close()

		dir := t.TempDir()
		slotAPath := filepath.Join(dir, "slotA.img")
		slotBPath := filepath.Join(dir, "slotB.img")
		ubootPath := filepath.Join(dir, "uboot.dat")
		if err := os.WriteFile(slotAPath, []byte("slot-a-orig"), 0o600); err != nil {
			t.Fatalf("WriteFile(slotA) error: %v", err)
		}
		if err := os.WriteFile(slotBPath, []byte("slot-b-old"), 0o600); err != nil {
			t.Fatalf("WriteFile(slotB) error: %v", err)
		}
		if err := updater.WriteUbootDatAtomic(ubootPath, updater.UbootState{
			Version:     updater.UbootDatVersion,
			BootCounter: 0,
			ActiveSlot:  updater.SlotA,
		}); err != nil {
			t.Fatalf("WriteUbootDatAtomic() error: %v", err)
		}

		rebootCh := make(chan struct{}, 1)
		ctx, cancel := context.WithCancel(t.Context())
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		var wg sync.WaitGroup
		if err := startSignedOTAUpdater(ctx, logger, &wg, endpointConfig{
			dataPath:         dir,
			coordPubFile:     pubPath, // Fallback when otaPubFile is empty.
			otaUpdateURL:     srv.URL + "/releases/latest",
			otaArtifactName:  "rcn_os_update.img.gz",
			otaAutoApply:     true,
			otaAutoReboot:    true,
			otaCheckInterval: 50 * time.Millisecond,
			otaHTTPClient:    srv.Client(),
			otaABFlashConfig: &updater.ABFlashConfig{
				ActiveSlot:   updater.SlotA,
				SlotAPath:    slotAPath,
				SlotBPath:    slotBPath,
				UbootDatPath: ubootPath,
			},
			otaRebootFn: func() error {
				select {
				case rebootCh <- struct{}{}:
				default:
				}
				return nil
			},
		}, nil, ""); err != nil {
			cancel()
			t.Fatalf("startSignedOTAUpdater(auto-apply) error: %v", err)
		}

		select {
		case <-rebootCh:
		case <-time.After(5 * time.Second):
			cancel()
			wg.Wait()
			t.Fatal("timed out waiting for auto-apply + reboot hook")
		}
		cancel()
		wg.Wait()

		gotB, err := os.ReadFile(slotBPath)
		if err != nil {
			t.Fatalf("ReadFile(slotB) error: %v", err)
		}
		if !bytes.Equal(gotB, wantRootfs) {
			t.Fatalf("slotB content mismatch after auto-apply")
		}
		gotUboot, err := updater.ReadUbootDat(ubootPath)
		if err != nil {
			t.Fatalf("ReadUbootDat() error: %v", err)
		}
		if gotUboot != (updater.UbootState{Version: updater.UbootDatVersion, BootCounter: 0, ActiveSlot: updater.SlotB}) {
			t.Fatalf("uboot.dat = %+v, want SlotB with BootCounter=0", gotUboot)
		}
	})
}

func TestRenderNFTablesCountersParsedByProbe(t *testing.T) {
	t.Parallel()

	mappings := []wireguard.NATMapping{
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 2), LocalLANIP: "192.168.1.10"},
		{OverlayClientIP: keytable.IPv4(10, 128, 0, 20), LocalLANIP: "192.168.1.20"},
	}
	script, err := nat.RenderNFTables("rcn_nat", "wg0", "eth0", mappings)
	if err != nil {
		t.Fatalf("RenderNFTables() error: %v", err)
	}

	// Simulate `nft list table ip rcn_nat` output expanding `counter` into
	// `counter packets <N> bytes <M>`.
	listed := strings.Replace(
		script,
		"10.128.0.2 counter dnat to 192.168.1.10",
		"10.128.0.2 counter packets 42 bytes 3528 dnat to 192.168.1.10",
		1,
	)
	listed = strings.Replace(
		listed,
		"10.128.0.20 counter dnat to 192.168.1.20",
		"10.128.0.20 counter packets 9001 bytes 720080 dnat to 192.168.1.20",
		1,
	)

	got := probe.ParseNFTablesCounters(listed)
	if got[keytable.IPv4(10, 128, 0, 2)] != 42 {
		t.Errorf("ParseNFTablesCounters(10.128.0.2) = %d, want 42\nlisted:\n%s", got[keytable.IPv4(10, 128, 0, 2)], listed)
	}
	if got[keytable.IPv4(10, 128, 0, 20)] != 9001 {
		t.Errorf("ParseNFTablesCounters(10.128.0.20) = %d, want 9001\nlisted:\n%s", got[keytable.IPv4(10, 128, 0, 20)], listed)
	}
	if len(got) != 2 {
		t.Errorf("len(ParseNFTablesCounters) = %d, want 2: %+v", len(got), got)
	}
}

func TestOverlayAccessRestrictionMiddleware(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New() error: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	natBackend := nat.NewMemoryBackend()
	router := newRouter(routerDeps{
		database:   database,
		natBackend: natBackend,
	})

	doReq := func(remoteAddr, host, method, target, body, contentType string, headers map[string]string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.RemoteAddr = remoteAddr
		req.Host = host
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Management overlay subnet (10.253.0.0/16, including IPv4-mapped IPv6 form)
	// may ONLY GET/HEAD /metrics and /api/v1/health; all admin routes and dirty
	// paths like //settings MUST return 403 (never 301).
	mgmtOverlayAddrs := []string{
		"10.253.0.2:12345",
		"[::ffff:10.253.0.2]:12345",
	}
	for _, remote := range mgmtOverlayAddrs {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, allowed := range []string{"/metrics", "/api/v1/health"} {
				rec := doReq(remote, "10.253.0.1", method, allowed, "", "", nil)
				if rec.Code != http.StatusOK {
					t.Errorf("%s %s from mgmt overlay %s = %d, want 200", method, allowed, remote, rec.Code)
				}
			}
		}

		blocked := []struct {
			method      string
			path        string
			body        string
			contentType string
			headers     map[string]string
		}{
			{method: http.MethodGet, path: "/"},
			{method: http.MethodGet, path: "//settings"},
			{method: http.MethodGet, path: "//metrics"},
			{method: http.MethodGet, path: "/api/v1/nat"},
			{method: http.MethodPost, path: "/api/v1/nat", body: `[{"overlay_client_ip":"10.128.0.5","local_lan_ip":"192.168.1.5"}]`, contentType: "application/json"},
			{method: http.MethodPost, path: "/ui/nat/add", body: "overlay_client_ip=10.128.0.5&local_lan_ip=192.168.1.5", contentType: "application/x-www-form-urlencoded", headers: map[string]string{"HX-Request": "true"}},
			{method: http.MethodGet, path: "/api/v1/settings"},
			{method: http.MethodPost, path: "/api/v1/settings", body: `{"lan_mode":"nat"}`, contentType: "application/json"},
			{method: http.MethodGet, path: "/api/v1/dns"},
			{method: http.MethodPost, path: "/metrics"},
			{method: http.MethodPost, path: "/api/v1/health"},
			{method: http.MethodGet, path: "/nonexistent"},
		}
		for _, tc := range blocked {
			rec := doReq(remote, "10.253.0.1", tc.method, tc.path, tc.body, tc.contentType, tc.headers)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s from mgmt overlay %s = %d, want 403", tc.method, tc.path, remote, rec.Code)
			}
		}
	}

	// Non-management overlay IPs (client 10.128.0.0/10, service 10.254.0.0/16),
	// public WAN IPv4/IPv6 IPs, and unparseable RemoteAddr are rejected fail-closed
	// with 403 on ALL routes including /metrics and /api/v1/health.
	untrustedAddrs := []string{
		"10.128.0.5:54321",
		"10.254.0.10:44444",
		"203.0.113.5:12345",
		"8.8.8.8:12345",
		"[2001:db8::1]:12345",
		"not-a-valid-ip",
		"",
	}
	for _, remote := range untrustedAddrs {
		for _, path := range []string{"/", "//settings", "/metrics", "/api/v1/health", "/api/v1/settings"} {
			rec := doReq(remote, "127.0.0.1", http.MethodGet, path, "", "", nil)
			if rec.Code != http.StatusForbidden {
				t.Errorf("GET %s from untrusted %q = %d, want 403", path, remote, rec.Code)
			}
		}
	}

	if got := len(natBackend.Mappings()); got != 0 {
		t.Fatalf("overlay requests mutated NAT backend: len=%d, want 0", got)
	}

	// Trusted LAN IPs (loopback IPv4/IPv6, RFC 1918 excluding RCN overlay,
	// IPv6 ULA/link-local) retain full management access.
	for _, trusted := range []string{
		"127.0.0.1:12345",
		"[::1]:12345",
		"192.168.1.50:12345",
		"172.16.10.5:12345",
		"10.0.0.5:12345",
		"[fd00::1]:12345",
		"[fe80::1%eth0]:12345",
	} {
		if !isTrustedLANClientAddr(trusted) {
			t.Errorf("isTrustedLANClientAddr(%q) = false, want true", trusted)
		}
		if rec := doReq(trusted, "192.168.1.1", http.MethodGet, "/api/v1/settings", "", "", nil); rec.Code != http.StatusOK {
			t.Errorf("GET /api/v1/settings from trusted LAN %s = %d, want 200", trusted, rec.Code)
		}
	}
	for _, untrusted := range untrustedAddrs {
		if isTrustedLANClientAddr(untrusted) {
			t.Errorf("isTrustedLANClientAddr(%q) = true, want false", untrusted)
		}
	}

	const lanAddr = "192.168.1.50:12345"
	if rec := doReq(lanAddr, "192.168.1.1", http.MethodGet, "/metrics", "", "", nil); rec.Code != http.StatusOK {
		t.Errorf("GET /metrics from LAN = %d, want 200", rec.Code)
	}
	if rec := doReq(lanAddr, "192.168.1.1", http.MethodGet, "/api/v1/health", "", "", nil); rec.Code != http.StatusOK {
		t.Errorf("GET /api/v1/health from LAN = %d, want 200", rec.Code)
	}
	if rec := doReq(lanAddr, "192.168.1.1", http.MethodGet, "/api/v1/nat", "", "", nil); rec.Code != http.StatusOK {
		t.Errorf("GET /api/v1/nat from LAN = %d, want 200", rec.Code)
	}
	if rec := doReq(lanAddr, "192.168.1.1", http.MethodPost, "/ui/nat/add", "overlay_client_ip=10.128.0.5&local_lan_ip=192.168.1.5", "application/x-www-form-urlencoded", map[string]string{"HX-Request": "true"}); rec.Code != http.StatusOK {
		t.Errorf("POST /ui/nat/add from LAN = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	if got := len(natBackend.Mappings()); got != 1 {
		t.Errorf("LAN POST /ui/nat/add mappings len = %d, want 1", got)
	}
}

func TestEndpointHTTPSecurityCSRFAndDNSRebinding(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		t.Fatalf("db.New() error: %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error: %v", err)
		}
	})

	natBackend := nat.NewMemoryBackend()
	handler := newRouter(routerDeps{
		database:   database,
		natBackend: natBackend,
	})

	send := func(method, host, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "192.168.1.50:54321"
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. DNS rebinding: arbitrary external Host headers must be rejected with 403.
	for _, badHost := range []string{"evil.com", "evil.com:80", "attacker.example.org", "", "foo..local"} {
		rec := send(http.MethodGet, badHost, "/api/v1/settings", "", nil)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET /api/v1/settings Host=%q status = %d, want 403", badHost, rec.Code)
		}
	}
	// Allowed Host values: IP literals, localhost, *.local, *.i.retrocomp.network.
	for _, goodHost := range []string{
		"127.0.0.1:8080",
		"192.168.1.1",
		"[::1]:8080",
		"localhost",
		"localhost:8080",
		"rcn-endpoint.local",
		"box.user.i.retrocomp.network",
	} {
		rec := send(http.MethodGet, goodHost, "/api/v1/settings", "", nil)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /api/v1/settings Host=%q status = %d, want 200", goodHost, rec.Code)
		}
	}

	// 2. CSRF cross-site Origin / Sec-Fetch-Site / Referer rejected with 403.
	csrfCases := []struct {
		name    string
		headers map[string]string
	}{
		{
			name: "cross_site_origin",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Origin":       "http://evil.com",
			},
		},
		{
			name: "null_origin",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Origin":       "null",
			},
		},
		{
			name: "cross_site_sec_fetch_site",
			headers: map[string]string{
				"Content-Type":   "application/json",
				"Sec-Fetch-Site": "cross-site",
			},
		},
		{
			name: "cross_site_referer",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Referer":      "http://evil.com/attack.html",
			},
		},
		{
			name: "cross_scheme_https_origin_on_http",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Origin":       "https://192.168.1.1:443",
			},
		},
		{
			name: "cross_scheme_https_referer_on_http",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Referer":      "https://192.168.1.1:443/settings",
			},
		},
	}
	for _, tc := range csrfCases {
		t.Run(tc.name, func(t *testing.T) {
			host := "192.168.1.1:8080"
			if strings.HasPrefix(tc.name, "cross_scheme_") {
				host = "192.168.1.1:80"
			}
			rec := send(http.MethodPost, host, "/api/v1/settings", `{"lan_mode":"nat"}`, tc.headers)
			if rec.Code != http.StatusForbidden {
				t.Errorf("POST /api/v1/settings (%s) status = %d, want 403", tc.name, rec.Code)
			}
		})
	}

	// Cross-scheme http Origin/Referer on an HTTPS request must also be rejected,
	// while same-scheme https Origin on an HTTPS request succeeds.
	sendTLS := func(host string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings", strings.NewReader(`{"lan_mode":"nat"}`))
		req.RemoteAddr = "192.168.1.50:54321"
		req.Host = host
		req.TLS = &tls.ConnectionState{}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	for _, tc := range []struct {
		name    string
		host    string
		headers map[string]string
		want    int
	}{
		{
			name: "http_origin_on_https",
			host: "192.168.1.1:443",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Origin":       "http://192.168.1.1:80",
			},
			want: http.StatusForbidden,
		},
		{
			name: "http_referer_on_https",
			host: "192.168.1.1:443",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Referer":      "http://192.168.1.1:80/settings",
			},
			want: http.StatusForbidden,
		},
		{
			name: "https_origin_on_https",
			host: "192.168.1.1:443",
			headers: map[string]string{
				"Content-Type": "application/json",
				"Origin":       "https://192.168.1.1",
			},
			want: http.StatusOK,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := sendTLS(tc.host, tc.headers)
			if rec.Code != tc.want {
				t.Errorf("POST /api/v1/settings (%s) status = %d, want %d; body=%q", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// Same-origin Origin + Sec-Fetch-Site succeeds.
	rec := send(http.MethodPost, "192.168.1.1:8080", "/api/v1/settings", `{"lan_mode":"nat"}`, map[string]string{
		"Content-Type":   "application/json",
		"Origin":         "http://192.168.1.1:8080",
		"Sec-Fetch-Site": "same-origin",
	})
	if rec.Code != http.StatusOK {
		t.Errorf("POST /api/v1/settings (same-origin) status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}

	// 3. text/plain no-cors fetch JSON POST rejected with 415 Unsupported Media Type.
	rec = send(http.MethodPost, "192.168.1.1", "/api/v1/settings", `{"lan_mode":"static"}`, map[string]string{
		"Content-Type": "text/plain",
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("POST /api/v1/settings (text/plain) status = %d, want 415", rec.Code)
	}

	// 4. /ui/nat/add form POST without HX-Request or Sec-Fetch-Site: same-origin rejected with 403.
	rec = send(http.MethodPost, "192.168.1.1", "/ui/nat/add", "overlay_client_ip=10.128.0.5&local_lan_ip=192.168.1.5", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST /ui/nat/add without HX-Request status = %d, want 403", rec.Code)
	}
	if len(natBackend.Mappings()) != 0 {
		t.Errorf("NAT mappings mutated after rejected /ui/nat/add: len=%d, want 0", len(natBackend.Mappings()))
	}

	// With Sec-Fetch-Site: same-origin (or HX-Request: true), /ui/nat/add succeeds.
	rec = send(http.MethodPost, "192.168.1.1", "/ui/nat/add", "overlay_client_ip=10.128.0.5&local_lan_ip=192.168.1.5", map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
	})
	if rec.Code != http.StatusOK {
		t.Errorf("POST /ui/nat/add with Sec-Fetch-Site: same-origin status = %d, want 200", rec.Code)
	}
}

func TestRunWithCoordPubFileWithoutCoordAddrConfirmsBoot(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("coord-pub-only-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "coord-v1.pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}

	dir := t.TempDir()
	ubootPath := filepath.Join(dir, "uboot.dat")
	cmdlinePath := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p3 ro rootwait\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(cmdline) error: %v", err)
	}
	initState := updater.UbootState{
		Version:     updater.UbootDatVersion,
		BootCounter: 2,
		ActiveSlot:  updater.SlotB,
	}
	if err := updater.WriteUbootDatAtomic(ubootPath, initState); err != nil {
		t.Fatalf("WriteUbootDatAtomic() error: %v", err)
	}

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:          httpAddr,
			dataPath:        t.TempDir(),
			coordAddr:       "",
			coordPubFile:    pubPath,
			cmdlinePath:     cmdlinePath,
			ubootDatPath:    ubootPath,
			confirmBoot:     true,
			useMockBackends: true,
		})
	}()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, reqErr := client.Get("http://" + httpAddr + "/api/v1/health")
		if reqErr == nil {
			_ = resp.Body.Close() // Best-effort close during readiness poll.
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		cancelRun()
		t.Fatalf("endpoint with --coord-pub-file and empty --coord-addr failed to become ready")
	}

	gotState, err := updater.ReadUbootDat(ubootPath)
	if err != nil {
		cancelRun()
		t.Fatalf("ReadUbootDat() error: %v", err)
	}
	wantState := updater.UbootState{
		Version:     updater.UbootDatVersion,
		BootCounter: 0,
		ActiveSlot:  updater.SlotB,
	}
	if gotState != wantState {
		t.Errorf("uboot.dat = %+v, want %+v", gotState, wantState)
	}

	cancelRun()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error: %v", err)
	}
}

func TestRunDisablesOTAAutoApplyWhenConfirmBootFails(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("ota-confirm-fail-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "ota-pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write([]byte("rootfs-v3-payload")); err != nil {
		t.Fatalf("gzip.Write() error: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip.Close() error: %v", err)
	}
	gzBytes := gzBuf.Bytes()

	manifest, err := updater.SignReleaseManifest(signer, "v3.0.0", "rcn_os_update.img.gz", gzBytes)
	if err != nil {
		t.Fatalf("SignReleaseManifest() error: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("json.Marshal() error: %v", err)
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		resp := updater.GithubReleaseResult{
			Name:    "v3.0.0",
			TagName: "v3.0.0",
			Assets: []updater.GithubAsset{
				{Name: "rcn_os_update.img.gz", BrowserDownloadUrl: srv.URL + "/update.img.gz"},
				{Name: "release-manifest.json", BrowserDownloadUrl: srv.URL + "/manifest.json"},
			},
		}
		_ = json.NewEncoder(w).Encode(resp) // Test fixture response writer.
	})
	mux.HandleFunc("/update.img.gz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gzBytes) // Test fixture response writer.
	})
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(manifestJSON) // Test fixture response writer.
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	slotAPath := filepath.Join(dir, "slotA.img")
	slotBPath := filepath.Join(dir, "slotB.img")
	ubootPath := filepath.Join(dir, "uboot.dat")
	cmdlinePath := filepath.Join(dir, "cmdline")
	if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p2 ro rootwait\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(cmdline) error: %v", err)
	}
	if err := os.WriteFile(slotAPath, []byte("slot-a-orig"), 0o600); err != nil {
		t.Fatalf("WriteFile(slotA) error: %v", err)
	}
	if err := os.WriteFile(slotBPath, []byte("slot-b-fallback"), 0o600); err != nil {
		t.Fatalf("WriteFile(slotB) error: %v", err)
	}
	unconfirmed := updater.UbootState{
		Version:     updater.UbootDatVersion,
		BootCounter: 1,
		ActiveSlot:  updater.SlotA,
	}
	if err := updater.WriteUbootDatAtomic(ubootPath, unconfirmed); err != nil {
		t.Fatalf("WriteUbootDatAtomic() error: %v", err)
	}

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	stagedCh := make(chan string, 1)
	var applied atomic.Bool
	runCtx, cancelRun := context.WithCancel(t.Context())
	defer cancelRun()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:           httpAddr,
			dataPath:         dir,
			wgIface:          "wg0",
			lanIface:         "eth0",
			natTable:         "rcn_nat",
			cmdlinePath:      cmdlinePath,
			ubootDatPath:     ubootPath,
			confirmBoot:      true,
			remountBootRW:    func() error { return errors.New("simulated /uboot remount failure") },
			otaUpdateURL:     srv.URL + "/releases/latest",
			otaPubFile:       pubPath,
			otaArtifactName:  "rcn_os_update.img.gz",
			otaAutoApply:     true,
			otaCheckInterval: 50 * time.Millisecond,
			otaHTTPClient:    srv.Client(),
			otaABFlashConfig: &updater.ABFlashConfig{
				ActiveSlot:   updater.SlotA,
				SlotAPath:    slotAPath,
				SlotBPath:    slotBPath,
				UbootDatPath: ubootPath,
			},
			wgBackend:      wireguard.NewMemoryBackend(),
			probePingFn:    func(context.Context, string) bool { return false },
			probeCounterFn: func(context.Context) (map[uint32]uint64, error) { return nil, nil },
			onOTAStaged: func(_ *updater.ReleaseManifest, p string) {
				select {
				case stagedCh <- p:
				default:
				}
			},
			onOTAApplied: func(string) {
				applied.Store(true)
			},
		})
	}()

	// Because ConfirmBoot failed, auto-apply must be downgraded to staging-only
	// so the fallback slot B is never overwritten on an unconfirmed boot.
	select {
	case <-stagedCh:
	case <-time.After(5 * time.Second):
		cancelRun()
		t.Fatal("timed out waiting for staging-only fallback when ConfirmBoot fails")
	}
	cancelRun()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error: %v", err)
	}
	if applied.Load() {
		t.Error("onOTAApplied called despite ConfirmBoot failure")
	}
	if gotB, err := os.ReadFile(slotBPath); err != nil || string(gotB) != "slot-b-fallback" {
		t.Errorf("slot B modified despite ConfirmBoot failure: %q (err=%v)", string(gotB), err)
	}
}

func TestRunDoesNotConfirmBootWhenOTAPubFileMissingOrCorrupt(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) string
	}{
		{
			name: "missing_ota_pub_file",
			setup: func(_ *testing.T, dir string) string {
				return filepath.Join(dir, "does-not-exist.pub.json")
			},
		},
		{
			name: "corrupt_ota_pub_file",
			setup: func(t *testing.T, dir string) string {
				t.Helper()
				p := filepath.Join(dir, "corrupt-ota.pub.json")
				if err := os.WriteFile(p, []byte("{not-valid-v1-public-key"), 0o644); err != nil {
					t.Fatalf("WriteFile(corrupt ota pub) error: %v", err)
				}
				return p
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			ubootPath := filepath.Join(dir, "uboot.dat")
			cmdlinePath := filepath.Join(dir, "cmdline")
			if err := os.WriteFile(cmdlinePath, []byte("console=tty1 root=/dev/mmcblk0p3 ro rootwait\n"), 0o644); err != nil {
				t.Fatalf("WriteFile(cmdline) error: %v", err)
			}
			initState := updater.UbootState{
				Version:     updater.UbootDatVersion,
				BootCounter: 2,
				ActiveSlot:  updater.SlotB,
			}
			if err := updater.WriteUbootDatAtomic(ubootPath, initState); err != nil {
				t.Fatalf("WriteUbootDatAtomic() error: %v", err)
			}

			probeLis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen(probe) error: %v", err)
			}
			httpAddr := probeLis.Addr().String()
			if err := probeLis.Close(); err != nil {
				t.Fatalf("probeLis.Close() error: %v", err)
			}

			otaPubPath := tc.setup(t, dir)
			remounted := false
			err = run(t.Context(), logger, endpointConfig{
				listen:          httpAddr,
				dataPath:        t.TempDir(),
				cmdlinePath:     cmdlinePath,
				ubootDatPath:    ubootPath,
				confirmBoot:     true,
				remountBootRW:   func() error { remounted = true; return nil },
				remountBootRO:   func() error { remounted = true; return nil },
				otaUpdateURL:    "https://example.invalid/releases/latest",
				otaPubFile:      otaPubPath,
				useMockBackends: true,
			})
			if err == nil {
				t.Fatalf("run(%s) = nil, want non-nil error", tc.name)
			}
			if remounted {
				t.Errorf("remount hook was called despite OTA pub file failure (%s)", tc.name)
			}

			gotState, err := updater.ReadUbootDat(ubootPath)
			if err != nil {
				t.Fatalf("ReadUbootDat() error: %v", err)
			}
			if gotState != initState {
				t.Fatalf("uboot.dat state = %+v, want unchanged %+v (BootCounter must not be reset on startup error)", gotState, initState)
			}
		})
	}
}

func TestResolveEndpointVersion(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "empty", raw: "", want: defaultEndpointVersion},
		{name: "whitespace", raw: "   \t\n ", want: defaultEndpointVersion},
		{name: "unstamped_placeholder", raw: "{STABLE_RCN_VERSION}", want: defaultEndpointVersion},
		{name: "unstamped_placeholder_padded", raw: " {STABLE_RCN_VERSION} ", want: defaultEndpointVersion},
		{name: "default_dev", raw: defaultEndpointVersion, want: defaultEndpointVersion},
		{name: "release_tag", raw: "v0.1.0", want: "v0.1.0"},
		{name: "release_tag_trimmed", raw: " v1.2.3-rc1\n", want: "v1.2.3-rc1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := resolveEndpointVersion(tc.raw); got != tc.want {
				t.Errorf("resolveEndpointVersion(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	if got := endpointVersion(); got != defaultEndpointVersion && strings.HasPrefix(got, "{") {
		t.Errorf("endpointVersion() = %q, must not expose raw stamping placeholder", got)
	}
}

func TestCountPQRegisteredPeers(t *testing.T) {
	t.Parallel()

	genMLKEM := func(t *testing.T) (ekBytes []byte, commit [sha256.Size]byte) {
		t.Helper()
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			t.Fatalf("mlkem.GenerateKey1024() error: %v", err)
		}
		ekBytes = dk.EncapsulationKey().Bytes()
		commit = sha256.Sum256(ekBytes)
		return ekBytes, commit
	}

	makeWGPub := func(seed byte) [keytable.WGKeySize]byte {
		var pub [keytable.WGKeySize]byte
		pub[0] = seed
		pub[31] = seed ^ 0xA5
		return pub
	}

	selfPub := makeWGPub(0x01)
	selfEK, selfCommit := genMLKEM(t)
	selfRecord := &rcnpb.PeerRecord{
		NodeId:             1,
		WgPublicKey:        selfPub[:],
		MlkemPubkeySha256:  selfCommit[:],
		MlkemPublicKey:     selfEK,
		MlkemKeyRegistered: true,
	}

	inlineValidPub := makeWGPub(0x02)
	inlineValidEK, inlineValidCommit := genMLKEM(t)

	mismatchPub := makeWGPub(0x03)
	mismatchEK, mismatchCommit := genMLKEM(t)
	mismatchCommit[0] ^= 0xFF

	invalidKeyPub := makeWGPub(0x04)
	invalidKeyBytes := bytes.Repeat([]byte{0xFF}, mlkem.EncapsulationKeySize1024)
	invalidKeyCommit := sha256.Sum256(invalidKeyBytes)

	unbootedPub := makeWGPub(0x05)
	_, unbootedCommit := genMLKEM(t)

	compactPub := makeWGPub(0x06)
	_, compactCommit := genMLKEM(t)

	compactNonEmptyPub := makeWGPub(0x07)
	_, compactNonEmptyCommit := genMLKEM(t)

	unauthPub := makeWGPub(0x08)
	unauthEK, unauthCommit := genMLKEM(t)

	cases := []struct {
		name         string
		kt           *rcnpb.KeyTable
		selfPub      [keytable.WGKeySize]byte
		isAuthorized func([keytable.WGKeySize]byte) bool
		want         int
	}{
		{
			name:    "nil_key_table",
			kt:      nil,
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "self_only_excluded",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{selfRecord},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "self_absent_returns_zero",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					{
						NodeId:            2,
						WgPublicKey:       inlineValidPub[:],
						MlkemPubkeySha256: inlineValidCommit[:],
						MlkemPublicKey:    inlineValidEK,
					},
				},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "commitment_only_unbooted_peer_excluded",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:             5,
						WgPublicKey:        unbootedPub[:],
						MlkemPubkeySha256:  unbootedCommit[:],
						MlkemPublicKey:     nil,
						MlkemKeyRegistered: false,
					},
				},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "inline_valid_key_matching_commitment_counted",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:            2,
						WgPublicKey:       inlineValidPub[:],
						MlkemPubkeySha256: inlineValidCommit[:],
						MlkemPublicKey:    inlineValidEK,
					},
				},
			},
			selfPub: selfPub,
			want:    1,
		},
		{
			name: "inline_mismatched_commitment_excluded",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:             3,
						WgPublicKey:        mismatchPub[:],
						MlkemPubkeySha256:  mismatchCommit[:],
						MlkemPublicKey:     mismatchEK,
						MlkemKeyRegistered: true,
					},
				},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "inline_invalid_mlkem_key_bytes_excluded",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:             4,
						WgPublicKey:        invalidKeyPub[:],
						MlkemPubkeySha256:  invalidKeyCommit[:],
						MlkemPublicKey:     invalidKeyBytes,
						MlkemKeyRegistered: true,
					},
				},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "compact_registered_with_empty_inline_key_counted",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:             6,
						WgPublicKey:        compactPub[:],
						MlkemPubkeySha256:  compactCommit[:],
						MlkemPublicKey:     nil,
						MlkemKeyRegistered: true,
					},
				},
			},
			selfPub: selfPub,
			want:    1,
		},
		{
			name: "compact_registered_with_malformed_inline_key_excluded",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:             7,
						WgPublicKey:        compactNonEmptyPub[:],
						MlkemPubkeySha256:  compactNonEmptyCommit[:],
						MlkemPublicKey:     []byte("short-key"),
						MlkemKeyRegistered: true,
					},
				},
			},
			selfPub: selfPub,
			want:    0,
		},
		{
			name: "mixed_table_counts_only_eligible_authorized_remote_peers",
			kt: &rcnpb.KeyTable{
				Peers: []*rcnpb.PeerRecord{
					selfRecord,
					{
						NodeId:            2,
						WgPublicKey:       inlineValidPub[:],
						MlkemPubkeySha256: inlineValidCommit[:],
						MlkemPublicKey:    inlineValidEK,
					},
					{
						NodeId:             3,
						WgPublicKey:        mismatchPub[:],
						MlkemPubkeySha256:  mismatchCommit[:],
						MlkemPublicKey:     mismatchEK,
						MlkemKeyRegistered: true,
					},
					{
						NodeId:             5,
						WgPublicKey:        unbootedPub[:],
						MlkemPubkeySha256:  unbootedCommit[:],
						MlkemKeyRegistered: false,
					},
					{
						NodeId:             6,
						WgPublicKey:        compactPub[:],
						MlkemPubkeySha256:  compactCommit[:],
						MlkemKeyRegistered: true,
					},
					{
						NodeId:             8,
						WgPublicKey:        unauthPub[:],
						MlkemPubkeySha256:  unauthCommit[:],
						MlkemPublicKey:     unauthEK,
						MlkemKeyRegistered: true,
					},
				},
			},
			selfPub: selfPub,
			isAuthorized: func(pub [keytable.WGKeySize]byte) bool {
				return pub != unauthPub
			},
			want: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := countPQRegisteredPeers(tc.kt, tc.selfPub, tc.isAuthorized); got != tc.want {
				t.Errorf("countPQRegisteredPeers() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestEndpointPQDisabledReportsZeroPQRegisteredPeers(t *testing.T) {
	t.Parallel()

	signer, err := keytable.GenerateSignerV1("coord-pq-disabled-v1")
	if err != nil {
		t.Fatalf("GenerateSignerV1() error: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "coord-pub.json")
	if err := keytable.SavePublicKeyV1(pubPath, signer.PublicKeyV1()); err != nil {
		t.Fatalf("SavePublicKeyV1() error: %v", err)
	}

	coordStore, err := store.NewMemoryStore(signer, time.Hour, time.Now)
	if err != nil {
		t.Fatalf("NewMemoryStore() error: %v", err)
	}

	wgBackend := wireguard.NewMemoryBackend()
	selfPub, err := wgBackend.EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(self) error: %v", err)
	}
	peerPub, err := wireguard.NewMemoryBackend().EnsureKeyPair()
	if err != nil {
		t.Fatalf("EnsureKeyPair(peer) error: %v", err)
	}
	peerDK, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatalf("mlkem.GenerateKey1024() error: %v", err)
	}
	peerEK := peerDK.EncapsulationKey().Bytes()
	peerCommit := sha256.Sum256(peerEK)

	if _, err := coordStore.EnrollNode(1, selfPub, keytable.IPv4(10, 253, 0, 1), nil, "us-east"); err != nil {
		t.Fatalf("EnrollNode(1) error: %v", err)
	}
	if _, err := coordStore.EnrollNode(2, peerPub, keytable.IPv4(10, 253, 0, 2), nil, "us-west"); err != nil {
		t.Fatalf("EnrollNode(2) error: %v", err)
	}
	if _, err := coordStore.SetMLKEMCommitment(2, peerCommit); err != nil {
		t.Fatalf("SetMLKEMCommitment(2) error: %v", err)
	}
	if _, err := coordStore.RegisterMLKEMKey(2, peerEK); err != nil {
		t.Fatalf("RegisterMLKEMKey(2) error: %v", err)
	}

	coordSrv, err := server.New(coordStore, functionalNoopAuth{})
	if err != nil {
		t.Fatalf("server.New() error: %v", err)
	}

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error: %v", err)
	}
	grpcServer := grpc.NewServer()
	coordSrv.Register(grpcServer)
	grpcDone := make(chan struct{})
	go func() {
		defer close(grpcDone)
		_ = grpcServer.Serve(grpcLis)
	}()
	t.Cleanup(func() {
		grpcServer.GracefulStop()
		<-grpcDone
	})

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(probe) error: %v", err)
	}
	httpAddr := probeLis.Addr().String()
	if err := probeLis.Close(); err != nil {
		t.Fatalf("probeLis.Close() error: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- run(runCtx, logger, endpointConfig{
			listen:          httpAddr,
			dataPath:        t.TempDir(),
			coordAddr:       grpcLis.Addr().String(),
			coordPubFile:    pubPath,
			wgIface:         "wg0",
			lanIface:        "eth0",
			natTable:        "rcn_nat",
			pqListen:        "", // Explicitly disable PQ daemon.
			wgBackend:       wgBackend,
			useMockBackends: true,
		})
	}()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	var lastMetrics string
	synced := false
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + httpAddr + "/metrics")
		if err == nil {
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				lastMetrics = string(body)
				if strings.Contains(lastMetrics, "rcn_peer_count 1\n") {
					synced = true
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if err := <-runErrCh; err != nil {
		t.Fatalf("run() exited with error: %v", err)
	}
	if !synced {
		t.Fatalf("endpoint failed to sync remote peer within timeout; last /metrics:\n%s", lastMetrics)
	}
	if !strings.Contains(lastMetrics, "rcn_pq_registered_peers 0\n") {
		t.Errorf("GET /metrics with --pq-listen='' expected rcn_pq_registered_peers 0, got:\n%s", lastMetrics)
	}
}
