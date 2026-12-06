package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"retrocomp.network/coord/server"
	"retrocomp.network/coord/store"
	"retrocomp.network/endpoint/controllers"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/syncer"
	"retrocomp.network/endpoint/wireguard"
	rcnpb "retrocomp.network/librcn-api"
	"retrocomp.network/pkg/keytable"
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
	srv := httptest.NewServer(newRouter(database, nil, natBackend))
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
	httpSrv := httptest.NewServer(newRouter(database, s, natBackend))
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
