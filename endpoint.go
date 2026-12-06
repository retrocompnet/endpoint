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
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"retrocomp.network/endpoint/controllers"
	"retrocomp.network/endpoint/db"
	"retrocomp.network/endpoint/nat"
	"retrocomp.network/endpoint/pqdaemon"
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
	flagUseMockBackends  = flag.Bool("use-mock-backends", false, "Use in-memory WireGuard and NAT backends for non-root local testing")
)

const (
	// RcnEndpointVersion is the reported endpoint daemon version.
	RcnEndpointVersion = "0.0.1"

	httpShutdownTimeout = 5 * time.Second
)

type endpointConfig struct {
	listen           string
	dataPath         string
	coordAddr        string
	coordPubFile     string
	wgIface          string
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
	relayAddr        string
	useMockBackends  bool
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		log.Printf("%s %s", r.Method, r.RequestURI)
	})
}

func newRouter(
	database *db.Database,
	syncProvider controllers.SyncStatusProvider,
	traversalProvider controllers.TraversalStatusProvider,
	natBackend wireguard.NATBackend,
	dnsZone *rcndns.ZoneStore,
	dnsDomain string,
) *mux.Router {
	router := mux.NewRouter()
	router.PathPrefix("/static/").Handler(
		http.FileServer(http.FS(statics)))
	router.Handle("/favicon.ico",
		http.RedirectHandler("/static/images/favicon.ico", http.StatusFound))
	router.Use(loggingMiddleware)

	dashboardHandler := controllers.NewDashboardHandler(database, templates)
	if syncProvider != nil {
		dashboardHandler.SetSyncStatusProvider(syncProvider)
	}
	dashboardHandler.RegisterPages(router)

	apiHandler := controllers.NewApiHandler(database, nil)
	if syncProvider != nil {
		apiHandler.SetSyncStatusProvider(syncProvider)
	}
	if traversalProvider != nil {
		apiHandler.SetTraversalStatusProvider(traversalProvider)
	}
	if natBackend != nil {
		apiHandler.SetNATBackend(natBackend)
	}
	if dnsZone != nil {
		apiHandler.SetDNSZone(dnsZone, dnsDomain)
	}

	metricsHandler := controllers.NewMetricsHandler(database, syncProvider)
	if traversalProvider != nil {
		metricsHandler.SetTraversalStatusProvider(traversalProvider)
	}

	router.PathPrefix("/api/v1/").Handler(apiHandler)
	router.Handle("/metrics", metricsHandler)
	return router
}

func run(ctx context.Context, logger *slog.Logger, cfg endpointConfig) error {
	if (cfg.coordAddr != "") != (cfg.coordPubFile != "") {
		return errors.New("both --coord-addr and --coord-pub-file must be provided together")
	}

	if cfg.dataPath != "" {
		if err := os.MkdirAll(cfg.dataPath, 0o755); err != nil {
			return fmt.Errorf("create data directory %q: %w", cfg.dataPath, err)
		}
	}

	dbPath := filepath.Join(cfg.dataPath, "endpoint.db")
	database, err := db.New(dbPath)
	if err != nil {
		return fmt.Errorf("open database %q: %w", dbPath, err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			logger.Warn("close database", "err", closeErr)
		}
	}()

	mlkemKP, err := wireguard.EnsureMLKEMKeyPair(database)
	if err != nil {
		return fmt.Errorf("ensure ML-KEM-1024 keypair: %w", err)
	}

	var natBackend wireguard.NATBackend
	if cfg.useMockBackends {
		natBackend = nat.NewMemoryBackend()
	} else {
		nb, err := nat.NewNFTablesBackend(cfg.natTable, cfg.wgIface, cfg.lanIface)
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

	var (
		syncProvider      controllers.SyncStatusProvider
		traversalProvider controllers.TraversalStatusProvider
		syncWG            sync.WaitGroup
		coordConn         *grpc.ClientConn
		coordClient       rcnpb.CoordinationClient
		stunRefresher     *traversal.STUNRefresher
		relayFallback     *traversal.RelayFallback
		dnsZone           *rcndns.ZoneStore
		dnsDomain         string
	)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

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
		dnsConn, listenErr := lc.ListenPacket(runCtx, "udp", cfg.dnsListen)
		if listenErr != nil {
			return fmt.Errorf("listen DNS UDP on %q: %w", cfg.dnsListen, listenErr)
		}
		defer func() {
			if closeErr := dnsConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				logger.Warn("close DNS UDP listener", "err", closeErr)
			}
		}()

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

		var wgBackend wireguard.Backend
		if cfg.useMockBackends {
			wgBackend = wireguard.NewMemoryBackend()
		} else {
			wgBackend, err = wireguard.NewWGCommandBackend(cfg.wgIface, database)
			if err != nil {
				return fmt.Errorf("initialize wireguard backend: %w", err)
			}
		}

		selfPub, err := wgBackend.EnsureKeyPair()
		if err != nil {
			return fmt.Errorf("ensure wireguard keypair: %w", err)
		}
		if cfg.useMockBackends {
			pubB64 := base64.StdEncoding.EncodeToString(selfPub[:])
			if err := database.PutKey(wireguard.PublicKeySettingKey, pubB64); err != nil {
				return fmt.Errorf("persist mock public key: %w", err)
			}
		}

		coordConn, err = grpc.NewClient(cfg.coordAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return fmt.Errorf("dial coordination server %q: %w", cfg.coordAddr, err)
		}
		defer func() {
			if closeErr := coordConn.Close(); closeErr != nil {
				logger.Warn("close coordination gRPC connection", "err", closeErr)
			}
		}()

		coordClient = rcnpb.NewCoordinationClient(coordConn)
		syncerCfg := syncer.Config{
			Client:     coordClient,
			Verifier:   verifier,
			Backend:    wgBackend,
			DB:         database,
			SelfPubKey: selfPub,
		}

		if cfg.relayAddr != "" {
			relayFallback, err = traversal.NewRelayFallback(traversal.RelayConfig{
				RelayAddr: cfg.relayAddr,
				SelfWGPub: selfPub,
			})
			if err != nil {
				return fmt.Errorf("initialize blind relay fallback: %w", err)
			}
		}

		var (
			s      *syncer.Syncer
			pqd    *pqdaemon.Daemon
			pqConn net.PacketConn
		)
		if cfg.pqListen != "" {
			var lc net.ListenConfig
			pqConn, err = lc.ListenPacket(runCtx, "udp", cfg.pqListen)
			if err != nil {
				return fmt.Errorf("listen PQ UDP %q: %w", cfg.pqListen, err)
			}
			defer func() {
				if closeErr := pqConn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					logger.Warn("close PQ UDP listener", "err", closeErr)
				}
			}()

			pqCfg := pqdaemon.Config{
				SelfWGPub:      selfPub,
				SelfMLKEM:      mlkemKP,
				RotateInterval: cfg.pqRotateInterval,
				OnPSKUpdated: func(peerWGPub [32]byte, psk [32]byte) {
					if setErr := s.SetPeerPSK(peerWGPub, psk); setErr != nil {
						logger.Warn("apply negotiated PQ PSK", "err", setErr)
					}
				},
			}
			if relayFallback != nil {
				pqCfg.SendPacket = func(peerWGPub [32]byte, directAddr string, pkt []byte) error {
					directSend := func(addr string, payload []byte) error {
						udpAddr, resolveErr := net.ResolveUDPAddr("udp", addr)
						if resolveErr != nil {
							return resolveErr
						}
						_, writeErr := pqConn.WriteTo(payload, udpAddr)
						return writeErr
					}
					_, sendErr := relayFallback.SendToPeer(peerWGPub, directAddr, directSend, pkt)
					return sendErr
				}
			}

			pqd, err = pqdaemon.New(pqCfg)
			if err != nil {
				return fmt.Errorf("initialize PQ PSK daemon: %w", err)
			}
			syncerCfg.OnKeyTableApplied = func(kt *rcnpb.KeyTable) {
				if updErr := pqd.UpdateKeyTable(kt); updErr != nil {
					logger.Warn("update PQ PSK daemon key table", "err", updErr)
				}
			}
			syncerCfg.OnLeaseExpired = func() {
				pqd.PurgeAll()
			}
		}

		s, err = syncer.New(syncerCfg)
		if err != nil {
			return fmt.Errorf("initialize keytable syncer: %w", err)
		}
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
				var onPacket func(sender [32]byte, payload []byte) ([]byte, error)
				if pqd != nil {
					onPacket = func(_ [32]byte, payload []byte) ([]byte, error) {
						return pqd.HandlePacket(payload, nil)
					}
				}
				if relayErr := relayFallback.Run(runCtx, onPacket); relayErr != nil && !errors.Is(relayErr, context.Canceled) {
					logger.Error("blind relay fallback exited with error", "err", relayErr)
				}
			}()
			logger.Info("started blind relay fallback", "relay_addr", cfg.relayAddr)
		}

		logger.Info("started coordination keytable syncer",
			"coord_addr", cfg.coordAddr,
			"coord_key_id", pubKey.KeyID,
			"use_mock_backends", cfg.useMockBackends,
		)
	}

	if cfg.stunAddr != "" {
		stunRefresher, err = traversal.NewSTUNRefresher(traversal.STUNConfig{
			STUNAddr:    cfg.stunAddr,
			CoordClient: coordClient,
			Interval:    cfg.stunInterval,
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

	lis, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", cfg.listen, err)
	}

	server := &http.Server{
		Handler:      newRouter(database, syncProvider, traversalProvider, natBackend, dnsZone, dnsDomain),
		Addr:         cfg.listen,
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- server.Serve(lis)
	}()

	logger.Info("RCN Endpoint HTTP server listening",
		"version", RcnEndpointVersion,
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

func main() {
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("RCN Endpoint starting", "version", RcnEndpointVersion)

	go updater.Updater()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := endpointConfig{
		listen:           *flagListen,
		dataPath:         *flagDataPath,
		coordAddr:        *flagCoordAddr,
		coordPubFile:     *flagCoordPubFile,
		wgIface:          *flagWGIface,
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
		useMockBackends:  *flagUseMockBackends,
	}
	if err := run(ctx, logger, cfg); err != nil {
		logger.Error("RCN Endpoint exited with error", "err", err)
		os.Exit(1)
	}
}
