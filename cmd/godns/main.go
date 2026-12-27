package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/nishanth-code/ad-blocker/internal/blocklist"
	"github.com/nishanth-code/ad-blocker/internal/cache"
	"github.com/nishanth-code/ad-blocker/internal/dnsserver"
	"github.com/nishanth-code/ad-blocker/internal/querylog"
	"github.com/nishanth-code/ad-blocker/internal/rules"
	"github.com/nishanth-code/ad-blocker/internal/upstream"
	"github.com/nishanth-code/ad-blocker/internal/webui"
)

func main() {
	if err := run(); err != nil {
		slog.Error("GoDNS stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	listenAddress := flag.String("listen", "127.0.0.1:53", "address for UDP and TCP DNS listeners")
	webListenAddress := flag.String("web-listen", "127.0.0.1:8080", "address for the local rules page; empty disables it")
	upstreamAddress := flag.String("upstream", "https://cloudflare-dns.com/dns-query", "DoH URL or plain DNS host:port")
	blocklistPath := flag.String("blocklist", "configs/blocked-domains.txt", "path to the imported base domain blocklist")
	blocklistURL := flag.String("blocklist-url", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "HTTPS URL for the base blocklist refresh")
	customBlockPath := flag.String("custom-blocklist", "configs/custom-blocked-domains.txt", "path to custom block rules")
	allowlistPath := flag.String("allowlist", "configs/allowed-domains.txt", "path to allow rules")
	cacheSize := flag.Int("cache-size", 25000, "maximum cached DNS answers; 0 disables caching")
	queryLogSize := flag.Int("query-log-size", 500, "maximum recent DNS queries kept in memory")
	timeout := flag.Duration("timeout", 8*time.Second, "upstream DNS query timeout")
	flag.Parse()

	if *timeout <= 0 {
		return fmt.Errorf("timeout must be greater than zero")
	}
	if *cacheSize < 0 {
		return fmt.Errorf("cache-size cannot be negative")
	}
	if *queryLogSize <= 0 {
		return fmt.Errorf("query-log-size must be greater than zero")
	}
	blocks, err := blocklist.NewManager(*blocklistPath, *blocklistURL)
	if err != nil {
		return err
	}
	userRules, err := rules.Open(*customBlockPath, *allowlistPath)
	if err != nil {
		return err
	}
	upstreamResolver, err := upstream.New(*upstreamAddress, *timeout)
	if err != nil {
		return err
	}
	cachedResolver := cache.New(upstreamResolver, *cacheSize)
	history := querylog.New(*queryLogSize)
	webHandler, err := webui.New(userRules, blocks, cachedResolver, history)
	if err != nil {
		return err
	}

	packetConn, err := net.ListenPacket("udp", *listenAddress)
	if err != nil {
		return fmt.Errorf("bind UDP listener at %s: %w", *listenAddress, err)
	}
	tcpListener, err := net.Listen("tcp", *listenAddress)
	if err != nil {
		_ = packetConn.Close()
		return fmt.Errorf("bind TCP listener at %s: %w", *listenAddress, err)
	}

	var webListener net.Listener
	if *webListenAddress != "" {
		webListener, err = net.Listen("tcp", *webListenAddress)
		if err != nil {
			_ = tcpListener.Close()
			_ = packetConn.Close()
			return fmt.Errorf("bind local rules page at %s: %w", *webListenAddress, err)
		}
	}

	handler := dnsserver.NewHandler(blocks, userRules, cachedResolver, history)
	udpServer := &dns.Server{PacketConn: packetConn, Net: "udp", Handler: handler}
	tcpServer := &dns.Server{Listener: tcpListener, Net: "tcp", Handler: handler}

	var webServer *http.Server
	if webListener != nil {
		webServer = &http.Server{Handler: webHandler, ReadHeaderTimeout: 5 * time.Second}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErrors := make(chan error, 3)
	go func() {
		if err := udpServer.ActivateAndServe(); err != nil && ctx.Err() == nil {
			serverErrors <- fmt.Errorf("UDP DNS listener: %w", err)
		}
	}()
	go func() {
		if err := tcpServer.ActivateAndServe(); err != nil && ctx.Err() == nil {
			serverErrors <- fmt.Errorf("TCP DNS listener: %w", err)
		}
	}()
	if webServer != nil {
		go func() {
			if err := webServer.Serve(webListener); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				serverErrors <- fmt.Errorf("web interface: %w", err)
			}
		}()
	}

	webAddress := "disabled"
	if webListener != nil {
		webAddress = *webListenAddress
	}
	slog.Info("GoDNS listening",
		"dns_address", *listenAddress,
		"web_interface", webAddress,
		"upstream", *upstreamAddress,
		"cache_capacity", *cacheSize,
		"query_log_capacity", *queryLogSize,
		"base_blocked_domains", blocks.Len(),
		"custom_blocked_domains", len(userRules.Blocked()),
		"allowed_domains", len(userRules.Allowed()),
	)

	shutdown := func() {
		if webServer != nil {
			shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = webServer.Shutdown(shutdownContext)
			cancel()
		}
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	}

	select {
	case err := <-serverErrors:
		stop()
		shutdown()
		return err
	case <-ctx.Done():
		shutdown()
		return nil
	}
}
