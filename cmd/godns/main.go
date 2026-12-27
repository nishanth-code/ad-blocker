package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/nishanth-code/ad-blocker/internal/blocklist"
	"github.com/nishanth-code/ad-blocker/internal/dnsserver"
	"github.com/nishanth-code/ad-blocker/internal/upstream"
)

func main() {
	if err := run(); err != nil {
		slog.Error("GoDNS stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	listenAddress := flag.String("listen", "127.0.0.1:5353", "address for UDP and TCP DNS listeners")
	upstreamAddress := flag.String("upstream", "https://cloudflare-dns.com/dns-query", "DoH URL or plain DNS host:port")
	blocklistPath := flag.String("blocklist", "configs/blocked-domains.txt", "path to the domain blocklist")
	timeout := flag.Duration("timeout", 3*time.Second, "upstream query timeout")
	flag.Parse()

	if *timeout <= 0 {
		return fmt.Errorf("timeout must be greater than zero")
	}
	blocks, err := blocklist.Load(*blocklistPath)
	if err != nil {
		return err
	}
	resolver, err := upstream.New(*upstreamAddress, *timeout)
	if err != nil {
		return err
	}

	handler := dnsserver.NewHandler(blocks, resolver)
	udpServer := &dns.Server{Addr: *listenAddress, Net: "udp", Handler: handler}
	tcpServer := &dns.Server{Addr: *listenAddress, Net: "tcp", Handler: handler}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErrors := make(chan error, 2)
	serve := func(server *dns.Server) {
		if err := server.ListenAndServe(); err != nil {
			serverErrors <- err
		}
	}
	go serve(udpServer)
	go serve(tcpServer)

	slog.Info("GoDNS starting", "address", *listenAddress, "upstream", *upstreamAddress, "blocked_domains", blocks.Len())
	select {
	case err := <-serverErrors:
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
		return err
	case <-ctx.Done():
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
		return nil
	}
}
