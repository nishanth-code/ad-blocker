package dnsserver

import (
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/nishanth-code/ad-blocker/internal/blocklist"
	"github.com/nishanth-code/ad-blocker/internal/querylog"
	"github.com/nishanth-code/ad-blocker/internal/rules"
	"github.com/nishanth-code/ad-blocker/internal/upstream"
)

type cacheAwareResolver interface {
	ResolveWithCacheStatus(*dns.Msg) (*dns.Msg, bool, error)
}

// Handler applies allow rules, block rules, cache lookup, then upstream forwarding.
type Handler struct {
	blocks    *blocklist.Manager
	userRules *rules.Store
	resolver  upstream.Resolver
	history   *querylog.Buffer
}

func NewHandler(blocks *blocklist.Manager, userRules *rules.Store, resolver upstream.Resolver, history *querylog.Buffer) *Handler {
	return &Handler{blocks: blocks, userRules: userRules, resolver: resolver, history: history}
}

func (handler *Handler) ServeDNS(writer dns.ResponseWriter, request *dns.Msg) {
	started := time.Now()
	entry := querylog.Entry{
		At:     started,
		Client: clientAddress(writer),
	}
	defer func() {
		entry.Latency = time.Since(started).Round(time.Millisecond).String()
		handler.history.Record(entry)
	}()

	if len(request.Question) == 0 {
		entry.Name = "-"
		entry.Type = "-"
		entry.Outcome = "Rejected"
		entry.Source = "Local"
		entry.ResponseCode = "FORMERR"
		writeResponse(writer, request, dns.RcodeFormatError)
		return
	}

	entry.Name = strings.TrimSuffix(strings.ToLower(dns.Fqdn(request.Question[0].Name)), ".")
	entry.Type = questionType(request.Question[0].Qtype)
	allowed := false
	for _, question := range request.Question {
		name := strings.TrimSuffix(strings.ToLower(dns.Fqdn(question.Name)), ".")
		if handler.userRules.IsAllowed(question.Name) {
			allowed = true
			continue
		}
		if handler.userRules.IsBlocked(question.Name) {
			entry.Name = name
			entry.Type = questionType(question.Qtype)
			entry.Outcome = "Blocked"
			entry.Source = "Custom rule"
			entry.ResponseCode = "NXDOMAIN"
			slog.Info("blocked DNS query", "name", question.Name, "client", writer.RemoteAddr())
			writeResponse(writer, request, dns.RcodeNameError)
			return
		}
		if handler.blocks.Blocks(question.Name) {
			entry.Name = name
			entry.Type = questionType(question.Qtype)
			entry.Outcome = "Blocked"
			entry.Source = "Base list"
			entry.ResponseCode = "NXDOMAIN"
			slog.Info("blocked DNS query", "name", question.Name, "client", writer.RemoteAddr())
			writeResponse(writer, request, dns.RcodeNameError)
			return
		}
	}

	var response *dns.Msg
	var cacheHit bool
	var err error
	if resolver, ok := handler.resolver.(cacheAwareResolver); ok {
		response, cacheHit, err = resolver.ResolveWithCacheStatus(request)
	} else {
		response, err = handler.resolver.Resolve(request)
	}
	if err != nil {
		entry.Outcome = "Failed"
		entry.Source = "Upstream"
		entry.ResponseCode = "SERVFAIL"
		slog.Warn("upstream DNS query failed", "name", request.Question[0].Name, "err", err)
		writeResponse(writer, request, dns.RcodeServerFailure)
		return
	}

	if allowed {
		entry.Outcome = "Allowed"
	} else {
		entry.Outcome = "Resolved"
	}
	if cacheHit {
		entry.Source = "Cache"
	} else {
		entry.Source = "Upstream"
	}
	entry.ResponseCode = rcodeName(response.Rcode)
	if err := writer.WriteMsg(response); err != nil {
		slog.Warn("could not send DNS response", "name", request.Question[0].Name, "err", err)
	}
}

func questionType(recordType uint16) string {
	if name, ok := dns.TypeToString[recordType]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", recordType)
}

func rcodeName(code int) string {
	if name, ok := dns.RcodeToString[code]; ok {
		return name
	}
	return "RCODE"
}

func clientAddress(writer dns.ResponseWriter) string {
	if writer == nil || writer.RemoteAddr() == nil {
		return ""
	}
	address := writer.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

func writeResponse(writer dns.ResponseWriter, request *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(request, code)
	if err := writer.WriteMsg(response); err != nil {
		slog.Warn("could not send DNS response", "err", err)
	}
}
