package dnsserver

import (
	"log/slog"

	"github.com/miekg/dns"

	"github.com/nishanth-code/ad-blocker/internal/blocklist"
	"github.com/nishanth-code/ad-blocker/internal/rules"
	"github.com/nishanth-code/ad-blocker/internal/upstream"
)

// Handler applies allow rules, block rules, then forwards remaining DNS questions.
type Handler struct {
	blocks    *blocklist.Manager
	userRules *rules.Store
	resolver  upstream.Resolver
}

func NewHandler(blocks *blocklist.Manager, userRules *rules.Store, resolver upstream.Resolver) *Handler {
	return &Handler{blocks: blocks, userRules: userRules, resolver: resolver}
}

func (handler *Handler) ServeDNS(writer dns.ResponseWriter, request *dns.Msg) {
	if len(request.Question) == 0 {
		writeResponse(writer, request, dns.RcodeFormatError)
		return
	}

	for _, question := range request.Question {
		if handler.userRules.IsAllowed(question.Name) {
			continue
		}
		if handler.blocks.Blocks(question.Name) || handler.userRules.IsBlocked(question.Name) {
			slog.Info("blocked DNS query", "name", question.Name, "client", writer.RemoteAddr())
			writeResponse(writer, request, dns.RcodeNameError)
			return
		}
	}

	response, err := handler.resolver.Resolve(request)
	if err != nil {
		slog.Warn("upstream DNS query failed", "name", request.Question[0].Name, "err", err)
		writeResponse(writer, request, dns.RcodeServerFailure)
		return
	}

	if err := writer.WriteMsg(response); err != nil {
		slog.Warn("could not send DNS response", "name", request.Question[0].Name, "err", err)
	}
}

func writeResponse(writer dns.ResponseWriter, request *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(request, code)
	if err := writer.WriteMsg(response); err != nil {
		slog.Warn("could not send DNS response", "err", err)
	}
}
