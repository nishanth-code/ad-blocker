package upstream

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Resolver sends DNS messages to an upstream server.
type Resolver interface {
	Resolve(message *dns.Msg) (*dns.Msg, error)
}

// New selects DNS-over-HTTPS for an HTTPS URL, or ordinary DNS for host:port.
func New(address string, timeout time.Duration) (Resolver, error) {
	if timeout <= 0 {
		return nil, fmt.Errorf("upstream timeout must be greater than zero")
	}
	if strings.TrimSpace(address) == "" {
		return nil, fmt.Errorf("upstream address is empty")
	}

	if strings.HasPrefix(strings.ToLower(address), "https://") {
		endpoint, err := url.Parse(address)
		if err != nil || endpoint.Host == "" {
			return nil, fmt.Errorf("invalid DNS-over-HTTPS endpoint %q", address)
		}
		endpoint.Scheme = strings.ToLower(endpoint.Scheme)
		return &DoHResolver{
			endpoint: endpoint.String(),
			client:   &http.Client{Timeout: timeout},
		}, nil
	}
	if strings.Contains(address, "://") {
		return nil, fmt.Errorf("unsupported upstream scheme in %q; use HTTPS or host:port", address)
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, fmt.Errorf("plain DNS upstream must be host:port: %w", err)
	}
	return &DNSResolver{address: address, timeout: timeout}, nil
}

type DNSResolver struct {
	address string
	timeout time.Duration
}

func (resolver *DNSResolver) Resolve(message *dns.Msg) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: resolver.timeout}
	response, _, err := client.Exchange(message, resolver.address)
	if err != nil {
		return nil, fmt.Errorf("UDP exchange: %w", err)
	}
	if response == nil {
		return nil, fmt.Errorf("UDP exchange returned an empty response")
	}
	if !response.Truncated {
		return response, nil
	}

	client.Net = "tcp"
	response, _, err = client.Exchange(message, resolver.address)
	if err != nil {
		return nil, fmt.Errorf("TCP retry after truncated UDP response: %w", err)
	}
	if response == nil {
		return nil, fmt.Errorf("TCP exchange returned an empty response")
	}
	return response, nil
}

type DoHResolver struct {
	endpoint string
	client   *http.Client
}

func (resolver *DoHResolver) Resolve(message *dns.Msg) (*dns.Msg, error) {
	wireMessage, err := message.Pack()
	if err != nil {
		return nil, fmt.Errorf("encode DNS request: %w", err)
	}

	request, err := http.NewRequest(http.MethodPost, resolver.endpoint, bytes.NewReader(wireMessage))
	if err != nil {
		return nil, fmt.Errorf("create DoH request: %w", err)
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")

	response, err := resolver.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("send DoH request: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("DoH endpoint returned HTTP %s", response.Status)
	}

	const maxDNSMessageSize = 65535
	wireResponse, err := io.ReadAll(io.LimitReader(response.Body, maxDNSMessageSize+1))
	if err != nil {
		return nil, fmt.Errorf("read DoH response: %w", err)
	}
	if len(wireResponse) == 0 || len(wireResponse) > maxDNSMessageSize {
		return nil, fmt.Errorf("DoH endpoint returned an invalid DNS message size: %d", len(wireResponse))
	}

	messageResponse := new(dns.Msg)
	if err := messageResponse.Unpack(wireResponse); err != nil {
		return nil, fmt.Errorf("decode DoH response: %w", err)
	}
	if !messageResponse.Response || messageResponse.Id != message.Id {
		return nil, fmt.Errorf("DoH endpoint returned a mismatched DNS response")
	}
	return messageResponse, nil
}
