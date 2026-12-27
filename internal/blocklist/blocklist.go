package blocklist

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/miekg/dns"
)

// List stores normalized domains. A rule matches that domain and its subdomains.
type List struct {
	domains map[string]struct{}
}

// Load reads plain domain lists and hosts-file entries. Blank lines and comments are ignored.
func Load(path string) (*List, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open blocklist %q: %w", path, err)
	}
	defer file.Close()

	list := &List{domains: make(map[string]struct{})}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := scanner.Text()
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		// Hosts files begin with an address followed by one or more hostnames.
		domains := fields
		if net.ParseIP(fields[0]) != nil {
			domains = fields[1:]
		}

		for _, candidate := range domains {
			domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
			if domain == "" || net.ParseIP(domain) != nil {
				continue
			}
			if _, ok := dns.IsDomainName(dns.Fqdn(domain)); !ok {
				return nil, fmt.Errorf("%s:%d: invalid domain %q", path, lineNo, domain)
			}
			list.domains[domain] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read blocklist %q: %w", path, err)
	}

	return list, nil
}

// Blocks reports whether name matches a listed domain or a subdomain.
func (list *List) Blocks(name string) bool {
	if list == nil {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(dns.Fqdn(name)), ".")
	for name != "" {
		if _, blocked := list.domains[name]; blocked {
			return true
		}
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return false
		}
		name = name[dot+1:]
	}
	return false
}

func (list *List) Len() int {
	if list == nil {
		return 0
	}
	return len(list.domains)
}
