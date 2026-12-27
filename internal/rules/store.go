package rules

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// Store holds user-managed block and allow rules and persists each change.
type Store struct {
	mu          sync.RWMutex
	blocked     map[string]struct{}
	allowed     map[string]struct{}
	blockedPath string
	allowedPath string
}

// Open loads the user-managed rule files, creating empty files when needed.
func Open(blockedPath, allowedPath string) (*Store, error) {
	blocked, err := load(blockedPath)
	if err != nil {
		return nil, err
	}
	allowed, err := load(allowedPath)
	if err != nil {
		return nil, err
	}

	return &Store{
		blocked:     blocked,
		allowed:     allowed,
		blockedPath: blockedPath,
		allowedPath: allowedPath,
	}, nil
}

func (store *Store) IsBlocked(name string) bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return matches(store.blocked, name)
}

func (store *Store) IsAllowed(name string) bool {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return matches(store.allowed, name)
}

func (store *Store) Blocked() []string {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return sorted(store.blocked)
}

func (store *Store) Allowed() []string {
	store.mu.RLock()
	defer store.mu.RUnlock()
	return sorted(store.allowed)
}

func (store *Store) AddBlocked(name string) (bool, error) {
	return store.update("block", name, true)
}

func (store *Store) AddAllowed(name string) (bool, error) {
	return store.update("allow", name, true)
}

func (store *Store) RemoveBlocked(name string) (bool, error) {
	return store.update("block", name, false)
}

func (store *Store) RemoveAllowed(name string) (bool, error) {
	return store.update("allow", name, false)
}

func (store *Store) update(kind, value string, add bool) (bool, error) {
	domain, err := normalize(value)
	if err != nil {
		return false, err
	}

	store.mu.Lock()
	defer store.mu.Unlock()

	current := store.blocked
	path := store.blockedPath
	if kind == "allow" {
		current = store.allowed
		path = store.allowedPath
	}

	_, exists := current[domain]
	if add && exists {
		return false, nil
	}
	if !add && !exists {
		return false, nil
	}

	next := make(map[string]struct{}, len(current)+1)
	for existing := range current {
		next[existing] = struct{}{}
	}
	if add {
		next[domain] = struct{}{}
	} else {
		delete(next, domain)
	}

	if err := save(path, next); err != nil {
		return false, err
	}
	if kind == "allow" {
		store.allowed = next
	} else {
		store.blocked = next
	}
	return true, nil
}

func load(path string) (map[string]struct{}, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		empty := make(map[string]struct{})
		if saveErr := save(path, empty); saveErr != nil {
			return nil, saveErr
		}
		return empty, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open rules file %q: %w", path, err)
	}
	defer file.Close()

	domains := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := scanner.Text()
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		value := strings.TrimSpace(line)
		if value == "" {
			continue
		}
		domain, err := normalize(value)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		domains[domain] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read rules file %q: %w", path, err)
	}
	return domains, nil
}

func normalize(value string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if domain == "" {
		return "", fmt.Errorf("domain is empty")
	}
	if net.ParseIP(domain) != nil {
		return "", fmt.Errorf("%q is an IP address; enter a domain name", value)
	}
	if _, ok := dns.IsDomainName(dns.Fqdn(domain)); !ok {
		return "", fmt.Errorf("invalid domain %q", value)
	}
	return domain, nil
}

func matches(domains map[string]struct{}, name string) bool {
	name = strings.TrimSuffix(strings.ToLower(dns.Fqdn(name)), ".")
	for name != "" {
		if _, found := domains[name]; found {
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

func sorted(domains map[string]struct{}) []string {
	result := make([]string, 0, len(domains))
	for domain := range domains {
		result = append(result, domain)
	}
	sort.Strings(result)
	return result
}

func save(path string, domains map[string]struct{}) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create rules directory: %w", err)
	}

	var data bytes.Buffer
	data.WriteString("# Managed by GoDNS. One domain per line.\n")
	for _, domain := range sorted(domains) {
		data.WriteString(domain)
		data.WriteByte('\n')
	}

	temp, err := os.CreateTemp(dir, ".godns-rules-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary rules file: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := temp.Write(data.Bytes()); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write rules file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary rules file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace rules file %q: %w", path, err)
	}
	return nil
}
