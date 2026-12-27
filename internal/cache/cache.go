package cache

import (
	"container/list"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/nishanth-code/ad-blocker/internal/upstream"
)

// Stats describes the in-memory DNS answer cache.
type Stats struct {
	Hits      uint64
	Misses    uint64
	Evictions uint64
	Entries   int
	Capacity  int
}

// CachingResolver checks the cache before calling its upstream resolver.
type CachingResolver struct {
	upstream upstream.Resolver
	cache    *dnsCache
}

func New(upstreamResolver upstream.Resolver, capacity int) *CachingResolver {
	if capacity < 0 {
		capacity = 0
	}
	return &CachingResolver{
		upstream: upstreamResolver,
		cache: &dnsCache{
			capacity: capacity,
			entries:  make(map[string]*list.Element),
			order:    list.New(),
		},
	}
}

func (resolver *CachingResolver) Resolve(query *dns.Msg) (*dns.Msg, error) {
	response, _, err := resolver.ResolveWithCacheStatus(query)
	return response, err
}

// ResolveWithCacheStatus also reports whether the response came from cache.
func (resolver *CachingResolver) ResolveWithCacheStatus(query *dns.Msg) (*dns.Msg, bool, error) {
	if response, found := resolver.cache.get(query); found {
		return response, true, nil
	}

	response, err := resolver.upstream.Resolve(query)
	if err != nil {
		return nil, false, err
	}
	resolver.cache.put(query, response)
	return response, false, nil
}

func (resolver *CachingResolver) Stats() Stats {
	return resolver.cache.stats()
}

type dnsCache struct {
	mu        sync.Mutex
	capacity  int
	entries   map[string]*list.Element
	order     *list.List
	hits      uint64
	misses    uint64
	evictions uint64
}

type cacheEntry struct {
	key       string
	response  *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

func (cache *dnsCache) get(query *dns.Msg) (*dns.Msg, bool) {
	if cache.capacity == 0 {
		return nil, false
	}
	key, err := cacheKey(query)
	if err != nil {
		return nil, false
	}

	now := time.Now()
	cache.mu.Lock()
	defer cache.mu.Unlock()

	element, found := cache.entries[key]
	if !found {
		cache.misses++
		return nil, false
	}
	entry := element.Value.(*cacheEntry)
	if !now.Before(entry.expiresAt) {
		cache.remove(element)
		cache.misses++
		return nil, false
	}

	cache.order.MoveToFront(element)
	cache.hits++
	response := entry.response.Copy()
	response.Id = query.Id
	response.Question = append([]dns.Question(nil), query.Question...)
	age := uint32(now.Sub(entry.storedAt) / time.Second)
	if elapsed := now.Sub(entry.storedAt); elapsed%time.Second != 0 {
		age++
	}
	decreaseTTLs(response, age)
	return response, true
}

func (cache *dnsCache) put(query, response *dns.Msg) {
	if cache.capacity == 0 || response == nil || response.Truncated ||
		response.Rcode != dns.RcodeSuccess || len(response.Answer) == 0 {
		return
	}

	ttl, found := minimumTTL(response)
	if !found || ttl == 0 {
		return
	}
	key, err := cacheKey(query)
	if err != nil {
		return
	}

	now := time.Now()
	entry := &cacheEntry{
		key:       key,
		response:  response.Copy(),
		storedAt:  now,
		expiresAt: now.Add(time.Duration(ttl) * time.Second),
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if element, exists := cache.entries[key]; exists {
		element.Value = entry
		cache.order.MoveToFront(element)
		return
	}

	element := cache.order.PushFront(entry)
	cache.entries[key] = element
	for len(cache.entries) > cache.capacity {
		cache.remove(cache.order.Back())
		cache.evictions++
	}
}

func (cache *dnsCache) stats() Stats {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return Stats{
		Hits:      cache.hits,
		Misses:    cache.misses,
		Evictions: cache.evictions,
		Entries:   len(cache.entries),
		Capacity:  cache.capacity,
	}
}

func (cache *dnsCache) remove(element *list.Element) {
	if element == nil {
		return
	}
	entry := element.Value.(*cacheEntry)
	delete(cache.entries, entry.key)
	cache.order.Remove(element)
}

func cacheKey(query *dns.Msg) (string, error) {
	if query == nil {
		return "", fmt.Errorf("DNS query is nil")
	}
	normalized := query.Copy()
	normalized.Id = 0
	for index := range normalized.Question {
		normalized.Question[index].Name = strings.ToLower(dns.Fqdn(normalized.Question[index].Name))
	}
	wire, err := normalized.Pack()
	if err != nil {
		return "", fmt.Errorf("encode DNS cache key: %w", err)
	}
	return string(wire), nil
}

func minimumTTL(response *dns.Msg) (uint32, bool) {
	var minTTL uint32
	found := false
	sections := [][]dns.RR{response.Answer, response.Ns, response.Extra}
	for _, section := range sections {
		for _, record := range section {
			switch record.(type) {
			case *dns.OPT, *dns.TSIG:
				continue
			}
			ttl := record.Header().Ttl
			if !found || ttl < minTTL {
				minTTL = ttl
				found = true
			}
		}
	}
	return minTTL, found
}

func decreaseTTLs(response *dns.Msg, age uint32) {
	sections := [][]dns.RR{response.Answer, response.Ns, response.Extra}
	for _, section := range sections {
		for _, record := range section {
			switch record.(type) {
			case *dns.OPT, *dns.TSIG:
				continue
			}
			header := record.Header()
			if header.Ttl <= age {
				header.Ttl = 0
			} else {
				header.Ttl -= age
			}
		}
	}
}
