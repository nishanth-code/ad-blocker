package querylog

import (
	"sync"
	"time"
)

// Entry records the result of one DNS request.
type Entry struct {
	At           time.Time
	Client       string
	Name         string
	Type         string
	Outcome      string
	Source       string
	ResponseCode string
	Latency      string
}

// Buffer keeps the newest entries in a bounded in-memory ring.
type Buffer struct {
	mu      sync.RWMutex
	entries []Entry
	next    int
	count   int
}

func New(capacity int) *Buffer {
	if capacity <= 0 {
		capacity = 500
	}
	return &Buffer{entries: make([]Entry, capacity)}
}

func (buffer *Buffer) Record(entry Entry) {
	if buffer == nil || len(buffer.entries) == 0 {
		return
	}
	if entry.At.IsZero() {
		entry.At = time.Now()
	}

	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	buffer.entries[buffer.next] = entry
	buffer.next = (buffer.next + 1) % len(buffer.entries)
	if buffer.count < len(buffer.entries) {
		buffer.count++
	}
}

// Recent returns a copy of entries in newest-first order.
func (buffer *Buffer) Recent() []Entry {
	if buffer == nil {
		return nil
	}

	buffer.mu.RLock()
	defer buffer.mu.RUnlock()
	entries := make([]Entry, 0, buffer.count)
	for offset := 0; offset < buffer.count; offset++ {
		index := (buffer.next - 1 - offset + len(buffer.entries)) % len(buffer.entries)
		entries = append(entries, buffer.entries[index])
	}
	return entries
}

func (buffer *Buffer) Clear() {
	if buffer == nil {
		return
	}
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	clear(buffer.entries)
	buffer.next = 0
	buffer.count = 0
}
