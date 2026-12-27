package blocklist

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Manager keeps the active parsed list in memory and refreshes its file safely.
type Manager struct {
	path      string
	sourceURL string
	current   atomic.Pointer[List]
	refreshMu sync.Mutex
}

func NewManager(path, sourceURL string) (*Manager, error) {
	endpoint, err := url.Parse(sourceURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return nil, fmt.Errorf("blocklist source must be a valid HTTPS URL")
	}

	list, err := Load(path)
	if err != nil {
		return nil, err
	}
	manager := &Manager{path: path, sourceURL: sourceURL}
	manager.current.Store(list)
	return manager, nil
}

func (manager *Manager) Blocks(name string) bool {
	list := manager.current.Load()
	return list != nil && list.Blocks(name)
}

func (manager *Manager) Len() int {
	list := manager.current.Load()
	if list == nil {
		return 0
	}
	return list.Len()
}

// Refresh downloads and validates a new snapshot before replacing the active file.
func (manager *Manager) Refresh(ctx context.Context) (int, error) {
	manager.refreshMu.Lock()
	defer manager.refreshMu.Unlock()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, manager.sourceURL, nil)
	if err != nil {
		return 0, fmt.Errorf("create blocklist request: %w", err)
	}
	request.Header.Set("Accept", "text/plain")

	client := &http.Client{Timeout: 60 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("download blocklist: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return 0, fmt.Errorf("blocklist source returned HTTP %s", response.Status)
	}

	const maxBlocklistSize = 32 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBlocklistSize+1))
	if err != nil {
		return 0, fmt.Errorf("read blocklist response: %w", err)
	}
	if len(data) == 0 || len(data) > maxBlocklistSize {
		return 0, fmt.Errorf("blocklist response has invalid size: %d bytes", len(data))
	}

	directory := filepath.Dir(manager.path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return 0, fmt.Errorf("create blocklist directory: %w", err)
	}
	temp, err := os.CreateTemp(directory, ".godns-blocklist-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("create temporary blocklist: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0o644); err != nil {
		_ = temp.Close()
		return 0, fmt.Errorf("set temporary blocklist permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return 0, fmt.Errorf("write temporary blocklist: %w", err)
	}
	if err := temp.Close(); err != nil {
		return 0, fmt.Errorf("close temporary blocklist: %w", err)
	}

	newList, err := Load(tempPath)
	if err != nil {
		return 0, fmt.Errorf("validate downloaded blocklist: %w", err)
	}
	if newList.Len() == 0 {
		return 0, fmt.Errorf("downloaded blocklist contains no domains")
	}
	if err := os.Rename(tempPath, manager.path); err != nil {
		return 0, fmt.Errorf("replace blocklist snapshot: %w", err)
	}

	manager.current.Store(newList)
	return newList.Len(), nil
}

func SourceURL(manager *Manager) string {
	if manager == nil {
		return ""
	}
	return strings.TrimSpace(manager.sourceURL)
}
