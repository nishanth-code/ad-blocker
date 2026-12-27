package webui

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/nishanth-code/ad-blocker/internal/blocklist"
	"github.com/nishanth-code/ad-blocker/internal/cache"
	"github.com/nishanth-code/ad-blocker/internal/querylog"
	"github.com/nishanth-code/ad-blocker/internal/rules"
)

//go:embed templates/index.html
var templateFiles embed.FS

type pageData struct {
	BaseCount int
	Blocked   []string
	Allowed   []string
	Cache     cache.Stats
	Recent    []querylog.Entry
	Message   string
}

type server struct {
	rules    *rules.Store
	base     *blocklist.Manager
	cache    *cache.CachingResolver
	history  *querylog.Buffer
	template *template.Template
}

// New builds the local rules page with cache and recent-query information.
func New(ruleStore *rules.Store, base *blocklist.Manager, cachedResolver *cache.CachingResolver, history *querylog.Buffer) (http.Handler, error) {
	page, err := template.ParseFS(templateFiles, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse rules page: %w", err)
	}
	ui := &server{rules: ruleStore, base: base, cache: cachedResolver, history: history, template: page}
	mux := http.NewServeMux()
	mux.HandleFunc("/", ui.index)
	mux.HandleFunc("/block", ui.addBlocked)
	mux.HandleFunc("/allow", ui.addAllowed)
	mux.HandleFunc("/remove", ui.remove)
	mux.HandleFunc("/refresh", ui.refresh)
	mux.HandleFunc("/logs/clear", ui.clearHistory)
	return mux, nil
}

func (ui *server) index(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	data := pageData{
		BaseCount: ui.base.Len(),
		Blocked:   ui.rules.Blocked(),
		Allowed:   ui.rules.Allowed(),
		Cache:     ui.cache.Stats(),
		Recent:    ui.history.Recent(),
		Message:   request.URL.Query().Get("message"),
	}
	if err := ui.template.ExecuteTemplate(writer, "index.html", data); err != nil {
		http.Error(writer, "could not render rules page", http.StatusInternalServerError)
	}
}

func (ui *server) addBlocked(writer http.ResponseWriter, request *http.Request) {
	ui.add(writer, request, "block")
}

func (ui *server) addAllowed(writer http.ResponseWriter, request *http.Request) {
	ui.add(writer, request, "allow")
}

func (ui *server) add(writer http.ResponseWriter, request *http.Request, kind string) {
	if !ui.validPost(writer, request) {
		return
	}
	domain := request.FormValue("domain")
	var changed bool
	var err error
	if kind == "allow" {
		changed, err = ui.rules.AddAllowed(domain)
	} else {
		changed, err = ui.rules.AddBlocked(domain)
	}
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}

	label := "Block"
	if kind == "allow" {
		label = "Allow"
	}
	message := label + " rule already exists for " + strings.TrimSpace(domain)
	if changed {
		message = label + " rule added for " + strings.TrimSpace(domain)
	}
	ui.redirect(writer, request, message)
}

func (ui *server) remove(writer http.ResponseWriter, request *http.Request) {
	if !ui.validPost(writer, request) {
		return
	}
	domain := request.FormValue("domain")
	kind := request.FormValue("list")

	var changed bool
	var err error
	switch kind {
	case "block":
		changed, err = ui.rules.RemoveBlocked(domain)
	case "allow":
		changed, err = ui.rules.RemoveAllowed(domain)
	default:
		http.Error(writer, "unknown rule list", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(writer, err.Error(), http.StatusBadRequest)
		return
	}

	message := "No matching rule for " + strings.TrimSpace(domain)
	if changed {
		message = "Removed rule for " + strings.TrimSpace(domain)
	}
	ui.redirect(writer, request, message)
}

func (ui *server) refresh(writer http.ResponseWriter, request *http.Request) {
	if !ui.validPost(writer, request) {
		return
	}
	count, err := ui.base.Refresh(request.Context())
	if err != nil {
		ui.redirect(writer, request, "Blocklist refresh failed; existing list is still active. "+err.Error())
		return
	}
	ui.redirect(writer, request, fmt.Sprintf("Blocklist refreshed successfully: %d unique domains loaded.", count))
}

func (ui *server) clearHistory(writer http.ResponseWriter, request *http.Request) {
	if !ui.validPost(writer, request) {
		return
	}
	ui.history.Clear()
	ui.redirect(writer, request, "Recent DNS query history cleared.")
}

func (ui *server) validPost(writer http.ResponseWriter, request *http.Request) bool {
	if request.Method != http.MethodPost {
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if origin := request.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "http" || parsed.Host != request.Host {
			http.Error(writer, "request origin is not allowed", http.StatusForbidden)
			return false
		}
	}
	request.Body = http.MaxBytesReader(writer, request.Body, 4096)
	if err := request.ParseForm(); err != nil {
		http.Error(writer, "invalid form submission", http.StatusBadRequest)
		return false
	}
	return true
}

func (ui *server) redirect(writer http.ResponseWriter, request *http.Request, message string) {
	http.Redirect(writer, request, "/?message="+url.QueryEscape(message), http.StatusSeeOther)
}
