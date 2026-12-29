// Package website provides HTTP handler logic for the OSV website.
package website

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/google/osv.dev/go/internal/linter"
	"github.com/google/osv.dev/go/internal/models"
	"github.com/google/osv.dev/go/logger"
)

const goVanityMetadata = `<meta name="go-import" content="osv.dev git https://github.com/google/osv.dev">`

// Config holds configuration options for the website server.
type Config struct {
	StaticFS             fs.FS
	DocsFS               fs.FS
	TemplateDir          string
	Stores               Stores
	APIURL               string
	Auth                 AuthConfig
	RequestTimeout       time.Duration
	RedirectLinterToTest bool
	DisableTriage        bool
	LinterCacheTTL       time.Duration
	LinterSuppressions   *linter.Registry
	// CacheTemplates keeps each page's templates once parsed, instead of
	// reading them from StaticFS on every request. Leave it false to see
	// template changes without restarting the server.
	CacheTemplates bool
}

type Stores struct {
	Vuln           models.VulnerabilityStore
	Relations      models.RelationsStore
	SourceRepo     models.SourceRepositoryStore
	VulnSearch     models.VulnerabilitySearchStore
	Linter         models.LinterStore
	ImportFindings models.ImportFindingsStore
	Triage         models.TriageStore
}

// Server handles website routing and HTTP requests.
type Server struct {
	config    Config
	mux       *http.ServeMux
	handler   http.Handler
	stores    Stores
	linterIdx *linterIndex
	secretKey []byte
	// templates maps the file names of a page to its parsed
	// *template.Template. It is only used if Config.CacheTemplates is set.
	templates sync.Map
}

type responseLogger struct {
	http.ResponseWriter

	statusCode   int
	bytesWritten int64
}

func (r *responseLogger) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseLogger) Write(b []byte) (int, error) {
	if r.statusCode == 0 {
		r.statusCode = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytesWritten += int64(n)

	return n, err
}

// NewServer creates and initializes a new website Server.
// It returns an error if cfg.StaticFS, cfg.DocsFS, or any of the cfg.Stores are nil.
func NewServer(cfg Config) (*Server, error) {
	if cfg.StaticFS == nil {
		return nil, errors.New("StaticFS is required")
	}
	if cfg.DocsFS == nil {
		return nil, errors.New("DocsFS is required")
	}
	if cfg.Stores.Vuln == nil {
		return nil, errors.New("Stores.Vuln is required")
	}
	if cfg.Stores.Relations == nil {
		return nil, errors.New("Stores.Relations is required")
	}
	if cfg.Stores.SourceRepo == nil {
		return nil, errors.New("Stores.SourceRepo is required")
	}
	if cfg.Stores.VulnSearch == nil {
		return nil, errors.New("Stores.VulnSearch is required")
	}
	if cfg.Stores.Linter == nil {
		return nil, errors.New("Stores.Linter is required")
	}
	if cfg.Stores.Triage == nil {
		return nil, errors.New("Stores.Triage is required")
	}

	if cfg.APIURL == "" {
		cfg.APIURL = "api.osv.dev"
	}

	var secretKey []byte
	if cfg.Auth.SecretKey != "" {
		var err error
		secretKey, err = hkdf.Key(sha256.New, []byte(cfg.Auth.SecretKey), nil, "osv-cookie-encryption", 32)
		if err != nil {
			return nil, fmt.Errorf("failed to derive secret key: %w", err)
		}
	} else {
		secretKey = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, secretKey); err != nil {
			return nil, fmt.Errorf("failed to generate secret key: %w", err)
		}
	}

	var linterIdx *linterIndex
	if !cfg.RedirectLinterToTest {
		linterIdx = newLinterIndex(
			cfg.Stores.Linter,
			cfg.Stores.SourceRepo,
			cfg.Stores.ImportFindings,
			cfg.LinterCacheTTL,
			cfg.LinterSuppressions,
		)
	}

	s := &Server{
		config:    cfg,
		mux:       http.NewServeMux(),
		stores:    cfg.Stores,
		linterIdx: linterIdx,
		secretKey: secretKey,
	}
	s.registerRoutes()

	// Middlewares: 404 Fallback -> Timeout (if set) -> Logging (if local/dev) -> ServeMux
	h := s.notFoundMiddleware(s.mux)

	if cfg.RequestTimeout > 0 {
		h = http.TimeoutHandler(h, cfg.RequestTimeout, "Request timed out")
	}

	// Skip HTTP access logging in Cloud Run production to avoid duplicating Cloud Run infrastructure logs.
	if os.Getenv("K_SERVICE") == "" {
		h = loggingMiddleware(h)
	}

	s.handler = h

	return s, nil
}

// ServeHTTP implements the http.Handler interface by delegating to the middleware chain.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// loggingMiddleware returns an http.Handler that logs HTTP requests.
func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseLogger{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(rw, r)

		logger.InfoContext(r.Context(), "HTTP Request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("query", r.URL.RawQuery),
			slog.Int("status", rw.statusCode),
			slog.Duration("duration", time.Since(start)),
			slog.Int64("bytes", rw.bytesWritten),
		)
	})
}

// notFoundMiddleware returns an http.Handler that renders 404.html for unmatched routes.
func (s *Server) notFoundMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := s.mux.Handler(r)
		if pattern == "" {
			s.RenderNotFound(w, r)

			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	// Health check
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Go vanity imports & root check
	s.mux.HandleFunc("GET /{$}", s.handleRoot)
	s.mux.HandleFunc("GET /bindings/go", s.handleGoBindingsVanity)

	// Simple redirects & static pages
	s.mux.HandleFunc("GET /about", s.handleRedirect("https://google.github.io/osv.dev/faq"))
	s.mux.HandleFunc("GET /faq", s.handleRedirect("https://google.github.io/osv.dev/faq"))
	s.mux.HandleFunc("GET /docs", s.handleRedirect("https://google.github.io/osv.dev"))
	s.mux.HandleFunc("GET /docs/", s.handleRedirect("https://google.github.io/osv.dev"))
	s.mux.HandleFunc("GET /ecosystems", s.handleRedirect("https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt"))

	// Static documentation & assets
	s.mux.HandleFunc("GET /docs/osv_service_v1.swagger.json", s.handleSwagger)
	s.mux.HandleFunc("GET /public_keys/{filename...}", s.handlePublicKeys)

	// Serve static directory if StaticFS is configured
	if s.config.StaticFS != nil {
		s.mux.Handle("GET /static/", http.FileServer(http.FS(s.config.StaticFS)))
	}

	// Static root assets
	s.mux.HandleFunc("GET /favicon.ico", s.handleFavicon)
	s.mux.HandleFunc("GET /robots.txt", s.handleRobots)

	// Vulnerability details & raw JSON
	s.mux.HandleFunc("GET /vulnerability/{vuln_id}", s.handleVulnerabilityDetails)
	s.mux.HandleFunc("GET /{potential_vuln_id}", s.handlePotentialVulnerability)

	// Blog routes (matching strict_slashes=False)
	s.mux.HandleFunc("GET /blog", s.handleBlogIndex)
	s.mux.HandleFunc("GET /blog/", s.handleBlogIndex)
	s.mux.HandleFunc("GET /blog/index.xml", s.handleBlogRSS)
	s.mux.HandleFunc("GET /blog/posts/{blog_name}", s.handleBlogPost)
	s.mux.HandleFunc("GET /blog/posts/{blog_name}/", s.handleBlogPost)
	s.mux.HandleFunc("GET /blog/posts/{blog_name}/{file_name}", s.handleBlogPostFile)

	// Vulnerability listing & search suggestions
	s.mux.HandleFunc("GET /list", s.handleList)
	s.mux.HandleFunc("GET /api/search_suggestions", s.handleSearchSuggestions)

	// Linter findings (matching strict_slashes=False)
	s.mux.HandleFunc("GET /linter", s.redirectProdLinter(s.handleLinterPage))
	s.mux.HandleFunc("GET /linter/{$}", s.redirectProdLinter(s.handleLinterPage))
	s.mux.HandleFunc("GET /linter-findings", s.redirectProdLinter(s.handleLinterSources))
	s.mux.HandleFunc("GET /linter-findings/{$}", s.redirectProdLinter(s.handleLinterSources))
	s.mux.HandleFunc("GET /linter-findings/query", s.redirectProdLinter(s.handleLinterQuery))
	s.mux.HandleFunc("GET /linter-findings/vuln/{bug_id}", s.redirectProdLinter(s.handleLinterVuln))
	s.mux.HandleFunc("GET /linter-findings/{source}", s.redirectProdLinter(s.handleLinterFindings))

	s.registerTriageRoutes()
}

func (s *Server) registerTriageRoutes() {
	if s.config.DisableTriage {
		// Reserve single-segment paths so /{potential_vuln_id} doesn't
		// redirect them to a vulnerability search. Other paths already 404.
		s.mux.HandleFunc("GET /login", s.RenderNotFound)
		s.mux.HandleFunc("GET /logout", s.RenderNotFound)
		s.mux.HandleFunc("GET /triage", s.RenderNotFound)

		return
	}

	// Triage workflow (protected by Google OAuth account authentication)
	s.mux.HandleFunc("GET /triage", s.requireGoogleAccount(s.handleTriagePage))
	s.mux.HandleFunc("GET /triage/", s.requireGoogleAccount(s.handleTriagePage))
	s.mux.HandleFunc("GET /triage/proxy", s.requireGoogleAccount(s.handleTriageProxy))

	// Google OAuth authentication
	s.mux.HandleFunc("GET /login", s.handleLogin)
	s.mux.HandleFunc("GET /auth/callback", s.handleAuthCallback)
	s.mux.HandleFunc("GET /logout", s.handleLogout)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}

// renderTemplates parses the specified template files relative to config.TemplateDir
// and executes the entry template identified by path.Base(files[0]).
func (s *Server) renderTemplates(w http.ResponseWriter, r *http.Request, status int, data any, files ...string) {
	if len(files) == 0 {
		return
	}

	entryName := path.Base(files[0])
	tmpl, err := s.parseTemplates(files)
	if err != nil {
		logger.ErrorContext(r.Context(), "Failed to parse template", slog.String("page", entryName), slog.Any("error", err))
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, entryName, data); err != nil {
		logger.ErrorContext(r.Context(), "Failed to execute template", slog.String("page", entryName), slog.Any("error", err))
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)

		return
	}

	w.WriteHeader(status)
	if _, err := buf.WriteTo(w); err != nil {
		logger.ErrorContext(r.Context(), "Failed to write rendered template response", slog.String("page", entryName), slog.Any("error", err))
	}
}

// parseTemplates returns the templates of files, relative to config.TemplateDir,
// with the first file as the entry template.
func (s *Server) parseTemplates(files []string) (*template.Template, error) {
	key := strings.Join(files, ",")
	if s.config.CacheTemplates {
		if tmpl, ok := s.templates.Load(key); ok {
			return tmpl.(*template.Template), nil
		}
	}

	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = path.Join(s.config.TemplateDir, f)
	}
	funcMap := template.FuncMap{
		"hasPrefix": strings.HasPrefix,
		"add":       func(a, b int) int { return a + b },
		"sub":       func(a, b int) int { return a - b },
	}

	tmpl, err := template.New(path.Base(files[0])).Funcs(funcMap).ParseFS(s.config.StaticFS, paths...)
	if err != nil || !s.config.CacheTemplates {
		return tmpl, err
	}
	// Keep the first one stored if another request parsed the same files.
	cached, _ := s.templates.LoadOrStore(key, tmpl)

	return cached.(*template.Template), nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, pageFile string, status int, data any) {
	s.renderTemplates(w, r, status, data, "base.html", pageFile)
}

func (s *Server) renderStandalone(w http.ResponseWriter, r *http.Request, pageFile string, status int, data any) {
	s.renderTemplates(w, r, status, data, pageFile)
}

func (s *Server) renderJSON(w http.ResponseWriter, r *http.Request, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.ErrorContext(r.Context(), "failed to encode JSON response", "error", err)
	}
}
