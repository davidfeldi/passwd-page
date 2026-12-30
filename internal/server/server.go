package server

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strconv"
	"time"

	"github.com/davidfeldi/passwd-page/internal/storage"
)

// Server holds the HTTP server and its dependencies.
type Server struct {
	store      storage.Store
	mux        *http.ServeMux
	httpServer *http.Server
}

// Option configures the Server.
type Option func(*serverConfig)

type serverConfig struct {
	bind         string
	port         int
	readTimeout  time.Duration
	writeTimeout time.Duration
	frontend     fs.FS
}

func defaultConfig() serverConfig {
	return serverConfig{
		port:         8080,
		readTimeout:  5 * time.Second,
		writeTimeout: 10 * time.Second,
	}
}

// WithBind sets the listening host. The default is all interfaces.
func WithBind(host string) Option {
	return func(c *serverConfig) { c.bind = host }
}

// WithPort sets the listening port.
func WithPort(port int) Option {
	return func(c *serverConfig) {
		c.port = port
	}
}

// WithReadTimeout sets the HTTP read timeout.
func WithReadTimeout(d time.Duration) Option {
	return func(c *serverConfig) {
		c.readTimeout = d
	}
}

// WithWriteTimeout sets the HTTP write timeout.
func WithWriteTimeout(d time.Duration) Option {
	return func(c *serverConfig) {
		c.writeTimeout = d
	}
}

// WithFrontend sets the filesystem used to serve static frontend files.
func WithFrontend(f fs.FS) Option {
	return func(c *serverConfig) {
		c.frontend = f
	}
}

// NewServer creates a configured Server with routes and middleware wired up.
func NewServer(store storage.Store, opts ...Option) *Server {
	cfg := defaultConfig()
	for _, o := range opts {
		o(&cfg)
	}

	mux := http.NewServeMux()
	s := &Server{
		store: store,
		mux:   mux,
	}

	registerShares(mux, store)
	registerOperations(mux, store)
	handle(mux, "GET /install", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/install.sh", http.StatusFound)
	}))
	if cfg.frontend != nil {
		handle(mux, "/", spaHandler(cfg.frontend))
	} else {
		handle(mux, "/", http.NotFoundHandler())
	}

	s.httpServer = &http.Server{
		Addr:         net.JoinHostPort(cfg.bind, strconv.Itoa(cfg.port)),
		Handler:      securityHeaders(mux, contentSecurityPolicy(cfg.frontend)),
		ReadTimeout:  cfg.readTimeout,
		WriteTimeout: cfg.writeTimeout,
	}

	return s
}

// Start begins listening. It blocks until the server stops.
// Returns http.ErrServerClosed on graceful shutdown.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	slog.Info("server listening", "addr", ln.Addr().String())
	return s.httpServer.Serve(ln)
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	slog.Info("server shutting down")
	return s.httpServer.Shutdown(ctx)
}

// spaHandler serves static files from the embedded FS. Prerendered routes are
// served as real HTML (so crawlers see content): "/" -> index.html and
// "/share" -> share.html. The dynamic /s/[id] route has no prerendered file, so
// it falls back to 200.html — the SvelteKit SPA shell that boots client-side.
func spaHandler(frontend fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Clean the path; strip leading slash for fs.Open.
		p := path.Clean(r.URL.Path)
		if p == "/" {
			p = "index.html"
		} else {
			p = p[1:] // strip leading "/"
		}

		// Try to open the requested file.
		f, err := frontend.Open(p)
		if err != nil {
			// No exact match. For extension-less paths, try the prerendered
			// "<path>.html" (e.g. /share -> share.html) before giving up to the
			// SPA fallback.
			if path.Ext(p) == "" {
				if hf, herr := frontend.Open(p + ".html"); herr == nil {
					defer hf.Close()
					if hstat, serr := hf.Stat(); serr == nil && !hstat.IsDir() {
						http.ServeContent(w, r, hstat.Name(), hstat.ModTime(), hf.(io.ReadSeeker))
						return
					}
				}
			}
			// Unmatched — serve the SPA fallback for client-side routing.
			serveFallback(w, r, frontend)
			return
		}
		defer f.Close()

		// If it's a directory, try <dir>/index.html, else SPA fallback.
		stat, err := f.Stat()
		if err != nil {
			serveFallback(w, r, frontend)
			return
		}
		if stat.IsDir() {
			f.Close()
			indexPath := path.Join(p, "index.html")
			f2, err := frontend.Open(indexPath)
			if err != nil {
				serveFallback(w, r, frontend)
				return
			}
			defer f2.Close()
			http.ServeContent(w, r, "index.html", stat.ModTime(), f2.(io.ReadSeeker))
			return
		}

		http.ServeContent(w, r, stat.Name(), stat.ModTime(), f.(io.ReadSeeker))
	})
}

// serveFallback serves the SPA shell (200.html) for routes with no prerendered
// file, such as /s/[id]. Falls back to index.html if 200.html is absent (e.g.
// an older frontend build).
func serveFallback(w http.ResponseWriter, r *http.Request, frontend fs.FS) {
	name := "200.html"
	f, err := frontend.Open(name)
	if err != nil {
		name = "index.html"
		f, err = frontend.Open(name)
		if err != nil {
			http.Error(w, "SPA fallback not found", http.StatusInternalServerError)
			return
		}
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		http.Error(w, "failed to stat fallback", http.StatusInternalServerError)
		return
	}

	http.ServeContent(w, r, name, stat.ModTime(), f.(io.ReadSeeker))
}
