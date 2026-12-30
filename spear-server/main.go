package main

import (
	"context"
	"crypto/ed25519"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"asynclab.top/spear/internal/protocol"
)

//go:embed web
var web embed.FS

type app struct {
	cfg      config
	db       *store
	signer   ed25519.PrivateKey
	identity identity
	pushes   sync.WaitGroup
	mu       sync.Mutex
	logins   map[string]loginFlow
	sessions map[string]session
	configs  map[string]freshConfig
}

func newApp(cfg config) (*app, error) {
	priv, box, err := cfg.keys()
	if err != nil {
		return nil, err
	}
	db, err := openStore(cfg, box)
	if err != nil {
		return nil, err
	}
	return &app{
		cfg: cfg, db: db, signer: priv,
		logins: make(map[string]loginFlow), sessions: make(map[string]session),
		configs: make(map[string]freshConfig),
	}, nil
}

func (a *app) clean(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.mu.Lock()
			maps.DeleteFunc(a.sessions, func(_ string, s session) bool { return !s.Expires.After(now) })
			maps.DeleteFunc(a.logins, func(_ string, f loginFlow) bool { return !f.Expires.After(now) })
			maps.DeleteFunc(a.configs, func(_ string, c freshConfig) bool { return !c.Expires.After(now) && !c.CodeExpires.After(now) })
			a.mu.Unlock()
		}
	}
}

func fail(w http.ResponseWriter, status int, message string) {
	protocol.JSON(w, status, map[string]string{"error": message})
}
func internalError(w http.ResponseWriter, err error) {
	slog.Error("request failed", "error", err)
	fail(w, 500, "服务器处理失败")
}
func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "请求格式错误")
		return false
	}
	return true
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /callback", a.callback)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.authenticated(false, a.logout))
	mux.HandleFunc("GET /api/v1/me", a.sessionInfo)
	mux.HandleFunc("GET /api/v1/tokens", a.authenticated(false, a.list))
	mux.HandleFunc("POST /api/v1/tokens", a.authenticated(false, a.create))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", a.authenticated(false, a.revoke))
	mux.HandleFunc("POST /api/v1/tokens/{id}/bootstrap-code", a.authenticated(false, a.bootstrap))
	mux.HandleFunc("POST /api/v1/bootstrap", a.redeem)
	mux.HandleFunc("GET /api/v1/admin/users", a.authenticated(true, a.users))
	mux.HandleFunc("PATCH /api/v1/admin/users/{id}/quota", a.authenticated(true, a.quota))
	mux.HandleFunc("GET /api/v1/admin/tokens", a.authenticated(true, a.allTokens))
	mux.HandleFunc("DELETE /api/v1/admin/tokens/{id}", a.authenticated(true, a.revoke))
	mux.HandleFunc("GET /api/v1/admin/nodes", a.authenticated(true, a.nodes))
	mux.HandleFunc("POST /api/v1/admin/nodes", a.authenticated(true, a.saveNode))
	mux.HandleFunc("PUT /api/v1/admin/nodes/{id}", a.authenticated(true, a.saveNode))
	mux.HandleFunc("DELETE /api/v1/admin/nodes/{id}", a.authenticated(true, a.removeNode))
	mux.HandleFunc("POST "+protocol.VerifyPath, a.verify)
	assets, _ := fs.Sub(web, "web")
	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, assets, "docs.html")
	})
	mux.Handle("GET /", http.FileServerFS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/files/") {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.Method != "GET" && r.Method != "HEAD" {
			origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
			if origin != "" && origin != a.cfg.BaseURL || site != "" && site != "same-origin" && site != "none" {
				fail(w, 403, "请求来源无效")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func run() error {
	path := flag.String("config", "spear-server.yaml", "server configuration file")
	keygen := flag.Bool("keygen", false, "generate fresh signing, storage and node keys")
	flag.Parse()
	if *keygen {
		return generateKeys()
	}
	cfg, err := readConfig(*path)
	if err != nil {
		return err
	}
	a, err := newApp(cfg)
	if err != nil {
		return err
	}
	defer a.db.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go a.clean(ctx)
	srv := &http.Server{
		Addr: cfg.Listen, Handler: a.routes(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 90 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	slog.Info("spear-server", "listen", cfg.Listen, "url", cfg.BaseURL)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, end := context.WithTimeout(context.Background(), 25*time.Second)
		defer end()
		if err := srv.Shutdown(stop); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		a.pushes.Wait()
		return nil
	}
}

func main() {
	if err := run(); err != nil {
		slog.Error("spear-server stopped", "error", err)
		os.Exit(1)
	}
}
