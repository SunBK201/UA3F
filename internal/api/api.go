package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/sunbk201/ua3f/internal/common"
	"github.com/sunbk201/ua3f/internal/config"
	applog "github.com/sunbk201/ua3f/internal/log"
	"github.com/sunbk201/ua3f/internal/server/desync"
	"github.com/sunbk201/ua3f/internal/server/netlink"
)

type APIServer struct {
	Server         common.Server
	cfg            *config.Config
	cfgMu          sync.RWMutex
	restartMu      sync.Mutex
	httpServer     *http.Server
	logBroadcaster *applog.Broadcaster
	Helper         *netlink.Server
	Desync         *desync.Server
	version        string
	addr           string
}

func New(version string, cfg *config.Config, lb *applog.Broadcaster) *APIServer {
	return &APIServer{
		version:        version,
		cfg:            cfg,
		addr:           cfg.APIServer,
		logBroadcaster: lb,
	}
}

func (s *APIServer) Start() error {
	cfg := s.currentConfig()
	if cfg.APIServer == "" {
		return nil
	}

	r := chi.NewRouter()

	r.Use(slogMiddleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RealIP)

	r.Use(s.authMiddleware)

	// api routes
	r.Get("/version", s.handleVersion)
	r.Get("/config", s.handleConfig)

	r.Get("/rules", s.handleRules)
	r.Get("/rules/header", s.handleHeaderRules)
	r.Get("/rules/body", s.handleBodyRules)
	r.Get("/rules/redirect", s.handleRedirectRules)

	r.Get("/logs", s.handleLogs)

	r.Get("/restart", s.handleRestart)

	// pprof routes
	r.HandleFunc("/debug/pprof", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/debug/pprof/", http.StatusMovedPermanently)
	})
	r.HandleFunc("/debug/pprof/*", pprof.Index)
	r.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	r.HandleFunc("/debug/pprof/profile", pprof.Profile)
	r.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	r.HandleFunc("/debug/pprof/trace", pprof.Trace)

	s.httpServer = &http.Server{
		Addr:              s.addr,
		Handler:           r,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("api-server listen failed: %w", err)
	}

	slog.Info("api-server started", slog.String("addr", s.addr))

	go func() {
		if err := s.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("api-server error", slog.Any("error", err))
		}
	}()

	return nil
}

func (s *APIServer) Close() error {
	if s.httpServer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	slog.Info("api-server stopping")
	return s.httpServer.Shutdown(ctx)
}

func (s *APIServer) CloseSystem() {
	if err := s.Close(); err != nil {
		slog.Error("api-server shutdown failed", slog.Any("error", err))
	}
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	if err := s.closePacketQueues(); err != nil {
		slog.Error("packet queue shutdown failed", slog.Any("error", err))
	}
	if s.Server != nil {
		_ = s.Server.Close()
	}
	slog.Info("ua3f stopped")
}

// Removing a netfilter hook can flush packets in every queue in the
// namespace. Drain all of our queues before removing the first hook.
func (s *APIServer) closePacketQueues() error {
	if server, ok := s.Server.(interface{ StopQueues() }); ok {
		server.StopQueues()
	}
	if s.Desync != nil {
		s.Desync.StopQueues()
	}
	var err error
	if s.Helper != nil {
		err = s.Helper.Close()
	}
	if s.Desync != nil {
		err = errors.Join(err, s.Desync.Close())
	}
	return err
}

func (s *APIServer) RestartSystem() error {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()

	newCfg, err := config.ReloadFromFile()
	if err != nil {
		return err
	}
	if err := s.restartServers(newCfg); err != nil {
		// A failed reload must not leave the old rules pointing at unbound queues.
		if restoreErr := s.restartServers(s.currentConfig()); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore previous config: %w", restoreErr))
		}
		return err
	}
	s.cfgMu.Lock()
	s.cfg = newCfg
	s.cfgMu.Unlock()
	slog.Info("ua3f restarted successfully")
	return nil
}

func (s *APIServer) restartServers(cfg *config.Config) error {
	if err := s.closePacketQueues(); err != nil {
		return err
	}
	if s.Server != nil {
		newServer, err := s.Server.Restart(cfg)
		if err != nil {
			return err
		}
		s.Server = newServer
	}
	if s.Desync != nil {
		newDesync := desync.New(cfg)
		if err := newDesync.Start(); err != nil {
			return err
		}
		s.Desync = newDesync
	}
	if s.Helper != nil {
		newHelper := netlink.New(cfg)
		if err := newHelper.Start(); err != nil {
			return err
		}
		s.Helper = newHelper
	}
	return nil
}

func (s *APIServer) currentConfig() *config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func slogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Info("api-server request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.String("remote", r.RemoteAddr),
			slog.String("user-agent", r.UserAgent()),
		)
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
	})
}

func (s *APIServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret := s.currentConfig().APIServerSecret
		if secret == "" {
			next.ServeHTTP(w, r)
			return
		}
		token := ""
		if auth := r.Header.Get("Authorization"); auth != "" {
			if len(auth) > 7 && auth[:7] == "Bearer " {
				token = auth[7:]
			} else {
				token = auth
			}
		}
		if token == "" {
			token = r.URL.Query().Get("secret")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(secret)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
