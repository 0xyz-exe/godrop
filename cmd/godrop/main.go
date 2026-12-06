package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/0xyz-exe/godrop/internal/auth"
	"github.com/0xyz-exe/godrop/internal/storage"
)

func main() {
	addr := strings.TrimSpace(os.Getenv("GODROP_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	dbPath := strings.TrimSpace(os.Getenv("GODROP_DB"))
	if dbPath == "" {
		dbPath = "godrop.db"
	}
	fileRoot := strings.TrimSpace(os.Getenv("GODROP_STORAGE"))
	if fileRoot == "" {
		fileRoot = "./data/files"
	}
	maxUpload := int64(100 << 20)
	if configured := strings.TrimSpace(os.Getenv("GODROP_MAX_UPLOAD_BYTES")); configured != "" {
		if n, parseErr := strconv.ParseInt(configured, 10, 64); parseErr == nil && n > 0 {
			maxUpload = n
		} else {
			slog.Error("invalid GODROP_MAX_UPLOAD_BYTES")
			os.Exit(2)
		}
	}
	store, err := auth.Open(context.Background(), dbPath, os.Getenv("GODROP_SECURE_COOKIE") == "true")
	if err != nil {
		slog.Error("open auth store", "error", err)
		os.Exit(1)
	}
	defer store.Close()
	fileStore, err := storage.New(store.Database(), fileRoot, maxUpload)
	if err != nil {
		slog.Error("open file storage", "error", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	storage.Register(mux, fileStore, store)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := store.Ready(r.Context()); err != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	auth.Handler{Store: store}.Register(mux)
	server := &http.Server{Addr: addr, Handler: securityHeaders(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("graceful shutdown", "error", err)
		}
	}()
	slog.Info("GoDrop listening", "addr", addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
