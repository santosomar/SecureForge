// SecureForge Example — Go HTTP API
// Demonstrates distroless container best practices for Go applications.
// Compiles to a static binary with no CGO dependencies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const (
	defaultPort    = "8080"
	shutdownTimeout = 30 * time.Second
)

// Item represents a data item
type Item struct {
	ID        int       `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Response is a generic API response wrapper
type Response struct {
	Data    any    `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

var startTime = time.Now()

// ──────────────────────────────────────────────────────────────────────────────
// Handlers
// ──────────────────────────────────────────────────────────────────────────────

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":          "ok",
		"uptime_seconds":  time.Since(startTime).Seconds(),
	})
}

func handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
}

func handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"service":     "secureforge-go-example",
		"version":     "1.0.0",
		"runtime":     "go",
		"environment": os.Getenv("APP_ENV"),
	})
}

func handleListItems(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items := []Item{
		{ID: 1, Name: "Alpha", Status: "active", CreatedAt: time.Now().UTC()},
		{ID: 2, Name: "Beta", Status: "active", CreatedAt: time.Now().UTC()},
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"items": items,
		"total": len(items),
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// Logging middleware
// ──────────────────────────────────────────────────────────────────────────────

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf(`{"method":"%s","path":"%s","remote":"%s","user_agent":"%s"}`,
			r.Method, r.URL.Path, r.RemoteAddr, r.UserAgent())
		next.ServeHTTP(w, r)
		log.Printf(`{"duration_ms":%d,"path":"%s"}`, time.Since(start).Milliseconds(), r.URL.Path)
	})
}

// ──────────────────────────────────────────────────────────────────────────────
// Main
// ──────────────────────────────────────────────────────────────────────────────

func main() {
	// Support --healthcheck flag for HEALTHCHECK instruction
	healthcheck := flag.Bool("healthcheck", false, "Run health check and exit")
	port := flag.String("port", defaultPort, "Port to listen on")
	flag.Parse()

	if *healthcheck {
		resp, err := http.Get(fmt.Sprintf("http://localhost:%s/healthz", *port))
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Structured logging to stdout (no file I/O in distroless)
	log.SetFlags(0)
	log.SetOutput(os.Stdout)

	// Set up router
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleReadyz)
	mux.HandleFunc("/", handleRoot)
	mux.HandleFunc("/api/v1/items", handleListItems)

	// HTTP server with security-conscious timeouts
	srv := &http.Server{
		Addr:         ":" + *port,
		Handler:      loggingMiddleware(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		log.Println(`{"message":"Shutting down gracefully..."}`)
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf(`{"message":"Shutdown error","error":"%s"}`, err)
		}
	}()

	log.Printf(`{"message":"Starting SecureForge Go Example","port":"%s"}`, *port)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf(`{"message":"Server error","error":"%s"}`, err)
	}
}
