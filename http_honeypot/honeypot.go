package httphoneypot

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/rexlx/sweetshell/internal"
)

// HTTPHoneypot implements the internal.Honeypot interface for web traffic.
type HTTPHoneypot struct {
	Stats    *internal.RingBuffer
	Port     int
	IsHttps  bool
	server   *http.Server
	StopChan chan struct{}
}

// NewHTTPHoneypot initializes a new HTTP honeypot instance with a bounded ring buffer.
func NewHTTPHoneypot(port int, isHttps bool) *HTTPHoneypot {
	return &HTTPHoneypot{
		Port:     port,
		IsHttps:  isHttps,
		Stats:    internal.NewRingBuffer(100),
		StopChan: make(chan struct{}),
	}
}

func (h *HTTPHoneypot) Start() error {
	mux := http.NewServeMux()
	// Catch-all handler to log every request
	mux.HandleFunc("/", h.handleRequest)

	h.server = &http.Server{
		Addr:    fmt.Sprintf(":%d", h.Port),
		Handler: mux,
	}

	log.Printf("HTTP Honeypot (HTTPS: %v) listening on %s", h.IsHttps, h.server.Addr)

	go func() {
		if err := h.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP Honeypot error: %v", err)
		}
	}()

	return nil
}

func (h *HTTPHoneypot) handleRequest(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)

	stat := internal.Stat{
		TransactionID: fmt.Sprintf("%d", time.Now().UnixNano()),
		Value:         host,
		Time:          time.Now(),
		Info:          fmt.Sprintf("HTTP %s Request", r.Method),
		Payload: map[string]interface{}{
			"method":     r.Method,
			"path":       r.URL.Path,
			"user_agent": r.UserAgent(),
			"headers":    r.Header,
			"is_https":   h.IsHttps,
		},
	}

	h.AddStat(stat)

	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}

func (h *HTTPHoneypot) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour)
	defer cancel()
	return h.server.Shutdown(ctx)
}

func (h *HTTPHoneypot) ClearData() error {
	h.Stats.Clear()
	return nil
}

func (h *HTTPHoneypot) AddStat(stat internal.Stat) error {
	h.Stats.Add(stat)
	return internal.StoreActivity("http", stat)
}

func (h *HTTPHoneypot) GetStats() ([]internal.Stat, error) {
	return h.Stats.GetAll(), nil
}
