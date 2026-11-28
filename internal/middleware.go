package internal

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

// AuthMiddleware wraps a handler to ensure the request has a valid API Key.
func (a *App) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Metrics.TotalRequests.Add(1)

		requestKey := r.Header.Get("X-API-Key")
		if requestKey == "" {
			requestKey = r.Header.Get("x-apikey")
		}
		if requestKey == "" || requestKey != a.APIKey {
			a.Metrics.RejectedRequests.Add(1)

			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			a.RecordActivity(Stat{
				TransactionID: fmt.Sprintf("%d", time.Now().UnixNano()),
				Value:         host,
				Info:          "Middleware rejected request: unauthorized",
				Time:          time.Now(),
				Count:         1,
				Payload: map[string]interface{}{
					"path":        r.URL.Path,
					"method":      r.Method,
					"remote_addr": r.RemoteAddr,
					"reason":      "unauthorized",
				},
			})
			http.Error(w, "Unauthorized: Invalid or missing API Key", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	})
}
