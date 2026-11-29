package internal

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type Stat struct {
	TransactionID string                 `json:"transaction_id"`
	Value         string                 `json:"value"`
	Info          string                 `json:"info"`
	Time          time.Time              `json:"time"`
	Count         int                    `json:"count"`
	Payload       map[string]interface{} `json:"payload"`
}

type Honeypot interface {
	Start() error
	Stop() error
	ClearData() error
	AddStat(stat Stat) error
	GetStats() ([]Stat, error)
}

// AppMetrics tracks request counts across the application using lock-free atomic counters.
// This guarantees zero lock contention and an O(1) constant memory footprint for continuous 24/7 uptime.
type AppMetrics struct {
	TotalRequests      atomic.Uint64 `json:"total_requests"`
	StatsRequests      atomic.Uint64 `json:"stats_requests"`
	HoneypotsRequests  atomic.Uint64 `json:"honeypots_requests"`
	ReputationRequests atomic.Uint64 `json:"reputation_requests"`
	HistoryRequests    atomic.Uint64 `json:"history_requests"`
	RejectedRequests   atomic.Uint64 `json:"rejected_requests"`
	IndicatorsRequests atomic.Uint64 `json:"indicators_requests"`
}

// Snapshot returns a copy of the current atomic counter values as standard integers.
func (m *AppMetrics) Snapshot() map[string]uint64 {
	return map[string]uint64{
		"total_requests":      m.TotalRequests.Load(),
		"stats_requests":      m.StatsRequests.Load(),
		"honeypots_requests":  m.HoneypotsRequests.Load(),
		"reputation_requests": m.ReputationRequests.Load(),
		"history_requests":    m.HistoryRequests.Load(),
		"rejected_requests":   m.RejectedRequests.Load(),
		"indicators_requests": m.IndicatorsRequests.Load(),
	}
}

type App struct {
	Gateway             *http.ServeMux
	Memory              sync.RWMutex
	LogRoationFrequency time.Duration
	StartTime           time.Time
	APIKey              string
	HoneyPots           map[string]Honeypot
	Metrics             AppMetrics
	RecentActivity      *RingBuffer
}

func NewApp(apiKey string, logRotationFrequency time.Duration) *App {
	app := &App{
		Gateway:             http.NewServeMux(),
		LogRoationFrequency: logRotationFrequency,
		StartTime:           time.Now(),
		APIKey:              apiKey,
		HoneyPots:           make(map[string]Honeypot),
		RecentActivity:      NewRingBuffer(100),
	}
	app.Gateway.Handle("GET /stats", app.AuthMiddleware(http.HandlerFunc(app.HandleGetStats)))
	app.Gateway.Handle("GET /stats/{name}", app.AuthMiddleware(http.HandlerFunc(app.HandleGetStats)))
	app.Gateway.Handle("GET /history", app.AuthMiddleware(http.HandlerFunc(app.HandleGetHistory)))
	app.Gateway.Handle("/honeypots", app.AuthMiddleware(http.HandlerFunc(app.HandleListHoneypots)))
	app.Gateway.Handle("GET /reputation/{value}", app.AuthMiddleware(http.HandlerFunc(app.HandleGetReputation)))
	app.Gateway.Handle("POST /indicators", app.AuthMiddleware(http.HandlerFunc(app.HandleAddIndicators)))
	app.Gateway.Handle("POST /reputation", app.AuthMiddleware(http.HandlerFunc(app.HandleAddIndicators)))
	return app
}

func (a *App) AddHoneypot(name string, honeypot Honeypot) {
	a.Memory.Lock()
	defer a.Memory.Unlock()
	a.HoneyPots[name] = honeypot
}

// RecordActivity stores an event in the App's bounded ring buffer.
func (a *App) RecordActivity(stat Stat) {
	if a.RecentActivity != nil {
		a.RecentActivity.Add(stat)
	}
}

// AddStat satisfies the Honeypot interface / legacy usage.
func (a *App) AddStat(stat Stat) error {
	a.RecordActivity(stat)
	return nil
}

// GetStats returns the recent activity items held in the ring buffer.
func (a *App) GetStats() ([]Stat, error) {
	if a.RecentActivity == nil {
		return []Stat{}, nil
	}
	return a.RecentActivity.GetAll(), nil
}

// GetMetricsStats converts the lock-free atomic counters into Stat objects for the stats endpoint.
func (a *App) GetMetricsStats() []Stat {
	snapshot := a.Metrics.Snapshot()
	stats := make([]Stat, 0, len(snapshot))
	now := time.Now()
	for k, count := range snapshot {
		stats = append(stats, Stat{
			TransactionID: fmt.Sprintf("metric-%s", k),
			Value:         k,
			Info:          fmt.Sprintf("Metric %s", k),
			Time:          now,
			Count:         int(count),
		})
	}
	return stats
}

func (a *App) ClearData() error {
	if a.RecentActivity != nil {
		a.RecentActivity.Clear()
	}
	return nil
}

func (a *App) RotateLogs(frequency time.Duration, stopch chan struct{}) {
	ticker := time.NewTicker(frequency)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			a.Memory.Lock()
			for _, hp := range a.HoneyPots {
				hp.ClearData()
			}
			if a.RecentActivity != nil {
				a.RecentActivity.Clear()
			}
			a.Memory.Unlock()
		case <-stopch:
			return
		}
	}
}
