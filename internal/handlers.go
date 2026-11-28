package internal

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// HandleGetStats returns application metrics and recent in-memory honeypot activity.
// If a honeypot name is provided (/stats/{name}):
//   - "app": returns only the application-level lock-free atomic counters.
//   - specific honeypot name (e.g. "ssh"): returns recent activity from that honeypot's ring buffer.
//
// If no name is provided (/stats) or name is "all":
//   - returns app metrics as well as recent ring buffer entries from all honeypots.
func (a *App) HandleGetStats(w http.ResponseWriter, r *http.Request) {
	a.Metrics.StatsRequests.Add(1)

	name := r.PathValue("name")

	if name == "" || name == "all" {
		allStats := a.GetMetricsStats()

		if a.RecentActivity != nil {
			allStats = append(allStats, a.RecentActivity.GetAll()...)
		}

		a.Memory.RLock()
		for _, hp := range a.HoneyPots {
			hpStats, err := hp.GetStats()
			if err == nil {
				allStats = append(allStats, hpStats...)
			}
		}
		a.Memory.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(allStats); err != nil {
			http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		}
		return
	}

	if name == "app" {
		stats := a.GetMetricsStats()
		if a.RecentActivity != nil {
			stats = append(stats, a.RecentActivity.GetAll()...)
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(stats); err != nil {
			http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		}
		return
	}

	// Look up the specific honeypot in the registry
	a.Memory.RLock()
	hp, exists := a.HoneyPots[name]
	a.Memory.RUnlock()

	if !exists {
		http.Error(w, "Honeypot not found", http.StatusNotFound)
		return
	}

	// Retrieve stats from the honeypot's bounded ring buffer
	stats, err := hp.GetStats()
	if err != nil {
		http.Error(w, "Failed to retrieve stats", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
	}
}

// HandleGetHistory queries historical activity logs from PostgreSQL with query parameters:
//   - honeypot: filter by honeypot name (e.g. ?honeypot=ssh)
//   - limit: maximum items to return (e.g. ?limit=50, default 100, max 1000)
//   - offset: pagination offset (e.g. ?offset=100)
//   - since: RFC3339 timestamp or duration like "24h", "1h" (e.g. ?since=24h)
func (a *App) HandleGetHistory(w http.ResponseWriter, r *http.Request) {
	a.Metrics.HistoryRequests.Add(1)

	q := r.URL.Query()
	honeypot := q.Get("honeypot")

	limit := 100
	if l := q.Get("limit"); l != "" {
		if val, err := strconv.Atoi(l); err == nil && val > 0 {
			limit = val
		}
	}

	offset := 0
	if o := q.Get("offset"); o != "" {
		if val, err := strconv.Atoi(o); err == nil && val >= 0 {
			offset = val
		}
	}

	var since time.Time
	if s := q.Get("since"); s != "" {
		// First try duration format (e.g. "24h", "30m")
		if dur, err := time.ParseDuration(s); err == nil {
			since = time.Now().Add(-dur)
		} else if parsedTime, err := time.Parse(time.RFC3339, s); err == nil {
			since = parsedTime
		}
	}

	stats, err := QueryHistory(honeypot, limit, offset, since)
	if err != nil {
		http.Error(w, "Database query failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
	}
}

// HandleListHoneypots returns a list of all registered honeypot names.
func (a *App) HandleListHoneypots(w http.ResponseWriter, r *http.Request) {
	a.Metrics.HoneypotsRequests.Add(1)

	a.Memory.RLock()
	defer a.Memory.RUnlock()

	names := make([]string, 0, len(a.HoneyPots))
	for name := range a.HoneyPots {
		names = append(names, name)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(names)
}

// HandleGetReputation looks up a specific IP or Hostname in the indicators table.
func (a *App) HandleGetReputation(w http.ResponseWriter, r *http.Request) {
	a.Metrics.ReputationRequests.Add(1)

	value := r.PathValue("value")
	if value == "" {
		http.Error(w, "Value parameter is required", http.StatusBadRequest)
		return
	}

	var reputation string
	var count int
	var lastSeen time.Time

	// Query the global DB object
	query := `SELECT reputation, occurrence_count, last_seen FROM indicators WHERE value = $1`
	err := DB.QueryRow(query, value).Scan(&reputation, &count, &lastSeen)

	if err == sql.ErrNoRows {
		// If the value isn't in our DB yet, we return an 'unknown' status instead of 404
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"value":      value,
			"reputation": "unknown",
			"message":    "No historical data found for this identifier",
		})
		return
	} else if err != nil {
		http.Error(w, "Database query failed", http.StatusInternalServerError)
		return
	}

	// Prepare response
	response := struct {
		Value      string    `json:"value"`
		Reputation string    `json:"reputation"`
		Hits       int       `json:"total_hits"`
		LastSeen   time.Time `json:"last_seen"`
	}{
		Value:      value,
		Reputation: reputation,
		Hits:       count,
		LastSeen:   lastSeen,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
