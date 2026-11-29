package internal

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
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

	if DB == nil {
		http.Error(w, "Database unavailable", http.StatusInternalServerError)
		return
	}

	value := r.PathValue("value")
	if value == "" {
		http.Error(w, "Value parameter is required", http.StatusBadRequest)
		return
	}

	var reputation string
	var count int
	var lastSeen time.Time
	var username sql.NullString

	// Query the global DB object, retrieving reputation, occurrence count, last seen, and username
	query := `SELECT reputation, occurrence_count, last_seen, username FROM indicators WHERE value = $1`
	err := DB.QueryRow(query, value).Scan(&reputation, &count, &lastSeen, &username)

	if err != nil && strings.Contains(err.Error(), "username") {
		// Fallback for schema versions without username column
		query = `SELECT reputation, occurrence_count, last_seen FROM indicators WHERE value = $1`
		err = DB.QueryRow(query, value).Scan(&reputation, &count, &lastSeen)
	}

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
		http.Error(w, "Database query failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Prepare response
	response := struct {
		Value      string    `json:"value"`
		Username   string    `json:"username,omitempty"`
		Reputation string    `json:"reputation"`
		Hits       int       `json:"total_hits"`
		LastSeen   time.Time `json:"last_seen"`
	}{
		Value:      value,
		Username:   username.String,
		Reputation: reputation,
		Hits:       count,
		LastSeen:   lastSeen,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// parseIndicatorRequest parses either a single IndicatorInput or a slice of IndicatorInputs
// from various valid JSON payloads (single object, JSON array, or wrapper object with a slice).
func parseIndicatorRequest(body []byte) ([]IndicatorInput, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("request body cannot be empty")
	}

	// 1. JSON Array: [{"ip": "...", "username": "..."}, ...]
	if trimmed[0] == '[' {
		var list []IndicatorInput
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
		return list, nil
	}

	// 2. JSON Object: can be a single indicator or a wrapper holding a list
	var wrapper struct {
		IndicatorInput
		Indicators []IndicatorInput `json:"indicators"`
		Values     []IndicatorInput `json:"values"`
		Items      []IndicatorInput `json:"items"`
		Data       []IndicatorInput `json:"data"`
	}

	if err := json.Unmarshal(trimmed, &wrapper); err != nil {
		return nil, fmt.Errorf("invalid JSON object: %w", err)
	}

	if len(wrapper.Indicators) > 0 {
		return wrapper.Indicators, nil
	}
	if len(wrapper.Values) > 0 {
		return wrapper.Values, nil
	}
	if len(wrapper.Items) > 0 {
		return wrapper.Items, nil
	}
	if len(wrapper.Data) > 0 {
		return wrapper.Data, nil
	}

	if wrapper.GetIP() != "" {
		return []IndicatorInput{wrapper.IndicatorInput}, nil
	}

	return nil, fmt.Errorf("no valid indicator or IP address found in request")
}

// HandleAddIndicators batch-inserts or updates IP indicators with usernames into the indicators table.
// It handles single indicator objects or batch arrays, deduplicating and chunking them performantly.
func (a *App) HandleAddIndicators(w http.ResponseWriter, r *http.Request) {
	a.Metrics.IndicatorsRequests.Add(1)

	if DB == nil {
		http.Error(w, "Database unavailable", http.StatusInternalServerError)
		return
	}

	// Limit body size to 10MB to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	entries, err := parseIndicatorRequest(body)
	if err != nil {
		http.Error(w, "Invalid request payload: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Validate that at least one entry has an IP address
	validEntries := make([]IndicatorInput, 0, len(entries))
	for _, entry := range entries {
		if entry.GetIP() != "" {
			validEntries = append(validEntries, entry)
		}
	}

	if len(validEntries) == 0 {
		http.Error(w, "No valid IP addresses provided in request", http.StatusBadRequest)
		return
	}

	processed, err := BatchInsertIndicators(validEntries)
	if err != nil {
		http.Error(w, "Database batch insert failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "success",
		"message":        "Indicators added successfully",
		"processed":      processed,
		"total_received": len(entries),
	})
}
