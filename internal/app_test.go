package internal

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockHoneypot struct {
	stats []Stat
}

func (m *mockHoneypot) Start() error              { return nil }
func (m *mockHoneypot) Stop() error               { return nil }
func (m *mockHoneypot) ClearData() error          { m.stats = []Stat{}; return nil }
func (m *mockHoneypot) AddStat(stat Stat) error   { m.stats = append(m.stats, stat); return nil }
func (m *mockHoneypot) GetStats() ([]Stat, error) { return m.stats, nil }

func TestRingBufferOrderingAndCapacity(t *testing.T) {
	rb := NewRingBuffer(3)
	if rb.Capacity() != 3 {
		t.Errorf("expected capacity 3, got %d", rb.Capacity())
	}
	if rb.Len() != 0 {
		t.Errorf("expected len 0, got %d", rb.Len())
	}

	rb.Add(Stat{TransactionID: "1"})
	rb.Add(Stat{TransactionID: "2"})
	if rb.Len() != 2 {
		t.Errorf("expected len 2, got %d", rb.Len())
	}

	rb.Add(Stat{TransactionID: "3"})
	// Now full
	stats := rb.GetAll()
	if len(stats) != 3 {
		t.Fatalf("expected 3 stats, got %d", len(stats))
	}
	if stats[0].TransactionID != "1" || stats[1].TransactionID != "2" || stats[2].TransactionID != "3" {
		t.Errorf("unexpected order before overflow: %+v", stats)
	}

	// Add 4th, overwrites oldest ("1")
	rb.Add(Stat{TransactionID: "4"})
	if rb.Len() != 3 {
		t.Errorf("expected len 3 after overflow, got %d", rb.Len())
	}
	statsAfter := rb.GetAll()
	if statsAfter[0].TransactionID != "2" || statsAfter[1].TransactionID != "3" || statsAfter[2].TransactionID != "4" {
		t.Errorf("unexpected order after overflow: %+v", statsAfter)
	}

	// Test clear
	rb.Clear()
	if rb.Len() != 0 {
		t.Errorf("expected len 0 after clear, got %d", rb.Len())
	}
}

func TestAuthMiddlewareIncrementsAtomicMetrics(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)

	// 1. Missing API key
	req := httptest.NewRequest("GET", "/honeypots", nil)
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w.Code)
	}

	if app.Metrics.RejectedRequests.Load() != 1 {
		t.Errorf("expected 1 rejected request, got %d", app.Metrics.RejectedRequests.Load())
	}
	if app.Metrics.TotalRequests.Load() != 1 {
		t.Errorf("expected 1 total request, got %d", app.Metrics.TotalRequests.Load())
	}

	// Rejection should also be logged into recent activity ring buffer
	recent := app.RecentActivity.GetAll()
	if len(recent) != 1 {
		t.Fatalf("expected 1 item in recent activity, got %d", len(recent))
	}
	if recent[0].Info != "Middleware rejected request: unauthorized" {
		t.Errorf("unexpected recent activity entry: %+v", recent[0])
	}

	// 2. Invalid API key
	req2 := httptest.NewRequest("GET", "/honeypots", nil)
	req2.Header.Set("X-API-Key", "wrong-token")
	w2 := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w2, req2)

	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", w2.Code)
	}
	if app.Metrics.RejectedRequests.Load() != 2 {
		t.Errorf("expected 2 rejected requests, got %d", app.Metrics.RejectedRequests.Load())
	}
}

func TestHandlerIncrementsAtomicMetrics(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)
	mock := &mockHoneypot{
		stats: []Stat{
			{TransactionID: "hp-1", Value: "1.1.1.1", Info: "SSH login", Count: 1},
		},
	}
	app.AddHoneypot("ssh", mock)

	// Hit /honeypots endpoint with auth
	req := httptest.NewRequest("GET", "/honeypots", nil)
	req.Header.Set("X-API-Key", "secret-token")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Code)
	}

	if app.Metrics.HoneypotsRequests.Load() != 1 {
		t.Errorf("expected 1 honeypots request, got %d", app.Metrics.HoneypotsRequests.Load())
	}
	if app.Metrics.TotalRequests.Load() != 1 {
		t.Errorf("expected 1 total request, got %d", app.Metrics.TotalRequests.Load())
	}

	// Hit again
	w2 := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w2, req)
	if app.Metrics.HoneypotsRequests.Load() != 2 {
		t.Errorf("expected 2 honeypots requests, got %d", app.Metrics.HoneypotsRequests.Load())
	}
}

func TestGetStatsEndpointReturnsMetricsAndRingBuffer(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)
	mock := &mockHoneypot{
		stats: []Stat{
			{TransactionID: "hp-ssh-1", Value: "10.0.0.1", Info: "SSH attempt", Count: 1},
		},
	}
	app.AddHoneypot("ssh", mock)

	// Hit GET /stats
	req := httptest.NewRequest("GET", "/stats", nil)
	req.Header.Set("X-API-Key", "secret-token")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", w.Code, w.Body.String())
	}

	var stats []Stat
	if err := json.NewDecoder(w.Body).Decode(&stats); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	// Should contain metrics and honeypot stats
	foundSSH := false
	foundMetric := false
	for _, s := range stats {
		if s.TransactionID == "hp-ssh-1" {
			foundSSH = true
		}
		if s.TransactionID == "metric-stats_requests" {
			foundMetric = true
			if s.Count < 1 {
				t.Errorf("expected count >= 1 for stats_requests, got %d", s.Count)
			}
		}
	}

	if !foundSSH {
		t.Errorf("expected ssh honeypot stat in all stats")
	}
	if !foundMetric {
		t.Errorf("expected metric-stats_requests in stats")
	}

	// Hit GET /stats/app
	reqApp := httptest.NewRequest("GET", "/stats/app", nil)
	reqApp.Header.Set("X-API-Key", "secret-token")
	wApp := httptest.NewRecorder()
	app.Gateway.ServeHTTP(wApp, reqApp)

	if wApp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /stats/app, got %d", wApp.Code)
	}

	var appStats []Stat
	if err := json.NewDecoder(wApp.Body).Decode(&appStats); err != nil {
		t.Fatalf("failed to decode app stats: %v", err)
	}
	if len(appStats) == 0 {
		t.Errorf("expected app stats to be non-empty")
	}
}

func TestGetHistoryEndpointHandlesClosedOrNilDBGracefully(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)

	// With DB uninitialized, querying /history should return HTTP 500 cleanly without crashing
	req := httptest.NewRequest("GET", "/history?honeypot=ssh&limit=10&since=24h", nil)
	req.Header.Set("X-API-Key", "secret-token")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when DB is nil, got %d", w.Code)
	}
	if app.Metrics.HistoryRequests.Load() != 1 {
		t.Errorf("expected 1 history request metric count, got %d", app.Metrics.HistoryRequests.Load())
	}
}

func TestAddIndicatorsUnauthorized(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)

	// Missing auth header
	req := httptest.NewRequest("POST", "/indicators", strings.NewReader(`{"ip":"1.2.3.4","username":"admin"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized, got %d", w.Code)
	}
	if app.Metrics.RejectedRequests.Load() != 1 {
		t.Errorf("expected 1 rejected request, got %d", app.Metrics.RejectedRequests.Load())
	}

	// Wrong auth header
	req2 := httptest.NewRequest("POST", "/reputation", strings.NewReader(`{"ip":"1.2.3.4","username":"admin"}`))
	req2.Header.Set("X-API-Key", "bad-key")
	w2 := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w2, req2)

	if w2.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for bad key, got %d", w2.Code)
	}
	if app.Metrics.RejectedRequests.Load() != 2 {
		t.Errorf("expected 2 rejected requests, got %d", app.Metrics.RejectedRequests.Load())
	}
}

func TestAddIndicatorsNilDBHandling(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)

	// DB is nil
	req := httptest.NewRequest("POST", "/indicators", strings.NewReader(`{"ip":"1.2.3.4","username":"admin"}`))
	req.Header.Set("X-API-Key", "secret-token")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when DB is nil, got %d", w.Code)
	}
	if app.Metrics.IndicatorsRequests.Load() != 1 {
		t.Errorf("expected 1 indicators request metric count, got %d", app.Metrics.IndicatorsRequests.Load())
	}
}

func TestParseIndicatorRequest(t *testing.T) {
	// 1. Single object with ip and username
	singleJSON := []byte(`{"ip":"192.168.1.100","username":"attacker1","reputation":"malicious"}`)
	entries, err := parseIndicatorRequest(singleJSON)
	if err != nil {
		t.Fatalf("unexpected error parsing single item: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].GetIP() != "192.168.1.100" || entries[0].GetUsername() != "attacker1" || entries[0].GetReputation() != "malicious" {
		t.Errorf("unexpected parsed values: %+v", entries[0])
	}

	// 2. Single object with alternative keys: ip_address, user_name
	altJSON := []byte(`{"ip_address":"10.0.0.1","user_name":"root"}`)
	altEntries, err := parseIndicatorRequest(altJSON)
	if err != nil {
		t.Fatalf("unexpected error parsing alt single item: %v", err)
	}
	if len(altEntries) != 1 || altEntries[0].GetIP() != "10.0.0.1" || altEntries[0].GetUsername() != "root" {
		t.Errorf("unexpected parsed alt values: %+v", altEntries)
	}

	// 2b. Array using "indicator" field key
	indicatorKeyJSON := []byte(`[{"indicator":"45.33.32.156","type":"ipv4","reputation":"suspicious","username":"root"}]`)
	indEntries, err := parseIndicatorRequest(indicatorKeyJSON)
	if err != nil {
		t.Fatalf("unexpected error parsing indicatorKeyJSON: %v", err)
	}
	if len(indEntries) != 1 || indEntries[0].GetIP() != "45.33.32.156" || indEntries[0].GetUsername() != "root" {
		t.Errorf("unexpected parsed indicator key values: %+v", indEntries)
	}

	// 3. Array of objects
	arrayJSON := []byte(`[
		{"ip":"1.1.1.1","username":"user1"},
		{"ip":"2.2.2.2","username":"user2"}
	]`)
	arrEntries, err := parseIndicatorRequest(arrayJSON)
	if err != nil {
		t.Fatalf("unexpected error parsing array: %v", err)
	}
	if len(arrEntries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(arrEntries))
	}
	if arrEntries[0].GetIP() != "1.1.1.1" || arrEntries[1].GetIP() != "2.2.2.2" {
		t.Errorf("unexpected array entries: %+v", arrEntries)
	}

	// 4. Wrapper object with "indicators" array
	wrapperJSON := []byte(`{
		"indicators": [
			{"value":"3.3.3.3","user":"testuser"}
		]
	}`)
	wrapEntries, err := parseIndicatorRequest(wrapperJSON)
	if err != nil {
		t.Fatalf("unexpected error parsing wrapper: %v", err)
	}
	if len(wrapEntries) != 1 || wrapEntries[0].GetIP() != "3.3.3.3" || wrapEntries[0].GetUsername() != "testuser" {
		t.Errorf("unexpected wrapper entries: %+v", wrapEntries)
	}

	// 5. Empty body error
	if _, err := parseIndicatorRequest([]byte(``)); err == nil {
		t.Errorf("expected error for empty body")
	}

	// 6. Invalid JSON error
	if _, err := parseIndicatorRequest([]byte(`{not-json}`)); err == nil {
		t.Errorf("expected error for invalid JSON")
	}
}

func TestDeduplicateIndicators(t *testing.T) {
	now := time.Now()
	entries := []IndicatorInput{
		{IP: "1.2.3.4", Username: "userA", Reputation: "suspicious", LastSeen: now},
		{IP: "5.6.7.8", Username: "userB", Reputation: "suspicious", LastSeen: now},
		{IP: "1.2.3.4", Username: "userA_updated", Reputation: "malicious", LastSeen: now.Add(time.Minute)},
	}

	order, deduped := DeduplicateIndicators(entries)
	if len(order) != 2 {
		t.Fatalf("expected 2 unique IPs, got %d", len(order))
	}

	itemA := deduped["1.2.3.4"]
	if itemA.OccurrenceCount != 2 {
		t.Errorf("expected occurrence count 2 for 1.2.3.4, got %d", itemA.OccurrenceCount)
	}
	if itemA.Username != "userA_updated" {
		t.Errorf("expected latest username 'userA_updated', got '%s'", itemA.Username)
	}
	if itemA.Reputation != "malicious" {
		t.Errorf("expected reputation 'malicious', got '%s'", itemA.Reputation)
	}

	itemB := deduped["5.6.7.8"]
	if itemB.OccurrenceCount != 1 {
		t.Errorf("expected occurrence count 1 for 5.6.7.8, got %d", itemB.OccurrenceCount)
	}
}

func TestGetReputationNilDB(t *testing.T) {
	app := NewApp("secret-token", 1*time.Hour)

	req := httptest.NewRequest("GET", "/reputation/1.2.3.4", nil)
	req.Header.Set("X-API-Key", "secret-token")
	w := httptest.NewRecorder()
	app.Gateway.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when DB is nil, got %d", w.Code)
	}
	if app.Metrics.ReputationRequests.Load() != 1 {
		t.Errorf("expected 1 reputation request, got %d", app.Metrics.ReputationRequests.Load())
	}
}
