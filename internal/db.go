package internal

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

var DB *sql.DB

func InitDB(connStr string) error {
	var err error
	DB, err = sql.Open("postgres", connStr)
	if err != nil {
		return err
	}

	// Optimized for high concurrency
	DB.SetMaxOpenConns(100)
	DB.SetMaxIdleConns(25)
	DB.SetConnMaxLifetime(time.Hour)

	if err = DB.Ping(); err != nil {
		return err
	}

	return setupSchema()
}

func setupSchema() error {
	// Idempotent table creation
	schema := `
	CREATE TABLE IF NOT EXISTS honeypots (
		id SERIAL PRIMARY KEY,
		name VARCHAR(255) UNIQUE NOT NULL,
		type VARCHAR(50)
	);
	CREATE TABLE IF NOT EXISTS activity_logs (
		id BIGSERIAL PRIMARY KEY,
		honeypot_id INTEGER REFERENCES honeypots(id),
		transaction_id TEXT NOT NULL,
		value TEXT NOT NULL,
		event_time TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
		payload JSONB 
	);
	CREATE TABLE IF NOT EXISTS indicators (
		id SERIAL PRIMARY KEY,
		value TEXT UNIQUE NOT NULL,        
		reputation VARCHAR(20) DEFAULT 'unknown',
		occurrence_count INT DEFAULT 1,
		last_seen TIMESTAMP WITH TIME ZONE,
		username TEXT,
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
	);
	ALTER TABLE indicators ADD COLUMN IF NOT EXISTS username TEXT;
	CREATE INDEX IF NOT EXISTS idx_logs_value ON activity_logs(value);
	`
	_, err := DB.Exec(schema)
	return err
}

// QueryHistory retrieves historical activity logs from PostgreSQL with optional filters.
// Parameters:
//   - honeypotName: filter by honeypot name (e.g. "ssh", "http"); if empty, matches all
//   - limit: maximum rows to return (default 100 if <= 0; max 1000)
//   - offset: pagination offset
//   - since: only include entries on or after this time (if non-zero)
func QueryHistory(honeypotName string, limit int, offset int, since time.Time) ([]Stat, error) {
	if DB == nil {
		return nil, sql.ErrConnDone
	}

	if limit <= 0 {
		limit = 100
	} else if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}

	query := `
		SELECT l.transaction_id, l.value, l.event_time, COALESCE(h.name, 'generic'), l.payload
		FROM activity_logs l
		LEFT JOIN honeypots h ON l.honeypot_id = h.id
		WHERE ($1 = '' OR h.name = $1)
		  AND ($2::timestamptz IS NULL OR l.event_time >= $2)
		ORDER BY l.event_time DESC
		LIMIT $3 OFFSET $4
	`

	var sinceParam interface{}
	if !since.IsZero() {
		sinceParam = since
	}

	rows, err := DB.Query(query, honeypotName, sinceParam, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var stats []Stat
	for rows.Next() {
		var (
			txID       string
			val        string
			eventTime  time.Time
			hpName     string
			rawPayload []byte
		)
		if err := rows.Scan(&txID, &val, &eventTime, &hpName, &rawPayload); err != nil {
			return nil, err
		}

		payload := make(map[string]interface{})
		if len(rawPayload) > 0 {
			_ = json.Unmarshal(rawPayload, &payload)
		}

		stats = append(stats, Stat{
			TransactionID: txID,
			Value:         val,
			Info:          hpName + " activity log",
			Time:          eventTime,
			Count:         1,
			Payload:       payload,
		})
	}

	return stats, rows.Err()
}

func StoreActivity(honeypotName string, stat Stat) error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// 1. Ensure the honeypot is registered
	var hpID int
	err = tx.QueryRow("INSERT INTO honeypots (name, type) VALUES ($1, 'generic') ON CONFLICT (name) DO UPDATE SET name=EXCLUDED.name RETURNING id", honeypotName).Scan(&hpID)
	if err != nil {
		return err
	}

	// 2. Insert raw log
	payloadBytes, _ := json.Marshal(stat.Payload)
	_, err = tx.Exec(`INSERT INTO activity_logs (honeypot_id, transaction_id, value, event_time, payload) VALUES ($1, $2, $3, $4, $5)`,
		hpID, stat.TransactionID, stat.Value, stat.Time, payloadBytes)
	if err != nil {
		return err
	}

	// 3. Inference Logic: Update reputation based on occurrence count
	var username string
	if stat.Payload != nil {
		if u, ok := stat.Payload["user"].(string); ok {
			username = u
		}
	}

	_, err = tx.Exec(`
		INSERT INTO indicators (value, username, last_seen, occurrence_count)
		VALUES ($1, NULLIF($2, ''), $3, 1)
		ON CONFLICT (value) DO UPDATE SET
			username = COALESCE(NULLIF(EXCLUDED.username, ''), indicators.username),
			occurrence_count = indicators.occurrence_count + 1,
			last_seen = EXCLUDED.last_seen,
			reputation = CASE 
				WHEN indicators.occurrence_count + 1 > 10 THEN 'malicious'
				WHEN indicators.occurrence_count + 1 > 3 THEN 'suspicious'
				ELSE 'unknown'
			END,
			updated_at = CURRENT_TIMESTAMP`,
		stat.Value, username, stat.Time)

	return tx.Commit()
}

// IndicatorInput represents an indicator data item accepted by the API.
// Supports aliases for IP address and username fields.
type IndicatorInput struct {
	IP         string    `json:"ip"`
	Indicator  string    `json:"indicator,omitempty"`
	IPAddress  string    `json:"ip_address,omitempty"`
	Value      string    `json:"value,omitempty"`
	Username   string    `json:"username"`
	UserName   string    `json:"user_name,omitempty"`
	User       string    `json:"user,omitempty"`
	Reputation string    `json:"reputation,omitempty"`
	LastSeen   time.Time `json:"last_seen,omitempty"`
}

// GetIP returns the resolved IP address or hostname from the input fields.
func (i IndicatorInput) GetIP() string {
	if i.IP != "" {
		return strings.TrimSpace(i.IP)
	}
	if i.Indicator != "" {
		return strings.TrimSpace(i.Indicator)
	}
	if i.Value != "" {
		return strings.TrimSpace(i.Value)
	}
	return strings.TrimSpace(i.IPAddress)
}

// GetUsername returns the resolved username from the input fields.
func (i IndicatorInput) GetUsername() string {
	if i.Username != "" {
		return strings.TrimSpace(i.Username)
	}
	if i.UserName != "" {
		return strings.TrimSpace(i.UserName)
	}
	return strings.TrimSpace(i.User)
}

// GetReputation returns the reputation, defaulting to 'suspicious' if not explicitly provided.
func (i IndicatorInput) GetReputation() string {
	rep := strings.TrimSpace(i.Reputation)
	if rep == "" {
		return "suspicious"
	}
	return rep
}

// DedupedIndicator represents an aggregated indicator prepared for batch database insertion.
type DedupedIndicator struct {
	Value           string
	Username        string
	Reputation      string
	OccurrenceCount int
	LastSeen        time.Time
}

// DeduplicateIndicators groups indicators by their IP value, merging usernames and occurrence counts.
// This prevents PostgreSQL error 21000 ("ON CONFLICT DO UPDATE command cannot affect row a second time")
// when duplicate IPs are passed in a single batch.
func DeduplicateIndicators(entries []IndicatorInput) ([]string, map[string]*DedupedIndicator) {
	deduped := make(map[string]*DedupedIndicator)
	order := make([]string, 0, len(entries))
	now := time.Now()

	for _, entry := range entries {
		ip := entry.GetIP()
		if ip == "" {
			continue
		}

		user := entry.GetUsername()
		rep := entry.GetReputation()
		lastSeen := entry.LastSeen
		if lastSeen.IsZero() {
			lastSeen = now
		}

		if existing, found := deduped[ip]; found {
			existing.OccurrenceCount++
			if user != "" {
				existing.Username = user
			}
			if entry.Reputation != "" {
				existing.Reputation = entry.Reputation
			}
			if lastSeen.After(existing.LastSeen) {
				existing.LastSeen = lastSeen
			}
		} else {
			deduped[ip] = &DedupedIndicator{
				Value:           ip,
				Username:        user,
				Reputation:      rep,
				OccurrenceCount: 1,
				LastSeen:        lastSeen,
			}
			order = append(order, ip)
		}
	}

	return order, deduped
}

// BatchInsertIndicators inserts or updates multiple indicators in the PostgreSQL database.
// To ensure maximum throughput without overloading the database:
//   - Incoming records are deduplicated in-memory to prevent ON CONFLICT cardinality errors
//   - Records are chunked into 500-row parameterized batches (within Postgres parameter limits)
//   - All operations are wrapped in a single transaction for atomicity and minimal disk sync overhead
func BatchInsertIndicators(entries []IndicatorInput) (int, error) {
	if DB == nil {
		return 0, sql.ErrConnDone
	}

	order, deduped := DeduplicateIndicators(entries)
	if len(order) == 0 {
		return 0, nil
	}

	tx, err := DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	const chunkSize = 500
	for i := 0; i < len(order); i += chunkSize {
		end := i + chunkSize
		if end > len(order) {
			end = len(order)
		}
		chunk := order[i:end]

		var sb strings.Builder
		sb.WriteString(`INSERT INTO indicators (value, username, reputation, occurrence_count, last_seen, updated_at) VALUES `)

		args := make([]interface{}, 0, len(chunk)*5)
		for j, ip := range chunk {
			item := deduped[ip]
			if j > 0 {
				sb.WriteString(", ")
			}
			offset := j * 5
			sb.WriteString(fmt.Sprintf("($%d, NULLIF($%d, ''), $%d, $%d, $%d, CURRENT_TIMESTAMP)",
				offset+1, offset+2, offset+3, offset+4, offset+5))
			args = append(args, item.Value, item.Username, item.Reputation, item.OccurrenceCount, item.LastSeen)
		}

		sb.WriteString(` ON CONFLICT (value) DO UPDATE SET
			username = COALESCE(NULLIF(EXCLUDED.username, ''), indicators.username),
			reputation = CASE 
				WHEN EXCLUDED.reputation <> '' AND EXCLUDED.reputation <> 'unknown' THEN EXCLUDED.reputation
				ELSE indicators.reputation
			END,
			occurrence_count = indicators.occurrence_count + EXCLUDED.occurrence_count,
			last_seen = EXCLUDED.last_seen,
			updated_at = CURRENT_TIMESTAMP`)

		if _, err := tx.Exec(sb.String(), args...); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}

	return len(order), nil
}
