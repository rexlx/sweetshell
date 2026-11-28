package internal

import (
	"database/sql"
	"encoding/json"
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
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
	);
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
	_, err = tx.Exec(`
		INSERT INTO indicators (value, last_seen, occurrence_count)
		VALUES ($1, $2, 1)
		ON CONFLICT (value) DO UPDATE SET
			occurrence_count = indicators.occurrence_count + 1,
			last_seen = EXCLUDED.last_seen,
			reputation = CASE 
				WHEN indicators.occurrence_count + 1 > 10 THEN 'malicious'
				WHEN indicators.occurrence_count + 1 > 3 THEN 'suspicious'
				ELSE 'unknown'
			END,
			updated_at = CURRENT_TIMESTAMP`,
		stat.Value, stat.Time)

	return tx.Commit()
}
