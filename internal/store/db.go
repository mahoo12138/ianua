package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var ErrNotFound = errors.New("not found")

const (
	timeLayout        = "2006-01-02T15:04:05.000000Z"
	MailLogRetention  = 30 * 24 * time.Hour
	AuditLogRetention = 90 * 24 * time.Hour
)

// Store wraps the single SQLite database connection pool.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database at path, configures WAL + foreign keys,
// and applies embedded migrations idempotently.
func Open(path string) (*Store, error) {
	isFileDB := path != ":memory:" && !strings.HasPrefix(path, "file:")
	if isFileDB {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single open connection avoids SQLITE_BUSY under pure-Go SQLite writes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA synchronous = NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if isFileDB {
		tightenDBFilePerms(path)
	}
	return s, nil
}

func tightenDBFilePerms(dbPath string) {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL
	);`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var exists int
		err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, name).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if exists > 0 {
			continue
		}
		sqlBytes, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			name, formatTime(time.Now())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

// CleanupExpired purges expired sessions, one-time codes, challenges, auth requests, tokens,
// and mail logs older than MailLogRetention.
func (s *Store) CleanupExpired(ctx context.Context) error {
	now := formatTime(time.Now())
	queries := []string{
		`DELETE FROM sessions WHERE expires_at < ? OR (absolute_expires_at != '' AND absolute_expires_at <= ?)`,
		`DELETE FROM one_time_codes WHERE expires_at < ?`,
		`DELETE FROM mfa_challenges WHERE expires_at < ?`,
		`DELETE FROM webauthn_challenges WHERE expires_at < ?`,
		`DELETE FROM oidc_auth_requests WHERE expires_at < ?`,
		`DELETE FROM oidc_consents WHERE expires_at < ?`,
		`DELETE FROM oidc_tokens WHERE expires_at < ?`,
		`DELETE FROM oauth_states WHERE expires_at < ?`,
	}
	for i, q := range queries {
		var err error
		if i == 0 {
			_, err = s.db.ExecContext(ctx, q, now, now)
		} else {
			_, err = s.db.ExecContext(ctx, q, now)
		}
		if err != nil {
			return err
		}
	}
	mailCutoff := formatTime(time.Now().Add(-MailLogRetention))
	if _, err := s.db.ExecContext(ctx, `DELETE FROM mail_logs WHERE created_at < ?`, mailCutoff); err != nil {
		return err
	}
	auditCutoff := formatTime(time.Now().Add(-AuditLogRetention))
	if _, err := s.db.ExecContext(ctx, `DELETE FROM audit_logs WHERE created_at < ?`, auditCutoff); err != nil {
		return err
	}
	return nil
}

// BackupTo writes a consistent snapshot of the SQLite database to dstPath using VACUUM INTO.
func (s *Store) BackupTo(ctx context.Context, dstPath string) error {
	dir := filepath.Dir(dstPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create backup dir: %w", err)
		}
	}
	_ = os.Remove(dstPath)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dstPath); err != nil {
		return err
	}
	_ = os.Chmod(dstPath, 0o600)
	return nil
}

// StartCleanupLoop periodically cleans expired rows until ctx is canceled.
func (s *Store) StartCleanupLoop(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	go func() {
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := s.CleanupExpired(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Printf("store cleanup error: %v", err)
				}
			}
		}
	}()
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
