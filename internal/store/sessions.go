package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.AuthenticatedAt.IsZero() {
		sess.AuthenticatedAt = now
	}
	if sess.ReauthenticatedAt.IsZero() {
		sess.ReauthenticatedAt = now
	}
	if len(sess.AMR) == 0 {
		sess.AMR = []string{"pwd"}
	}
	if sess.AAL == "" {
		sess.AAL = "aal1"
	}
	amrBytes, _ := json.Marshal(sess.AMR)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_hash, aal, amr_json, authenticated_at, reauthenticated_at, expires_at, ip, user_agent, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.TokenHash, sess.AAL, string(amrBytes),
		formatTime(sess.AuthenticatedAt), formatTime(sess.ReauthenticatedAt),
		formatTime(sess.ExpiresAt), sess.IP, sess.UserAgent, formatTime(sess.CreatedAt))
	return err
}

func scanSession(row interface{ Scan(...any) error }) (*Session, error) {
	var (
		sess     Session
		amrJSON  string
		authAt   string
		reauthAt string
		expAt    string
		created  string
	)
	err := row.Scan(&sess.ID, &sess.UserID, &sess.TokenHash, &sess.AAL, &amrJSON,
		&authAt, &reauthAt, &expAt, &sess.IP, &sess.UserAgent, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(amrJSON), &sess.AMR)
	sess.AuthenticatedAt = parseTime(authAt)
	sess.ReauthenticatedAt = parseTime(reauthAt)
	sess.ExpiresAt = parseTime(expAt)
	sess.CreatedAt = parseTime(created)
	return &sess, nil
}

const sessionSelectCols = `id, user_id, token_hash, aal, amr_json, authenticated_at, reauthenticated_at, expires_at, ip, user_agent, created_at`

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	return scanSession(s.db.QueryRowContext(ctx,
		`SELECT `+sessionSelectCols+` FROM sessions WHERE token_hash = ?`, tokenHash))
}

func (s *Store) ListActiveSessionsByUser(ctx context.Context, userID string) ([]*Session, error) {
	now := formatTime(time.Now())
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+sessionSelectCols+` FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC`,
		userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) UpdateSessionReauth(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET reauthenticated_at = ? WHERE id = ?`,
		formatTime(at), id)
	return err
}

func (s *Store) RevokeSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

func (s *Store) RevokeSessionByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) RevokeAllUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id != ?`, userID, keepSessionID)
	return err
}
