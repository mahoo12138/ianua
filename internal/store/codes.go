package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

func (s *Store) CreateOneTimeCode(ctx context.Context, c *OneTimeCode) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO one_time_codes (id, user_id, purpose, email, code_hash, attempts, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.Purpose, strings.ToLower(strings.TrimSpace(c.Email)),
		c.CodeHash, c.Attempts, formatTime(c.ExpiresAt), formatTime(c.CreatedAt))
	return err
}

func (s *Store) GetLatestActiveCode(ctx context.Context, purpose, email string) (*OneTimeCode, error) {
	now := formatTime(time.Now())
	var (
		c       OneTimeCode
		usedAt  sql.NullString
		expAt   string
		created string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, purpose, email, code_hash, attempts, expires_at, used_at, created_at
		FROM one_time_codes
		WHERE purpose = ? AND email = ? AND used_at IS NULL AND expires_at > ?
		ORDER BY created_at DESC LIMIT 1`,
		purpose, strings.ToLower(strings.TrimSpace(email)), now).
		Scan(&c.ID, &c.UserID, &c.Purpose, &c.Email, &c.CodeHash, &c.Attempts, &expAt, &usedAt, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ExpiresAt = parseTime(expAt)
	c.CreatedAt = parseTime(created)
	if usedAt.Valid && usedAt.String != "" {
		t := parseTime(usedAt.String)
		c.UsedAt = &t
	}
	return &c, nil
}

func (s *Store) IncrementCodeAttempts(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE one_time_codes SET attempts = attempts + 1 WHERE id = ?`, id)
	return err
}

// ConsumeCodeUsed atomically marks an unused, unexpired code as used.
func (s *Store) ConsumeCodeUsed(ctx context.Context, id string) (bool, error) {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE one_time_codes SET used_at = ?
		WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
		now, id, now)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) InvalidateCodesForUser(ctx context.Context, userID, purpose string) error {
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
		UPDATE one_time_codes SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL`,
		now, userID, purpose)
	return err
}

func (s *Store) GetLatestActiveCodeForUser(ctx context.Context, userID, purpose string) (*OneTimeCode, error) {
	now := formatTime(time.Now())
	var (
		c       OneTimeCode
		usedAt  sql.NullString
		expAt   string
		created string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, purpose, email, code_hash, attempts, expires_at, used_at, created_at
		FROM one_time_codes
		WHERE user_id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?
		ORDER BY created_at DESC LIMIT 1`,
		userID, purpose, now).
		Scan(&c.ID, &c.UserID, &c.Purpose, &c.Email, &c.CodeHash, &c.Attempts, &expAt, &usedAt, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ExpiresAt = parseTime(expAt)
	c.CreatedAt = parseTime(created)
	return &c, nil
}

func (s *Store) GetActiveCodeByHash(ctx context.Context, purpose, codeHash string) (*OneTimeCode, error) {
	now := formatTime(time.Now())
	var (
		c       OneTimeCode
		usedAt  sql.NullString
		expAt   string
		created string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, purpose, email, code_hash, attempts, expires_at, used_at, created_at
		FROM one_time_codes
		WHERE purpose = ? AND code_hash = ? AND used_at IS NULL AND expires_at > ?
		LIMIT 1`,
		purpose, codeHash, now).
		Scan(&c.ID, &c.UserID, &c.Purpose, &c.Email, &c.CodeHash, &c.Attempts, &expAt, &usedAt, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ExpiresAt = parseTime(expAt)
	c.CreatedAt = parseTime(created)
	return &c, nil
}
