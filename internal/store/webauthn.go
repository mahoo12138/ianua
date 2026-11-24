package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

func (s *Store) CreateWebAuthnCredential(ctx context.Context, c *WebAuthnCredential) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	transJSON, err := json.Marshal(c.Transports)
	if err != nil {
		return err
	}
	if len(c.Transports) == 0 {
		transJSON = []byte("[]")
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (
			id, user_id, kind, name, credential_id, public_key, attestation,
			aaguid, sign_count, clone_warning, backup_eligible, backup_state,
			transports_json, created_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.Kind, c.Name, c.CredentialID, c.PublicKey, c.Attestation,
		c.AAGUID, int64(c.SignCount), boolToInt(c.CloneWarning), boolToInt(c.BackupEligible),
		boolToInt(c.BackupState), string(transJSON), formatTime(c.CreatedAt), nullableTime(c.LastUsedAt))
	return err
}

func (s *Store) ListWebAuthnCredentialsByUser(ctx context.Context, userID string) ([]WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, kind, name, credential_id, public_key, attestation,
		       aaguid, sign_count, clone_warning, backup_eligible, backup_state,
		       transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = ?
		ORDER BY created_at ASC, id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanWebAuthnCredentials(rows)
}

func (s *Store) ListWebAuthnCredentialsByUserAndKind(ctx context.Context, userID, kind string) ([]WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, kind, name, credential_id, public_key, attestation,
		       aaguid, sign_count, clone_warning, backup_eligible, backup_state,
		       transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = ? AND kind = ?
		ORDER BY created_at ASC, id ASC`, userID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanWebAuthnCredentials(rows)
}

func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, credID []byte) (*WebAuthnCredential, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, kind, name, credential_id, public_key, attestation,
		       aaguid, sign_count, clone_warning, backup_eligible, backup_state,
		       transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE credential_id = ?`, credID)
	c, err := scanWebAuthnCredential(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) CountWebAuthnCredentialsByUserAndKind(ctx context.Context, userID, kind string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ? AND kind = ?`, userID, kind).
		Scan(&n)
	return n, err
}

func (s *Store) UpdateWebAuthnCredentialUsage(ctx context.Context, id string, signCount uint32, cloneWarning, backupEligible, backupState bool, usedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE webauthn_credentials
		SET sign_count = ?, clone_warning = ?, backup_eligible = ?, backup_state = ?, last_used_at = ?
		WHERE id = ?`,
		int64(signCount), boolToInt(cloneWarning), boolToInt(backupEligible), boolToInt(backupState),
		formatTime(usedAt), id)
	return err
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWebAuthnCredentialsByUserAndKind(ctx context.Context, userID, kind string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM webauthn_credentials WHERE user_id = ? AND kind = ?`, userID, kind)
	return err
}

func (s *Store) DeleteAllWebAuthnCredentialsByUser(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE user_id = ?`, userID)
	return err
}

func (s *Store) CreateWebAuthnChallenge(ctx context.Context, ch *WebAuthnChallenge) error {
	now := time.Now().UTC()
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO webauthn_challenges (id, purpose, user_id, session_json, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.Purpose, ch.UserID, ch.SessionJSON, formatTime(ch.ExpiresAt), formatTime(ch.CreatedAt))
	return err
}

// ConsumeWebAuthnChallenge atomically loads and deletes an unexpired challenge for purpose.
func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, id, purpose string) (*WebAuthnChallenge, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := formatTime(time.Now())
	var (
		ch      WebAuthnChallenge
		expAt   string
		created string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, purpose, user_id, session_json, expires_at, created_at
		FROM webauthn_challenges
		WHERE id = ? AND purpose = ? AND expires_at > ?`, id, purpose, now).
		Scan(&ch.ID, &ch.Purpose, &ch.UserID, &ch.SessionJSON, &expAt, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	ch.ExpiresAt = parseTime(expAt)
	ch.CreatedAt = parseTime(created)
	return &ch, nil
}

type waScanner interface {
	Scan(dest ...any) error
}

func scanWebAuthnCredential(row waScanner) (*WebAuthnCredential, error) {
	var (
		c            WebAuthnCredential
		signCount    int64
		cloneWarn    int
		backupElig   int
		backupState  int
		transJSON    string
		created      string
		lastUsed     sql.NullString
	)
	err := row.Scan(
		&c.ID, &c.UserID, &c.Kind, &c.Name, &c.CredentialID, &c.PublicKey, &c.Attestation,
		&c.AAGUID, &signCount, &cloneWarn, &backupElig, &backupState,
		&transJSON, &created, &lastUsed,
	)
	if err != nil {
		return nil, err
	}
	c.SignCount = uint32(signCount)
	c.CloneWarning = cloneWarn == 1
	c.BackupEligible = backupElig == 1
	c.BackupState = backupState == 1
	if transJSON != "" {
		_ = json.Unmarshal([]byte(transJSON), &c.Transports)
	}
	c.CreatedAt = parseTime(created)
	if lastUsed.Valid && lastUsed.String != "" {
		t := parseTime(lastUsed.String)
		c.LastUsedAt = &t
	}
	return &c, nil
}

func scanWebAuthnCredentials(rows *sql.Rows) ([]WebAuthnCredential, error) {
	var out []WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func nullableTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}
