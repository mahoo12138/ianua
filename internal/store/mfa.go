package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrTOTPAlreadyVerified = errors.New("totp already verified")

// ---------- MFA Login Challenges ----------

func (s *Store) CreateMFAChallenge(ctx context.Context, c *MFAChallenge) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mfa_challenges (id, user_id, token_hash, return_to, oidc_req_id, attempts, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.TokenHash, c.ReturnTo, c.OIDCReqID, c.Attempts,
		formatTime(c.ExpiresAt), formatTime(c.CreatedAt))
	return err
}

func (s *Store) GetMFAChallengeByTokenHash(ctx context.Context, tokenHash string) (*MFAChallenge, error) {
	now := formatTime(time.Now())
	var (
		c       MFAChallenge
		expAt   string
		created string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, return_to, oidc_req_id, attempts, expires_at, created_at
		FROM mfa_challenges
		WHERE token_hash = ? AND expires_at > ?`, tokenHash, now).
		Scan(&c.ID, &c.UserID, &c.TokenHash, &c.ReturnTo, &c.OIDCReqID, &c.Attempts, &expAt, &created)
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

func (s *Store) IncrementMFAChallengeAttempts(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteMFAChallenge(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteMFAChallengesByUser(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM mfa_challenges WHERE user_id = ?`, userID)
	return err
}

// ---------- User TOTP ----------

// UpsertPendingTOTP stores or replaces an unverified pending TOTP secret for userID.
// Returns ErrTOTPAlreadyVerified if userID already has an active verified TOTP device.
func (s *Store) UpsertPendingTOTP(ctx context.Context, userID string, secretEnc []byte) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO user_totp (user_id, secret_enc, verified, last_used_step, created_at)
		VALUES (?, ?, 0, 0, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			secret_enc = excluded.secret_enc,
			verified = 0,
			last_used_step = 0,
			created_at = excluded.created_at
		WHERE user_totp.verified = 0`, userID, secretEnc, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTOTPAlreadyVerified
	}
	return nil
}

func (s *Store) GetUserTOTP(ctx context.Context, userID string) (*UserTOTP, error) {
	var (
		t        UserTOTP
		verified int
		created  string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT user_id, secret_enc, verified, last_used_step, created_at
		FROM user_totp WHERE user_id = ?`, userID).
		Scan(&t.UserID, &t.SecretEnc, &verified, &t.LastUsedStep, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Verified = verified == 1
	t.CreatedAt = parseTime(created)
	return &t, nil
}

// ActivateUserTOTP atomically promotes a pending TOTP enrollment to verified
// and records initialStep so the confirmation code cannot be replayed on login.
func (s *Store) ActivateUserTOTP(ctx context.Context, userID string, initialStep int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_totp SET verified = 1, last_used_step = ?
		WHERE user_id = ? AND verified = 0`, initialStep, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ConsumeTOTPStep atomically updates last_used_step if step is strictly greater than
// any previously consumed step for this user's verified TOTP secret.
func (s *Store) ConsumeTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_totp SET last_used_step = ?
		WHERE user_id = ? AND verified = 1 AND last_used_step < ?`,
		step, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) DeleteUserTOTP(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = ?`, userID)
	return err
}

// ---------- Recovery Codes ----------

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, codes []RecoveryCode) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, rc := range codes {
		created := rc.CreatedAt
		if created.IsZero() {
			created = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_recovery_codes (id, user_id, code_hash, used_at, created_at)
			VALUES (?, ?, ?, NULL, ?)`,
			rc.ID, userID, rc.CodeHash, formatTime(created)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListUnusedRecoveryCodes(ctx context.Context, userID string) ([]RecoveryCode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, code_hash, created_at
		FROM user_recovery_codes
		WHERE user_id = ? AND used_at IS NULL
		ORDER BY created_at ASC, id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RecoveryCode
	for rows.Next() {
		var (
			rc      RecoveryCode
			created string
		)
		if err := rows.Scan(&rc.ID, &rc.UserID, &rc.CodeHash, &created); err != nil {
			return nil, err
		}
		rc.CreatedAt = parseTime(created)
		out = append(out, rc)
	}
	return out, rows.Err()
}

func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).
		Scan(&count)
	return count, err
}

// ConsumeRecoveryCode atomically marks an unused recovery code as used.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, id string) (bool, error) {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE user_recovery_codes SET used_at = ?
		WHERE id = ? AND used_at IS NULL`, now, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *Store) DeleteRecoveryCodes(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID)
	return err
}
