package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var (
	ErrOAuthSlugExists        = errors.New("oauth provider slug already exists")
	ErrExternalIdentityExists = errors.New("external identity already linked")
)

func scanOAuthProvider(scan func(dest ...any) error) (*OAuthProvider, error) {
	var p OAuthProvider
	var enabled, allowSignup int
	var createdAt, updatedAt string
	if err := scan(
		&p.ID, &p.Slug, &p.Name, &p.Kind,
		&p.ClientID, &p.ClientSecretEnc,
		&p.IssuerURL, &p.AuthURL, &p.TokenURL, &p.UserInfoURL,
		&p.Scopes, &p.Icon, &enabled, &allowSignup, &p.DisplayOrder,
		&createdAt, &updatedAt,
	); err != nil {
		return nil, err
	}
	p.Enabled = enabled != 0
	p.AllowSignup = allowSignup != 0
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return &p, nil
}

const oauthProviderCols = `id, slug, name, kind, client_id, client_secret_enc,
	issuer_url, auth_url, token_url, userinfo_url,
	scopes, icon, enabled, allow_signup, display_order, created_at, updated_at`

func (s *Store) ListOAuthProviders(ctx context.Context, enabledOnly bool) ([]*OAuthProvider, error) {
	q := `SELECT ` + oauthProviderCols + ` FROM oauth_providers`
	if enabledOnly {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY display_order ASC, name ASC, created_at ASC`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*OAuthProvider
	for rows.Next() {
		p, err := scanOAuthProvider(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetOAuthProviderByID(ctx context.Context, id string) (*OAuthProvider, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+oauthProviderCols+` FROM oauth_providers WHERE id = ?`, id)
	p, err := scanOAuthProvider(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) GetOAuthProviderBySlug(ctx context.Context, slug string) (*OAuthProvider, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+oauthProviderCols+` FROM oauth_providers WHERE slug = ?`, strings.ToLower(strings.TrimSpace(slug)))
	p, err := scanOAuthProvider(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) CreateOAuthProvider(ctx context.Context, p *OAuthProvider) error {
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	_, err := s.db.ExecContext(ctx, `INSERT INTO oauth_providers (
		id, slug, name, kind, client_id, client_secret_enc,
		issuer_url, auth_url, token_url, userinfo_url,
		scopes, icon, enabled, allow_signup, display_order, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Slug, p.Name, p.Kind, p.ClientID, p.ClientSecretEnc,
		p.IssuerURL, p.AuthURL, p.TokenURL, p.UserInfoURL,
		p.Scopes, p.Icon, boolToInt(p.Enabled), boolToInt(p.AllowSignup), p.DisplayOrder,
		formatTime(p.CreatedAt), formatTime(p.UpdatedAt),
	)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "unique") {
		return ErrOAuthSlugExists
	}
	return err
}

func (s *Store) UpdateOAuthProvider(ctx context.Context, p *OAuthProvider) error {
	p.UpdatedAt = time.Now().UTC()
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_providers SET
		slug = ?, name = ?, kind = ?, client_id = ?, client_secret_enc = ?,
		issuer_url = ?, auth_url = ?, token_url = ?, userinfo_url = ?,
		scopes = ?, icon = ?, enabled = ?, allow_signup = ?, display_order = ?, updated_at = ?
		WHERE id = ?`,
		p.Slug, p.Name, p.Kind, p.ClientID, p.ClientSecretEnc,
		p.IssuerURL, p.AuthURL, p.TokenURL, p.UserInfoURL,
		p.Scopes, p.Icon, boolToInt(p.Enabled), boolToInt(p.AllowSignup), p.DisplayOrder,
		formatTime(p.UpdatedAt), p.ID,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrOAuthSlugExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteOAuthProvider(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM oauth_providers WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- OAuth States (single-use PKCE + CSRF nonce) ----------

func (s *Store) CreateOAuthState(ctx context.Context, st *OAuthState) error {
	now := time.Now().UTC()
	if st.CreatedAt.IsZero() {
		st.CreatedAt = now
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO oauth_states (
		state_hash, provider_id, mode, user_id, code_verifier, nonce,
		auth_req_id, return_to, invite_token, expires_at, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		st.StateHash, st.ProviderID, st.Mode, st.UserID, st.CodeVerifier, st.Nonce,
		st.AuthReqID, st.ReturnTo, st.InviteToken,
		formatTime(st.ExpiresAt), formatTime(st.CreatedAt),
	)
	return err
}

// ConsumeOAuthState atomically fetches and deletes an unexpired OAuth state record.
func (s *Store) ConsumeOAuthState(ctx context.Context, stateHash string) (*OAuthState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var st OAuthState
	var exp, created string
	err = tx.QueryRowContext(ctx, `SELECT state_hash, provider_id, mode, user_id, code_verifier, nonce,
		auth_req_id, return_to, invite_token, expires_at, created_at
		FROM oauth_states WHERE state_hash = ?`, stateHash).Scan(
		&st.StateHash, &st.ProviderID, &st.Mode, &st.UserID, &st.CodeVerifier, &st.Nonce,
		&st.AuthReqID, &st.ReturnTo, &st.InviteToken, &exp, &created,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_states WHERE state_hash = ?`, stateHash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	st.ExpiresAt = parseTime(exp)
	st.CreatedAt = parseTime(created)
	if time.Now().UTC().After(st.ExpiresAt) {
		return nil, ErrNotFound
	}
	return &st, nil
}

// ---------- External Identities ----------

func (s *Store) GetExternalIdentityByProviderSubject(ctx context.Context, providerID, subject string) (*ExternalIdentity, error) {
	var e ExternalIdentity
	var created, lastUsed string
	err := s.db.QueryRowContext(ctx, `SELECT
		e.id, e.user_id, e.provider_id, p.slug, p.name, p.kind, p.icon,
		e.provider_subject, e.provider_email, e.provider_name, e.provider_avatar,
		e.created_at, e.last_used_at
		FROM external_identities e
		JOIN oauth_providers p ON p.id = e.provider_id
		WHERE e.provider_id = ? AND e.provider_subject = ?`, providerID, subject).Scan(
		&e.ID, &e.UserID, &e.ProviderID, &e.ProviderSlug, &e.ProviderName, &e.ProviderKind, &e.ProviderIcon,
		&e.ProviderSubject, &e.ProviderEmail, &e.AccountName, &e.AccountAvatar,
		&created, &lastUsed,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt = parseTime(created)
	e.LastUsedAt = parseTime(lastUsed)
	return &e, nil
}

func (s *Store) ListExternalIdentitiesByUser(ctx context.Context, userID string) ([]*ExternalIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		e.id, e.user_id, e.provider_id, p.slug, p.name, p.kind, p.icon,
		e.provider_subject, e.provider_email, e.provider_name, e.provider_avatar,
		e.created_at, e.last_used_at
		FROM external_identities e
		JOIN oauth_providers p ON p.id = e.provider_id
		WHERE e.user_id = ?
		ORDER BY e.created_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*ExternalIdentity
	for rows.Next() {
		var e ExternalIdentity
		var created, lastUsed string
		if err := rows.Scan(
			&e.ID, &e.UserID, &e.ProviderID, &e.ProviderSlug, &e.ProviderName, &e.ProviderKind, &e.ProviderIcon,
			&e.ProviderSubject, &e.ProviderEmail, &e.AccountName, &e.AccountAvatar,
			&created, &lastUsed,
		); err != nil {
			return nil, err
		}
		e.CreatedAt = parseTime(created)
		e.LastUsedAt = parseTime(lastUsed)
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (s *Store) CreateExternalIdentity(ctx context.Context, e *ExternalIdentity) error {
	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.LastUsedAt.IsZero() {
		e.LastUsedAt = now
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO external_identities (
		id, user_id, provider_id, provider_subject, provider_email, provider_name, provider_avatar, created_at, last_used_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.UserID, e.ProviderID, e.ProviderSubject, e.ProviderEmail, e.AccountName, e.AccountAvatar,
		formatTime(e.CreatedAt), formatTime(e.LastUsedAt),
	)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "unique") {
		return ErrExternalIdentityExists
	}
	return err
}

func (s *Store) TouchExternalIdentity(ctx context.Context, id, email, name, avatar string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE external_identities
		SET provider_email = ?, provider_name = ?, provider_avatar = ?, last_used_at = ?
		WHERE id = ?`,
		email, name, avatar, formatTime(now), id,
	)
	return err
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM external_identities WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CountExternalIdentitiesByUser(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM external_identities WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}

// CreateUserWithExternalIdentity atomically creates a new user, links the external identity,
// and optionally consumes an invitation + assigns its groups.
func (s *Store) CreateUserWithExternalIdentity(ctx context.Context, u *User, ext *ExternalIdentity, invitationID string, groupIDs []string, now time.Time) error {
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	if u.State == "" {
		u.State = "active"
	}
	if u.Role == "" {
		u.Role = "user"
	}
	if ext.CreatedAt.IsZero() {
		ext.CreatedAt = now
	}
	if ext.LastUsedAt.IsZero() {
		ext.LastUsedAt = now
	}
	var verifiedAt sql.NullString
	if u.EmailVerifiedAt != nil && !u.EmailVerifiedAt.IsZero() {
		verifiedAt = sql.NullString{String: formatTime(*u.EmailVerifiedAt), Valid: true}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if invitationID != "" {
		res, err := tx.ExecContext(ctx, `UPDATE invitations
			SET used_count = used_count + 1
			WHERE id = ? AND used_count < max_uses AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?)`,
			invitationID, formatTime(now),
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrInvitationExhausted
		}
	}

	_, err = tx.ExecContext(ctx, `INSERT INTO users (id, email, name, picture, password_hash, state, role, email_verified_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, strings.ToLower(strings.TrimSpace(u.Email)), u.Name, u.Picture, u.PasswordHash,
		u.State, u.Role, verifiedAt, formatTime(u.CreatedAt), formatTime(u.UpdatedAt),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrEmailExists
		}
		return err
	}

	_, err = tx.ExecContext(ctx, `INSERT INTO external_identities (
		id, user_id, provider_id, provider_subject, provider_email, provider_name, provider_avatar, created_at, last_used_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ext.ID, u.ID, ext.ProviderID, ext.ProviderSubject, ext.ProviderEmail, ext.AccountName, ext.AccountAvatar,
		formatTime(ext.CreatedAt), formatTime(ext.LastUsedAt),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrExternalIdentityExists
		}
		return err
	}

	for _, gid := range groupIDs {
		gid = strings.TrimSpace(gid)
		if gid == "" {
			continue
		}
		_, _ = tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_groups (user_id, group_id, created_at)
			SELECT ?, id, ? FROM groups WHERE id = ?`, u.ID, formatTime(now), gid)
	}

	return tx.Commit()
}
