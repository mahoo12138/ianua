package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ---------- OIDC Clients ----------

func (s *Store) CreateClient(ctx context.Context, c *OIDCClient) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = now
	}
	if c.AccessPolicy == "" {
		c.AccessPolicy = "all"
	}
	ru, _ := json.Marshal(nonNilSlice(c.RedirectURIs))
	pl, _ := json.Marshal(nonNilSlice(c.PostLogoutRedirectURIs))
	gt, _ := json.Marshal(nonNilSlice(c.GrantTypes))
	rt, _ := json.Marshal(nonNilSlice(c.ResponseTypes))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_clients (
			client_id, client_name, client_secret_hash, redirect_uris_json, post_logout_uris_json,
			grant_types_json, response_types_json, scope, token_endpoint_auth_method,
			skip_consent, theme, client_uri, logo_uri, access_policy, show_in_portal, description,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ClientID, c.ClientName, c.ClientSecretHash, string(ru), string(pl),
		string(gt), string(rt), c.Scope, c.TokenEndpointAuthMethod,
		boolToInt(c.SkipConsent), c.Theme, c.ClientURI, c.LogoURI,
		c.AccessPolicy, boolToInt(c.ShowInPortal), c.Description,
		formatTime(c.CreatedAt), formatTime(c.UpdatedAt))
	return err
}

func scanClient(row interface{ Scan(...any) error }) (*OIDCClient, error) {
	var (
		c                      OIDCClient
		ru, pl, gt, rt         string
		skipConsent            int
		showInPortal           int
		createdStr, updatedStr string
	)
	err := row.Scan(
		&c.ClientID, &c.ClientName, &c.ClientSecretHash, &ru, &pl,
		&gt, &rt, &c.Scope, &c.TokenEndpointAuthMethod,
		&skipConsent, &c.Theme, &c.ClientURI, &c.LogoURI,
		&c.AccessPolicy, &showInPortal, &c.Description,
		&createdStr, &updatedStr,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(ru), &c.RedirectURIs)
	_ = json.Unmarshal([]byte(pl), &c.PostLogoutRedirectURIs)
	_ = json.Unmarshal([]byte(gt), &c.GrantTypes)
	_ = json.Unmarshal([]byte(rt), &c.ResponseTypes)
	c.SkipConsent = skipConsent != 0
	if c.AccessPolicy == "" {
		c.AccessPolicy = "all"
	}
	c.ShowInPortal = showInPortal != 0
	c.CreatedAt = parseTime(createdStr)
	c.UpdatedAt = parseTime(updatedStr)
	return &c, nil
}

const clientSelectCols = `client_id, client_name, client_secret_hash, redirect_uris_json, post_logout_uris_json, grant_types_json, response_types_json, scope, token_endpoint_auth_method, skip_consent, theme, client_uri, logo_uri, access_policy, show_in_portal, description, created_at, updated_at`

func (s *Store) GetClient(ctx context.Context, clientID string) (*OIDCClient, error) {
	return scanClient(s.db.QueryRowContext(ctx,
		`SELECT `+clientSelectCols+` FROM oidc_clients WHERE client_id = ?`, clientID))
}

func (s *Store) ListClients(ctx context.Context, query string) ([]*OIDCClient, error) {
	q := strings.TrimSpace(query)
	var (
		rows *sql.Rows
		err  error
	)
	if q != "" {
		like := "%" + q + "%"
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+clientSelectCols+` FROM oidc_clients WHERE client_name LIKE ? OR client_id LIKE ? ORDER BY created_at DESC`,
			like, like)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+clientSelectCols+` FROM oidc_clients ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OIDCClient
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CountClients(ctx context.Context) (int, error) {
	var total int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_clients`).Scan(&total)
	return total, err
}

func (s *Store) ListClientsPaged(ctx context.Context, query string, page, pageSize int) ([]*OIDCClient, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	offset := (page - 1) * pageSize

	q := strings.TrimSpace(query)
	var (
		total int
		err   error
		rows  *sql.Rows
	)
	if q != "" {
		like := "%" + q + "%"
		if err = s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM oidc_clients WHERE client_name LIKE ? OR client_id LIKE ?`,
			like, like).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+clientSelectCols+` FROM oidc_clients WHERE client_name LIKE ? OR client_id LIKE ? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			like, like, pageSize, offset)
	} else {
		if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_clients`).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+clientSelectCols+` FROM oidc_clients ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			pageSize, offset)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*OIDCClient
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

func (s *Store) UpdateClient(ctx context.Context, c *OIDCClient) error {
	if c.AccessPolicy == "" {
		c.AccessPolicy = "all"
	}
	ru, _ := json.Marshal(nonNilSlice(c.RedirectURIs))
	pl, _ := json.Marshal(nonNilSlice(c.PostLogoutRedirectURIs))
	gt, _ := json.Marshal(nonNilSlice(c.GrantTypes))
	rt, _ := json.Marshal(nonNilSlice(c.ResponseTypes))
	now := formatTime(time.Now())
	var res sql.Result
	var err error
	if c.ClientSecretHash != "" {
		res, err = s.db.ExecContext(ctx, `
			UPDATE oidc_clients SET
				client_name=?, client_secret_hash=?, redirect_uris_json=?, post_logout_uris_json=?,
				grant_types_json=?, response_types_json=?, scope=?, token_endpoint_auth_method=?,
				skip_consent=?, theme=?, client_uri=?, logo_uri=?,
				access_policy=?, show_in_portal=?, description=?, updated_at=?
			WHERE client_id=?`,
			c.ClientName, c.ClientSecretHash, string(ru), string(pl),
			string(gt), string(rt), c.Scope, c.TokenEndpointAuthMethod,
			boolToInt(c.SkipConsent), c.Theme, c.ClientURI, c.LogoURI,
			c.AccessPolicy, boolToInt(c.ShowInPortal), c.Description, now, c.ClientID)
	} else {
		// Preserve existing client_secret_hash unless explicitly replaced (or cleared for public clients).
		if c.TokenEndpointAuthMethod == "none" {
			res, err = s.db.ExecContext(ctx, `
				UPDATE oidc_clients SET
					client_name=?, client_secret_hash='', redirect_uris_json=?, post_logout_uris_json=?,
					grant_types_json=?, response_types_json=?, scope=?, token_endpoint_auth_method=?,
					skip_consent=?, theme=?, client_uri=?, logo_uri=?,
					access_policy=?, show_in_portal=?, description=?, updated_at=?
				WHERE client_id=?`,
				c.ClientName, string(ru), string(pl),
				string(gt), string(rt), c.Scope, c.TokenEndpointAuthMethod,
				boolToInt(c.SkipConsent), c.Theme, c.ClientURI, c.LogoURI,
				c.AccessPolicy, boolToInt(c.ShowInPortal), c.Description, now, c.ClientID)
		} else {
			res, err = s.db.ExecContext(ctx, `
				UPDATE oidc_clients SET
					client_name=?, redirect_uris_json=?, post_logout_uris_json=?,
					grant_types_json=?, response_types_json=?, scope=?, token_endpoint_auth_method=?,
					skip_consent=?, theme=?, client_uri=?, logo_uri=?,
					access_policy=?, show_in_portal=?, description=?, updated_at=?
				WHERE client_id=?`,
				c.ClientName, string(ru), string(pl),
				string(gt), string(rt), c.Scope, c.TokenEndpointAuthMethod,
				boolToInt(c.SkipConsent), c.Theme, c.ClientURI, c.LogoURI,
				c.AccessPolicy, boolToInt(c.ShowInPortal), c.Description, now, c.ClientID)
		}
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateClientLogo(ctx context.Context, clientID, logoURI string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oidc_clients SET logo_uri = ?, updated_at = ? WHERE client_id = ?`,
		logoURI, formatTime(time.Now()), clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListPortalClientsForUser(ctx context.Context, userID string) ([]*OIDCClient, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+clientSelectCols+`
		FROM oidc_clients
		WHERE show_in_portal = 1 AND client_uri != ''
			AND (access_policy != 'groups' OR EXISTS (
				SELECT 1 FROM client_allowed_groups cag
				JOIN user_groups ug ON ug.group_id = cag.group_id
				WHERE cag.client_id = oidc_clients.client_id AND ug.user_id = ?
			))
		ORDER BY client_name COLLATE NOCASE ASC, created_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OIDCClient
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateClientTheme(ctx context.Context, clientID, theme string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oidc_clients SET theme = ?, updated_at = ? WHERE client_id = ?`,
		theme, formatTime(time.Now()), clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteClient(ctx context.Context, clientID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM oidc_clients WHERE client_id = ?`, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListClientThemes(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT client_id, theme FROM oidc_clients WHERE theme != ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var id, theme string
		if err := rows.Scan(&id, &theme); err != nil {
			return nil, err
		}
		out[id] = theme
	}
	return out, rows.Err()
}

// ---------- OIDC Keys ----------

func (s *Store) CreateOIDCKey(ctx context.Context, k *OIDCKey) error {
	if k.CreatedAt.IsZero() {
		k.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_keys (id, algorithm, private_pem_enc, public_jwk_json, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		k.ID, k.Algorithm, k.PrivatePEMEnc, k.PublicJWKJSON, k.Status, formatTime(k.CreatedAt))
	return err
}

func (s *Store) ListOIDCKeys(ctx context.Context) ([]*OIDCKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, algorithm, private_pem_enc, public_jwk_json, status, created_at
		FROM oidc_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OIDCKey
	for rows.Next() {
		var k OIDCKey
		var created string
		if err := rows.Scan(&k.ID, &k.Algorithm, &k.PrivatePEMEnc, &k.PublicJWKJSON, &k.Status, &created); err != nil {
			return nil, err
		}
		k.CreatedAt = parseTime(created)
		out = append(out, &k)
	}
	return out, rows.Err()
}

func (s *Store) GetActiveOIDCKey(ctx context.Context) (*OIDCKey, error) {
	var k OIDCKey
	var created string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, algorithm, private_pem_enc, public_jwk_json, status, created_at
		FROM oidc_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1`).
		Scan(&k.ID, &k.Algorithm, &k.PrivatePEMEnc, &k.PublicJWKJSON, &k.Status, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.CreatedAt = parseTime(created)
	return &k, nil
}

var ErrActiveKeyProtected = errors.New("cannot delete active signing key")

// RotateOIDCKey transitions existing active signing keys to verify_only and activates newKey atomically.
func (s *Store) RotateOIDCKey(ctx context.Context, newKey *OIDCKey) error {
	if newKey.CreatedAt.IsZero() {
		newKey.CreatedAt = time.Now().UTC()
	}
	newKey.Status = "active"
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `UPDATE oidc_keys SET status = 'verify_only' WHERE status = 'active'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO oidc_keys (id, algorithm, private_pem_enc, public_jwk_json, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		newKey.ID, newKey.Algorithm, newKey.PrivatePEMEnc, newKey.PublicJWKJSON, newKey.Status, formatTime(newKey.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteVerifyOnlyOIDCKey removes an old verify_only signing key; refuses deleting an active key.
func (s *Store) DeleteVerifyOnlyOIDCKey(ctx context.Context, id string) error {
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM oidc_keys WHERE id = ?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status == "active" {
		return ErrActiveKeyProtected
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM oidc_keys WHERE id = ? AND status != 'active'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- OIDC Auth Requests ----------

func (s *Store) CreateAuthRequest(ctx context.Context, r *OIDCAuthRequest) error {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	scopes, _ := json.Marshal(nonNilSlice(r.Scopes))
	aud, _ := json.Marshal(nonNilSlice(r.Audience))
	prompt, _ := json.Marshal(nonNilSlice(r.Prompt))
	amr, _ := json.Marshal(nonNilSlice(r.AMR))
	var maxAge sql.NullInt64
	if r.MaxAge != nil {
		maxAge = sql.NullInt64{Int64: int64(*r.MaxAge), Valid: true}
	}
	var authTime sql.NullString
	if !r.AuthTime.IsZero() {
		authTime = sql.NullString{String: formatTime(r.AuthTime), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_auth_requests (
			id, client_id, redirect_uri, state, nonce, response_type, response_mode,
			scopes_json, audience_json, code_challenge, code_method, prompt_json, max_age,
			user_id, session_id, auth_time, amr_json, acr, done, consent_done, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.ClientID, r.RedirectURI, r.State, r.Nonce, r.ResponseType, r.ResponseMode,
		string(scopes), string(aud), r.CodeChallenge, r.CodeMethod, string(prompt), maxAge,
		r.UserID, r.SessionID, authTime, string(amr), r.ACR,
		boolToInt(r.Done), boolToInt(r.ConsentDone), formatTime(r.ExpiresAt), formatTime(r.CreatedAt))
	return err
}

func scanAuthRequest(row interface{ Scan(...any) error }) (*OIDCAuthRequest, error) {
	var (
		r                           OIDCAuthRequest
		scopes, aud, prompt, amr    string
		maxAge                      sql.NullInt64
		authTime                    sql.NullString
		codeHash                    sql.NullString
		done, consentDone, codeUsed int
		expAt, created              string
	)
	err := row.Scan(
		&r.ID, &r.ClientID, &r.RedirectURI, &r.State, &r.Nonce, &r.ResponseType, &r.ResponseMode,
		&scopes, &aud, &r.CodeChallenge, &r.CodeMethod, &prompt, &maxAge,
		&r.UserID, &r.SessionID, &authTime, &amr, &r.ACR, &done, &consentDone,
		&codeHash, &codeUsed, &expAt, &created,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopes), &r.Scopes)
	_ = json.Unmarshal([]byte(aud), &r.Audience)
	_ = json.Unmarshal([]byte(prompt), &r.Prompt)
	_ = json.Unmarshal([]byte(amr), &r.AMR)
	if maxAge.Valid && maxAge.Int64 >= 0 {
		v := uint(maxAge.Int64)
		r.MaxAge = &v
	}
	if authTime.Valid && authTime.String != "" {
		r.AuthTime = parseTime(authTime.String)
	}
	if codeHash.Valid {
		r.CodeHash = codeHash.String
	}
	r.Done = done != 0
	r.ConsentDone = consentDone != 0
	r.CodeUsed = codeUsed != 0
	r.ExpiresAt = parseTime(expAt)
	r.CreatedAt = parseTime(created)
	return &r, nil
}

const authReqSelectCols = `id, client_id, redirect_uri, state, nonce, response_type, response_mode, scopes_json, audience_json, code_challenge, code_method, prompt_json, max_age, user_id, session_id, auth_time, amr_json, acr, done, consent_done, code_hash, code_used, expires_at, created_at`

func (s *Store) GetAuthRequest(ctx context.Context, id string) (*OIDCAuthRequest, error) {
	r, err := scanAuthRequest(s.db.QueryRowContext(ctx,
		`SELECT `+authReqSelectCols+` FROM oidc_auth_requests WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(r.ExpiresAt) {
		return nil, ErrNotFound
	}
	return r, nil
}

func (s *Store) CompleteAuthRequest(ctx context.Context, id, userID, sessionID string, authTime time.Time, amr []string, acr string, scopes []string) error {
	amrJSON, _ := json.Marshal(nonNilSlice(amr))
	scopesJSON, _ := json.Marshal(nonNilSlice(scopes))
	res, err := s.db.ExecContext(ctx, `
		UPDATE oidc_auth_requests
		SET user_id = ?, session_id = ?, auth_time = ?, amr_json = ?, acr = ?, scopes_json = ?, done = 1, consent_done = 1
		WHERE id = ?`,
		userID, sessionID, formatTime(authTime), string(amrJSON), acr, string(scopesJSON), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SaveAuthRequestCode(ctx context.Context, id, codeHash string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE oidc_auth_requests SET code_hash = ?, code_used = 0 WHERE id = ?`, codeHash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeAuthRequestByCode atomically marks the authorization code as used and returns the auth request.
// Rejects expired or already-used authorization codes.
func (s *Store) ConsumeAuthRequestByCode(ctx context.Context, codeHash string) (*OIDCAuthRequest, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	r, err := scanAuthRequest(tx.QueryRowContext(ctx,
		`SELECT `+authReqSelectCols+` FROM oidc_auth_requests WHERE code_hash = ?`, codeHash))
	if err != nil {
		return nil, err
	}
	if r.CodeUsed || time.Now().UTC().After(r.ExpiresAt) {
		return nil, ErrNotFound
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE oidc_auth_requests SET code_used = 1 WHERE id = ? AND code_used = 0`, r.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	r.CodeUsed = true
	return r, nil
}

func (s *Store) DeleteAuthRequest(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM oidc_auth_requests WHERE id = ?`, id)
	return err
}

// ---------- OIDC Consents ----------

func (s *Store) GetValidConsent(ctx context.Context, userID, clientID string) ([]string, bool, error) {
	var scopesJSON, expAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT scopes_json, expires_at FROM oidc_consents WHERE user_id = ? AND client_id = ?`,
		userID, clientID).Scan(&scopesJSON, &expAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if time.Now().UTC().After(parseTime(expAt)) {
		return nil, false, nil
	}
	var scopes []string
	_ = json.Unmarshal([]byte(scopesJSON), &scopes)
	return scopes, true, nil
}

func (s *Store) UpsertConsent(ctx context.Context, userID, clientID string, scopes []string, expiresAt time.Time) error {
	now := formatTime(time.Now())
	scopesJSON, _ := json.Marshal(nonNilSlice(scopes))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_consents (user_id, client_id, scopes_json, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(user_id, client_id) DO UPDATE SET
			scopes_json = excluded.scopes_json,
			expires_at = excluded.expires_at,
			created_at = excluded.created_at`,
		userID, clientID, string(scopesJSON), formatTime(expiresAt), now)
	return err
}

func (s *Store) ListUserConsents(ctx context.Context, userID string) ([]*UserConsent, error) {
	now := formatTime(time.Now())
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.user_id, c.client_id, cl.client_name, cl.client_uri, cl.logo_uri,
			c.scopes_json, c.created_at, c.expires_at
		FROM oidc_consents c
		JOIN oidc_clients cl ON cl.client_id = c.client_id
		WHERE c.user_id = ? AND c.expires_at > ?
		ORDER BY c.created_at DESC`, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UserConsent
	for rows.Next() {
		var (
			item              UserConsent
			scopesJSON        string
			grantedAt, expAt  string
		)
		if err := rows.Scan(&item.UserID, &item.ClientID, &item.ClientName, &item.ClientURI, &item.LogoURI, &scopesJSON, &grantedAt, &expAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesJSON), &item.Scopes)
		if item.Scopes == nil {
			item.Scopes = []string{}
		}
		item.GrantedAt = parseTime(grantedAt)
		item.ExpiresAt = parseTime(expAt)
		out = append(out, &item)
	}
	return out, rows.Err()
}

func (s *Store) DeleteConsent(ctx context.Context, userID, clientID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM oidc_consents WHERE user_id = ? AND client_id = ?`, userID, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- OIDC Tokens ----------

func (s *Store) CreateToken(ctx context.Context, t *OIDCToken) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	scopes, _ := json.Marshal(nonNilSlice(t.Scopes))
	aud, _ := json.Marshal(nonNilSlice(t.Audience))
	amr, _ := json.Marshal(nonNilSlice(t.AMR))
	var authTime sql.NullString
	if !t.AuthTime.IsZero() {
		authTime = sql.NullString{String: formatTime(t.AuthTime), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_tokens (
			id, token_hash, kind, family_id, client_id, user_id,
			scopes_json, audience_json, amr_json, auth_time, revoked, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.TokenHash, t.Kind, t.FamilyID, t.ClientID, t.UserID,
		string(scopes), string(aud), string(amr), authTime,
		boolToInt(t.Revoked), formatTime(t.ExpiresAt), formatTime(t.CreatedAt))
	return err
}

func scanToken(row interface{ Scan(...any) error }) (*OIDCToken, error) {
	var (
		t                 OIDCToken
		scopes, aud, amr  string
		authTime          sql.NullString
		revoked           int
		expAt, createdAt  string
	)
	err := row.Scan(
		&t.ID, &t.TokenHash, &t.Kind, &t.FamilyID, &t.ClientID, &t.UserID,
		&scopes, &aud, &amr, &authTime, &revoked, &expAt, &createdAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopes), &t.Scopes)
	_ = json.Unmarshal([]byte(aud), &t.Audience)
	_ = json.Unmarshal([]byte(amr), &t.AMR)
	if authTime.Valid && authTime.String != "" {
		t.AuthTime = parseTime(authTime.String)
	}
	t.Revoked = revoked != 0
	t.ExpiresAt = parseTime(expAt)
	t.CreatedAt = parseTime(createdAt)
	return &t, nil
}

const tokenSelectCols = `id, token_hash, kind, family_id, client_id, user_id, scopes_json, audience_json, amr_json, auth_time, revoked, expires_at, created_at`

func (s *Store) GetTokenByID(ctx context.Context, id string) (*OIDCToken, error) {
	return scanToken(s.db.QueryRowContext(ctx,
		`SELECT `+tokenSelectCols+` FROM oidc_tokens WHERE id = ?`, id))
}

func (s *Store) GetTokenByHash(ctx context.Context, hash string) (*OIDCToken, error) {
	return scanToken(s.db.QueryRowContext(ctx,
		`SELECT `+tokenSelectCols+` FROM oidc_tokens WHERE token_hash = ?`, hash))
}

func (s *Store) RevokeToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE oidc_tokens SET revoked = 1 WHERE id = ?`, id)
	return err
}

func (s *Store) RevokeTokenFamily(ctx context.Context, familyID string) error {
	if familyID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE oidc_tokens SET revoked = 1 WHERE family_id = ?`, familyID)
	return err
}

func (s *Store) RevokeTokensByUser(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE oidc_tokens SET revoked = 1 WHERE user_id = ?`, userID)
	return err
}

func (s *Store) RevokeTokensByClientAndUser(ctx context.Context, clientID, userID string) error {
	if clientID == "" {
		return s.RevokeTokensByUser(ctx, userID)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE oidc_tokens SET revoked = 1 WHERE client_id = ? AND user_id = ?`, clientID, userID)
	return err
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
