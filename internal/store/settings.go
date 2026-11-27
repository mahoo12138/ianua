package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	SettingOwnerID                  = "owner_id"
	SettingOwnerClaimMode           = "owner_claim_mode"
	SettingOwnerClaimedAt           = "owner_claimed_at"
	SettingDefaultTheme             = "default_theme"
	SettingRegistrationEnabled      = "registration_enabled"
	SettingEmailVerificationEnabled = "email_verification_enabled"
	SettingBrandSiteName            = "brand_site_name"
	SettingBrandLogoURL             = "brand_logo_url"
	SettingBrandPrimaryColor        = "brand_primary_color"
	SettingBrandFooterText          = "brand_footer_text"
	SettingSessionIdleHours         = "session_idle_hours"
	SettingSessionMaxHours          = "session_max_hours"
	SettingEmailLoginEnabled        = "email_login_enabled"
	SettingCfgSMTPURIEnc            = "cfg_smtp_uri_enc"
	SettingCfgSMTPFrom              = "cfg_smtp_from"
	SettingCfgS3Endpoint            = "cfg_s3_endpoint"
	SettingCfgS3Bucket              = "cfg_s3_bucket"
	SettingCfgS3Region              = "cfg_s3_region"
	SettingCfgS3AccessKey           = "cfg_s3_access_key"
	SettingCfgS3SecretKeyEnc        = "cfg_s3_secret_key_enc"
	SettingCfgS3PublicURL           = "cfg_s3_public_url"
	SettingCfgGatechaAPIKeyEnc      = "cfg_gatecha_api_key_enc"
	SettingCfgGatechaPublicURL      = "cfg_gatecha_public_url"
	SettingCfgGatechaInternalURL    = "cfg_gatecha_internal_url"
)

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM site_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now)
	return err
}

func (s *Store) DeleteSettings(ctx context.Context, keys ...string) error {
	for _, k := range keys {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM site_settings WHERE key = ?`, k); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetAllSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM site_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// ClaimOwnerIfUnset atomically sets owner_id only if it is currently empty/unset.
// Returns true if this call claimed ownership.
func (s *Store) ClaimOwnerIfUnset(ctx context.Context, userID, mode string) (bool, error) {
	if userID == "" {
		return false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var current string
	err = tx.QueryRowContext(ctx, `SELECT value FROM site_settings WHERE key = ?`, SettingOwnerID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if current != "" {
		return false, nil
	}

	now := formatTime(time.Now())
	for _, kv := range [][2]string{
		{SettingOwnerID, userID},
		{SettingOwnerClaimMode, mode},
		{SettingOwnerClaimedAt, now},
	} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			kv[0], kv[1], now); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SetOwner unconditionally sets owner_id, claim mode, and claimed_at (for admin transfer or clearing).
func (s *Store) SetOwner(ctx context.Context, userID, mode string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := formatTime(time.Now())
	claimedAt := now
	if userID == "" {
		claimedAt = ""
		mode = ""
	}
	for _, kv := range [][2]string{
		{SettingOwnerID, userID},
		{SettingOwnerClaimMode, mode},
		{SettingOwnerClaimedAt, claimedAt},
	} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			kv[0], kv[1], now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
