package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrInvitationExhausted = errors.New("invitation invalid or exhausted")

func (s *Store) CreateInvitation(ctx context.Context, inv *Invitation) error {
	now := time.Now().UTC()
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = now
	}
	if inv.MaxUses <= 0 {
		inv.MaxUses = 1
	}
	gidsJSON, _ := json.Marshal(nonNilSlice(inv.GroupIDs))
	var exp sql.NullString
	if inv.ExpiresAt != nil && !inv.ExpiresAt.IsZero() {
		exp = sql.NullString{String: formatTime(*inv.ExpiresAt), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO invitations (id, token_hash, note, email, max_uses, used_count, group_ids_json, expires_at, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inv.ID, inv.TokenHash, strings.TrimSpace(inv.Note), strings.ToLower(strings.TrimSpace(inv.Email)),
		inv.MaxUses, inv.UsedCount, string(gidsJSON), exp, inv.CreatedBy, formatTime(inv.CreatedAt))
	return err
}

func scanInvitation(row interface{ Scan(...any) error }) (*Invitation, error) {
	var (
		inv     Invitation
		gids    string
		expAt   sql.NullString
		created string
	)
	err := row.Scan(&inv.ID, &inv.TokenHash, &inv.Note, &inv.Email, &inv.MaxUses, &inv.UsedCount, &gids, &expAt, &inv.CreatedBy, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(gids), &inv.GroupIDs)
	if inv.GroupIDs == nil {
		inv.GroupIDs = []string{}
	}
	if expAt.Valid && expAt.String != "" {
		t := parseTime(expAt.String)
		inv.ExpiresAt = &t
	}
	inv.CreatedAt = parseTime(created)
	return &inv, nil
}

const invitationSelectCols = `id, token_hash, note, email, max_uses, used_count, group_ids_json, expires_at, created_by, created_at`

func (s *Store) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (*Invitation, error) {
	return scanInvitation(s.db.QueryRowContext(ctx,
		`SELECT `+invitationSelectCols+` FROM invitations WHERE token_hash = ?`, tokenHash))
}

func (s *Store) GetInvitationByID(ctx context.Context, id string) (*Invitation, error) {
	return scanInvitation(s.db.QueryRowContext(ctx,
		`SELECT `+invitationSelectCols+` FROM invitations WHERE id = ?`, id))
}

func (s *Store) ListInvitationsPaged(ctx context.Context, page, pageSize int) ([]*Invitation, int, error) {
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

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invitations`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+invitationSelectCols+` FROM invitations ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*Invitation
	for rows.Next() {
		inv, err := scanInvitation(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, inv)
	}
	return out, total, rows.Err()
}

func (s *Store) DeleteInvitation(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM invitations WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateUserWithInvitation atomically consumes one use of inviteID, creates the user,
// and enrolls them into the invitation's assigned groups.
func (s *Store) CreateUserWithInvitation(ctx context.Context, u *User, inviteID string, groupIDs []string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now = now.UTC()
	nowStr := formatTime(now)
	res, err := tx.ExecContext(ctx, `
		UPDATE invitations
		SET used_count = used_count + 1
		WHERE id = ? AND used_count < max_uses AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?)`,
		inviteID, nowStr)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrInvitationExhausted
	}

	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	if u.State == "" {
		u.State = "active"
	}
	if u.Role == "" {
		u.Role = "user"
	}
	var verified sql.NullString
	if u.EmailVerifiedAt != nil {
		verified = sql.NullString{String: formatTime(*u.EmailVerifiedAt), Valid: true}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (id, email, name, picture, password_hash, state, role, email_verified_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, strings.ToLower(strings.TrimSpace(u.Email)), u.Name, u.Picture, u.PasswordHash,
		u.State, u.Role, verified, formatTime(u.CreatedAt), formatTime(u.UpdatedAt))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrEmailExists
		}
		return err
	}

	seen := make(map[string]bool, len(groupIDs))
	for _, gid := range groupIDs {
		gid = strings.TrimSpace(gid)
		if gid == "" || seen[gid] {
			continue
		}
		seen[gid] = true
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO user_groups (user_id, group_id, created_at)
			SELECT ?, id, ? FROM groups WHERE id = ?`,
			u.ID, nowStr, gid); err != nil {
			return err
		}
	}

	return tx.Commit()
}
