package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrEmailExists = errors.New("email already exists")

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	now := time.Now().UTC()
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
	_, err := s.db.ExecContext(ctx, `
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
	return nil
}

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var (
		u        User
		verified sql.NullString
		created  string
		updated  string
	)
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.Picture, &u.PasswordHash, &u.State, &u.Role, &verified, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if u.Role == "" {
		u.Role = "user"
	}
	if verified.Valid && verified.String != "" {
		t := parseTime(verified.String)
		u.EmailVerifiedAt = &t
	}
	u.CreatedAt = parseTime(created)
	u.UpdatedAt = parseTime(updated)
	return &u, nil
}

const userSelectCols = `id, email, name, picture, password_hash, state, role, email_verified_at, created_at, updated_at`

func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userSelectCols+` FROM users WHERE email = ?`, strings.ToLower(strings.TrimSpace(email))))
}

func (s *Store) ListUsers(ctx context.Context, query string, limit int) ([]*User, error) {
	if limit <= 0 {
		limit = 100
	}
	q := strings.TrimSpace(query)
	var rows *sql.Rows
	var err error
	if q != "" {
		like := "%" + q + "%"
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+userSelectCols+` FROM users WHERE email LIKE ? OR name LIKE ? ORDER BY created_at DESC LIMIT ?`,
			like, like, limit)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+userSelectCols+` FROM users ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) ListUsersPaged(ctx context.Context, query string, page, pageSize int) ([]*User, int, error) {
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
			`SELECT COUNT(*) FROM users WHERE email LIKE ? OR name LIKE ?`,
			like, like).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+userSelectCols+` FROM users WHERE email LIKE ? OR name LIKE ? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			like, like, pageSize, offset)
	} else {
		if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+userSelectCols+` FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			pageSize, offset)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

func (s *Store) CountUsers(ctx context.Context) (total, active int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN state = 'active' THEN 1 ELSE 0 END), 0) FROM users`).
		Scan(&total, &active)
	return
}

func (s *Store) UpdateUserProfile(ctx context.Context, id, email, name, picture string) error {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET email = ?,
		    name = ?,
		    picture = ?,
		    email_verified_at = CASE WHEN lower(email) != lower(?) THEN NULL ELSE email_verified_at END,
		    updated_at = ?
		WHERE id = ?`,
		normEmail, name, picture, normEmail, formatTime(time.Now()), id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrEmailExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserPicture(ctx context.Context, id, picture string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET picture = ?, updated_at = ? WHERE id = ?`,
		picture, formatTime(time.Now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserPassword(ctx context.Context, id, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		passwordHash, formatTime(time.Now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserState(ctx context.Context, id, state string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET state = ?, updated_at = ? WHERE id = ?`,
		state, formatTime(time.Now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserRole(ctx context.Context, id, role string) error {
	if role != "user" && role != "admin" {
		return errors.New("invalid role")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`,
		role, formatTime(time.Now()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserEmailVerified(ctx context.Context, id, newEmail string) error {
	normEmail := strings.ToLower(strings.TrimSpace(newEmail))
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET email = ?, email_verified_at = ?, updated_at = ? WHERE id = ?`,
		normEmail, now, now, id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrEmailExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) MarkEmailVerified(ctx context.Context, id string) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `UPDATE users SET email_verified_at = ?, updated_at = ? WHERE id = ?`,
		now, now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetUserCredentialTypes returns the credential kinds registered for userID (for admin display).
func (s *Store) GetUserCredentialTypes(ctx context.Context, u *User) ([]string, error) {
	var creds []string
	if u.PasswordHash != "" {
		creds = append(creds, "password")
	}
	var totpCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND verified = 1`, u.ID).Scan(&totpCount); err == nil && totpCount > 0 {
		creds = append(creds, "totp")
	}
	if rcCount, err := s.CountUnusedRecoveryCodes(ctx, u.ID); err == nil && rcCount > 0 {
		creds = append(creds, "lookup_secret")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT kind FROM webauthn_credentials WHERE user_id = ?`, u.ID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind string
			if rows.Scan(&kind) == nil && kind != "" {
				creds = append(creds, kind)
			}
		}
	}
	var extCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM external_identities WHERE user_id = ?`, u.ID).Scan(&extCount); err == nil && extCount > 0 {
		creds = append(creds, "oauth")
	}
	return creds, nil
}
