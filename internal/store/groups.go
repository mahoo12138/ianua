package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrGroupExists = errors.New("group already exists")

func (s *Store) CreateGroup(ctx context.Context, g *Group) error {
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = now
	}
	name := strings.TrimSpace(g.Name)
	desc := strings.TrimSpace(g.Description)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO groups (id, name, description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`,
		g.ID, name, desc, formatTime(g.CreatedAt), formatTime(g.UpdatedAt))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrGroupExists
		}
		return err
	}
	g.Name = name
	g.Description = desc
	return nil
}

func (s *Store) GetGroup(ctx context.Context, id string) (*Group, error) {
	var (
		g       Group
		created string
		updated string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT g.id, g.name, g.description,
			(SELECT COUNT(*) FROM user_groups ug WHERE ug.group_id = g.id),
			(SELECT COUNT(*) FROM client_allowed_groups cag WHERE cag.group_id = g.id),
			g.created_at, g.updated_at
		FROM groups g WHERE g.id = ?`, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.MemberCount, &g.ClientCount, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	g.CreatedAt = parseTime(created)
	g.UpdatedAt = parseTime(updated)
	return &g, nil
}

func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.name, g.description,
			(SELECT COUNT(*) FROM user_groups ug WHERE ug.group_id = g.id),
			(SELECT COUNT(*) FROM client_allowed_groups cag WHERE cag.group_id = g.id),
			g.created_at, g.updated_at
		FROM groups g
		ORDER BY g.name COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		var (
			g       Group
			created string
			updated string
		)
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.MemberCount, &g.ClientCount, &created, &updated); err != nil {
			return nil, err
		}
		g.CreatedAt = parseTime(created)
		g.UpdatedAt = parseTime(updated)
		out = append(out, &g)
	}
	return out, rows.Err()
}

func (s *Store) UpdateGroup(ctx context.Context, id, name, description string) error {
	now := formatTime(time.Now())
	res, err := s.db.ExecContext(ctx, `
		UPDATE groups SET name = ?, description = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(name), strings.TrimSpace(description), now, id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrGroupExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListUserGroups(ctx context.Context, userID string) ([]*Group, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.id, g.name, g.description, g.created_at, g.updated_at
		FROM groups g
		JOIN user_groups ug ON ug.group_id = g.id
		WHERE ug.user_id = ?
		ORDER BY g.name COLLATE NOCASE ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		var (
			g       Group
			created string
			updated string
		)
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &created, &updated); err != nil {
			return nil, err
		}
		g.CreatedAt = parseTime(created)
		g.UpdatedAt = parseTime(updated)
		out = append(out, &g)
	}
	return out, rows.Err()
}

func (s *Store) ListUserGroupNames(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT g.name
		FROM groups g
		JOIN user_groups ug ON ug.group_id = g.id
		WHERE ug.user_id = ?
		ORDER BY g.name COLLATE NOCASE ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *Store) SetUserGroups(ctx context.Context, userID string, groupIDs []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := formatTime(time.Now())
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
			userID, now, gid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListClientAllowedGroupIDs(ctx context.Context, clientID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cag.group_id
		FROM client_allowed_groups cag
		JOIN groups g ON g.id = cag.group_id
		WHERE cag.client_id = ?
		ORDER BY g.name COLLATE NOCASE ASC`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var gid string
		if err := rows.Scan(&gid); err != nil {
			return nil, err
		}
		out = append(out, gid)
	}
	return out, rows.Err()
}

func (s *Store) SetClientAllowedGroups(ctx context.Context, clientID string, groupIDs []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM client_allowed_groups WHERE client_id = ?`, clientID); err != nil {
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
			INSERT OR IGNORE INTO client_allowed_groups (client_id, group_id)
			SELECT ?, id FROM groups WHERE id = ?`,
			clientID, gid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UserAllowedForClient checks whether userID is permitted to access clientID under access_policy.
func (s *Store) UserAllowedForClient(ctx context.Context, userID, clientID string) (bool, error) {
	var policy string
	err := s.db.QueryRowContext(ctx, `SELECT access_policy FROM oidc_clients WHERE client_id = ?`, clientID).Scan(&policy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if policy != "groups" {
		return true, nil
	}
	if userID == "" {
		return false, nil
	}
	var allowed int
	err = s.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM client_allowed_groups cag
			JOIN user_groups ug ON ug.group_id = cag.group_id
			WHERE cag.client_id = ? AND ug.user_id = ?
		)`, clientID, userID).Scan(&allowed)
	if err != nil {
		return false, err
	}
	return allowed == 1, nil
}
