package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *Store) InsertAuditLog(ctx context.Context, a *AuditLog) error {
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	if a.Status == "" {
		a.Status = "success"
	}
	if a.DetailJSON == "" {
		a.DetailJSON = "{}"
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, actor_email, target_id, target_type, action, status, ip, user_agent, detail_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.ActorID, strings.ToLower(strings.TrimSpace(a.ActorEmail)),
		a.TargetID, a.TargetType, a.Action, a.Status, a.IP, a.UserAgent, a.DetailJSON,
		formatTime(a.CreatedAt))
	return err
}

func scanAuditLog(row interface{ Scan(...any) error }) (*AuditLog, error) {
	var (
		a       AuditLog
		created string
	)
	if err := row.Scan(
		&a.ID, &a.ActorID, &a.ActorEmail, &a.TargetID, &a.TargetType,
		&a.Action, &a.Status, &a.IP, &a.UserAgent, &a.DetailJSON, &created,
	); err != nil {
		return nil, err
	}
	a.CreatedAt = parseTime(created)
	return &a, nil
}

const auditSelectCols = `id, actor_id, actor_email, target_id, target_type, action, status, ip, user_agent, detail_json, created_at`

func (s *Store) ListAuditLogsPaged(ctx context.Context, query, action, status string, page, pageSize int) ([]*AuditLog, int, error) {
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

	var (
		conds []string
		args  []any
	)
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, `(actor_email LIKE ? OR target_id LIKE ? OR action LIKE ? OR ip LIKE ? OR detail_json LIKE ?)`)
		args = append(args, like, like, like, like, like)
	}
	if act := strings.TrimSpace(action); act != "" {
		conds = append(conds, `action LIKE ?`)
		args = append(args, act+"%")
	}
	if st := strings.TrimSpace(status); st != "" {
		conds = append(conds, `status = ?`)
		args = append(args, st)
	}

	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	queryArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+auditSelectCols+` FROM audit_logs`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`,
		queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []*AuditLog
	for rows.Next() {
		a, err := scanAuditLog(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

func (s *Store) ListUserSecurityActivity(ctx context.Context, userID string, limit int) ([]*AuditLog, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+auditSelectCols+`
		FROM audit_logs
		WHERE actor_id = ? OR (target_type = 'user' AND target_id = ?)
		ORDER BY created_at DESC LIMIT ?`,
		userID, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*AuditLog
	for rows.Next() {
		a, err := scanAuditLog(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
