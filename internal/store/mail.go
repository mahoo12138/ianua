package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

func (s *Store) InsertMailLog(ctx context.Context, m *MailLog) error {
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mail_logs (id, recipient, template_type, subject, status, error_msg, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.Recipient, m.TemplateType, m.Subject, m.Status, m.ErrorMsg, formatTime(m.CreatedAt))
	return err
}

func (s *Store) ListMailLogs(ctx context.Context, limit int) ([]*MailLog, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, recipient, template_type, subject, status, error_msg, created_at
		FROM mail_logs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*MailLog
	for rows.Next() {
		var m MailLog
		var created string
		if err := rows.Scan(&m.ID, &m.Recipient, &m.TemplateType, &m.Subject, &m.Status, &m.ErrorMsg, &created); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTime(created)
		out = append(out, &m)
	}
	return out, rows.Err()
}

func (s *Store) CountMailLogs(ctx context.Context) (total, failed int, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) FROM mail_logs`).
		Scan(&total, &failed)
	return
}

func (s *Store) ListMailLogsPaged(ctx context.Context, query, status string, page, pageSize int) ([]*MailLog, int, error) {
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

	var conds []string
	var args []any
	if status == "sent" || status == "failed" {
		conds = append(conds, `status = ?`)
		args = append(args, status)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, `(recipient LIKE ? OR subject LIKE ?)`)
		args = append(args, like, like)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mail_logs`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	listArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, recipient, template_type, subject, status, error_msg, created_at
		FROM mail_logs`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*MailLog
	for rows.Next() {
		var m MailLog
		var created string
		if err := rows.Scan(&m.ID, &m.Recipient, &m.TemplateType, &m.Subject, &m.Status, &m.ErrorMsg, &created); err != nil {
			return nil, 0, err
		}
		m.CreatedAt = parseTime(created)
		out = append(out, &m)
	}
	return out, total, rows.Err()
}

var _ sql.Scanner // ensure database/sql remains used if needed
