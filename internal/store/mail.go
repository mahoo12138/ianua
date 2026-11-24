package store

import (
	"context"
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
