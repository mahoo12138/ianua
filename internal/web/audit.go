package web

import (
	"encoding/json"
	"net/http"
	"time"

	"ianua/internal/store"
)

type apiAuditLogDTO struct {
	ID         string `json:"id"`
	ActorID    string `json:"actor_id"`
	ActorEmail string `json:"actor_email"`
	TargetID   string `json:"target_id"`
	TargetType string `json:"target_type"`
	Action     string `json:"action"`
	Status     string `json:"status"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	DetailJSON string `json:"detail_json"`
	CreatedAt  string `json:"created_at"`
}

func toAPIAuditDTO(a *store.AuditLog) apiAuditLogDTO {
	return apiAuditLogDTO{
		ID:         a.ID,
		ActorID:    a.ActorID,
		ActorEmail: a.ActorEmail,
		TargetID:   a.TargetID,
		TargetType: a.TargetType,
		Action:     a.Action,
		Status:     a.Status,
		IP:         a.IP,
		UserAgent:  a.UserAgent,
		DetailJSON: a.DetailJSON,
		CreatedAt:  a.CreatedAt.Format(time.RFC3339),
	}
}

func (s *Server) audit(r *http.Request, actor *store.User, action, status, targetType, targetID string, detail map[string]any) {
	if s == nil || s.Store == nil || r == nil {
		return
	}
	if status == "" {
		status = "success"
	}
	detailStr := "{}"
	if len(detail) > 0 {
		if b, err := json.Marshal(detail); err == nil {
			detailStr = string(b)
		}
	}
	var actorID, actorEmail string
	if actor != nil {
		actorID = actor.ID
		actorEmail = actor.Email
	} else if emailVal, ok := detail["email"].(string); ok {
		actorEmail = emailVal
	}
	_ = s.Store.InsertAuditLog(r.Context(), &store.AuditLog{
		ActorID:    actorID,
		ActorEmail: actorEmail,
		TargetType: targetType,
		TargetID:   targetID,
		Action:     action,
		Status:     status,
		IP:         s.clientIP(r),
		UserAgent:  r.UserAgent(),
		DetailJSON: detailStr,
	})
}

func (s *Server) handleAPIAdminAuditList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	q, page, pageSize := parsePagination(r)
	action := r.URL.Query().Get("action")
	status := r.URL.Query().Get("status")
	list, total, err := s.Store.ListAuditLogsPaged(r.Context(), q, action, status, page, pageSize)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiAuditLogDTO, 0, len(list))
	for _, a := range list {
		items = append(items, toAPIAuditDTO(a))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleAPIMeActivity(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	list, err := s.Store.ListUserSecurityActivity(r.Context(), user.ID, 30)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiAuditLogDTO, 0, len(list))
	for _, a := range list {
		items = append(items, toAPIAuditDTO(a))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}
