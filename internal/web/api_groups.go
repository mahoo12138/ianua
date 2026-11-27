package web

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"ianua/internal/store"
)

type apiGroupDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MemberCount int    `json:"member_count"`
	ClientCount int    `json:"client_count"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

func toAPIGroupDTO(g *store.Group) apiGroupDTO {
	return apiGroupDTO{
		ID:          g.ID,
		Name:        g.Name,
		Description: g.Description,
		MemberCount: g.MemberCount,
		ClientCount: g.ClientCount,
		CreatedAt:   g.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   g.UpdatedAt.Format(time.RFC3339),
	}
}

func validateGroupInput(rawName, rawDesc string) (string, string, string) {
	name := strings.TrimSpace(rawName)
	nLen := utf8.RuneCountInString(name)
	if nLen == 0 || nLen > 64 || strings.ContainsAny(name, "\r\n\t") {
		return "", "", "分组名称长度需在 1 到 64 个字符之间。"
	}
	desc := strings.TrimSpace(rawDesc)
	if utf8.RuneCountInString(desc) > 200 {
		desc = string([]rune(desc)[:200])
	}
	return name, desc, ""
}

func (s *Server) handleAPIAdminGroupsList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	list, err := s.Store.ListGroups(r.Context())
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	items := make([]apiGroupDTO, 0, len(list))
	for _, g := range list {
		items = append(items, toAPIGroupDTO(g))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAPIAdminGroupsCreate(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	name, desc, errMsg := validateGroupInput(body.Name, body.Description)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", errMsg)
		return
	}
	g := &store.Group{
		ID:          uuid.NewString(),
		Name:        name,
		Description: desc,
	}
	if err := s.Store.CreateGroup(r.Context(), g); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.group.create", "success", "group", g.ID, map[string]any{"name": g.Name})
	s.writeJSON(w, http.StatusCreated, map[string]any{"group": toAPIGroupDTO(g)})
}

func (s *Server) handleAPIAdminGroupPatch(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := r.PathValue("id")
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !s.decodeJSONBody(w, r, 8<<10, &body) {
		return
	}
	name, desc, errMsg := validateGroupInput(body.Name, body.Description)
	if errMsg != "" {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request", errMsg)
		return
	}
	ctx := r.Context()
	if err := s.Store.UpdateGroup(ctx, id, name, desc); err != nil {
		s.writeDomainError(w, err)
		return
	}
	g, err := s.Store.GetGroup(ctx, id)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.group.update", "success", "group", g.ID, map[string]any{"name": g.Name})
	s.writeJSON(w, http.StatusOK, map[string]any{"group": toAPIGroupDTO(g)})
}

func (s *Server) handleAPIAdminGroupDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if err := s.Store.DeleteGroup(r.Context(), id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.group.delete", "success", "group", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
