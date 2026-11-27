package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"ianua/internal/auth"
	icrypto "ianua/internal/crypto"
	"ianua/internal/store"
)

type apiInvitationDTO struct {
	ID         string   `json:"id"`
	Note       string   `json:"note"`
	Email      string   `json:"email"`
	MaxUses    int      `json:"max_uses"`
	UsedCount  int      `json:"used_count"`
	GroupIDs   []string `json:"group_ids"`
	GroupNames []string `json:"group_names"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	Expired    bool     `json:"expired"`
	Exhausted  bool     `json:"exhausted"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  string   `json:"created_at"`
}

func toAPIInvitationDTO(inv *store.Invitation, groupNameMap map[string]string, now time.Time) apiInvitationDTO {
	gids := inv.GroupIDs
	if gids == nil {
		gids = []string{}
	}
	gnames := make([]string, 0, len(gids))
	for _, gid := range gids {
		if name, ok := groupNameMap[gid]; ok {
			gnames = append(gnames, name)
		}
	}
	var expStr string
	expired := false
	if inv.ExpiresAt != nil && !inv.ExpiresAt.IsZero() {
		expStr = inv.ExpiresAt.Format(time.RFC3339)
		expired = now.After(*inv.ExpiresAt)
	}
	return apiInvitationDTO{
		ID:         inv.ID,
		Note:       inv.Note,
		Email:      inv.Email,
		MaxUses:    inv.MaxUses,
		UsedCount:  inv.UsedCount,
		GroupIDs:   gids,
		GroupNames: gnames,
		ExpiresAt:  expStr,
		Expired:    expired,
		Exhausted:  inv.UsedCount >= inv.MaxUses,
		CreatedBy:  inv.CreatedBy,
		CreatedAt:  inv.CreatedAt.Format(time.RFC3339),
	}
}

func (s *Server) handleAPIAdminInvitationsList(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	ctx := r.Context()
	_, page, pageSize := parsePagination(r)
	list, total, err := s.Store.ListInvitationsPaged(ctx, page, pageSize)
	if err != nil {
		s.writeDomainError(w, err)
		return
	}
	groups, _ := s.Store.ListGroups(ctx)
	groupNameMap := make(map[string]string, len(groups))
	allGroups := make([]apiGroupDTO, 0, len(groups))
	for _, g := range groups {
		groupNameMap[g.ID] = g.Name
		allGroups = append(allGroups, toAPIGroupDTO(g))
	}

	now := time.Now().UTC()
	items := make([]apiInvitationDTO, 0, len(list))
	for _, inv := range list {
		items = append(items, toAPIInvitationDTO(inv, groupNameMap, now))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"total":      total,
		"page":       page,
		"page_size":  pageSize,
		"all_groups": allGroups,
	})
}

func (s *Server) handleAPIAdminInvitationsCreate(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	var body struct {
		Note           string   `json:"note"`
		Email          string   `json:"email"`
		MaxUses        int      `json:"max_uses"`
		GroupIDs       []string `json:"group_ids"`
		ExpiresInHours int      `json:"expires_in_hours"`
	}
	if !s.decodeJSONBody(w, r, 16<<10, &body) {
		return
	}
	ctx := r.Context()

	var normEmail string
	if strings.TrimSpace(body.Email) != "" {
		var err error
		normEmail, err = auth.ValidateEmail(body.Email)
		if err != nil {
			s.writeDomainError(w, err)
			return
		}
	}
	note := strings.TrimSpace(body.Note)
	if utf8.RuneCountInString(note) > 120 {
		note = string([]rune(note)[:120])
	}
	maxUses := body.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	if maxUses > 10000 {
		maxUses = 10000
	}

	var expPtr *time.Time
	now := time.Now().UTC()
	if body.ExpiresInHours > 0 {
		if body.ExpiresInHours > 8760 {
			body.ExpiresInHours = 8760
		}
		t := now.Add(time.Duration(body.ExpiresInHours) * time.Hour)
		expPtr = &t
	}

	groups, _ := s.Store.ListGroups(ctx)
	groupNameMap := make(map[string]string, len(groups))
	for _, g := range groups {
		groupNameMap[g.ID] = g.Name
	}
	validGIDs := make([]string, 0, len(body.GroupIDs))
	seen := make(map[string]bool, len(body.GroupIDs))
	for _, gid := range body.GroupIDs {
		gid = strings.TrimSpace(gid)
		if gid == "" || seen[gid] {
			continue
		}
		if _, ok := groupNameMap[gid]; ok {
			seen[gid] = true
			validGIDs = append(validGIDs, gid)
		}
	}

	rawTok, err := icrypto.RandomBase64URL(24)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "internal_error", "生成邀请令牌失败。")
		return
	}

	inv := &store.Invitation{
		ID:        uuid.NewString(),
		TokenHash: icrypto.SHA256Hex(rawTok),
		Note:      note,
		Email:     normEmail,
		MaxUses:   maxUses,
		GroupIDs:  validGIDs,
		ExpiresAt: expPtr,
		CreatedBy: user.Email,
		CreatedAt: now,
	}
	if err := s.Store.CreateInvitation(ctx, inv); err != nil {
		s.writeDomainError(w, err)
		return
	}

	inviteURL := s.Cfg.UIURL("/registration?invite=" + url.QueryEscape(rawTok))
	s.audit(r, user, "admin.invitation.create", "success", "invitation", inv.ID, map[string]any{"max_uses": inv.MaxUses, "email": inv.Email})
	s.writeJSON(w, http.StatusCreated, map[string]any{
		"invitation": toAPIInvitationDTO(inv, groupNameMap, now),
		"token":      rawTok,
		"invite_url": inviteURL,
	})
}

func (s *Server) handleAPIAdminInvitationDelete(w http.ResponseWriter, r *http.Request, _ *store.Session, actor *store.User) {
	id := r.PathValue("id")
	if err := s.Store.DeleteInvitation(r.Context(), id); err != nil {
		s.writeDomainError(w, err)
		return
	}
	s.audit(r, actor, "admin.invitation.delete", "success", "invitation", id, nil)
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
