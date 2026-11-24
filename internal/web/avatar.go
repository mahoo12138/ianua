package web

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	is3 "ianua/internal/s3"
)

func (s *Server) localAvatarRoot() string {
	return filepath.Join(filepath.Dir(s.Cfg.DBPath), "avatars")
}

// saveAvatar stores the avatar in S3 when configured, or locally under <DB dir>/avatars/.
func (s *Server) saveAvatar(userID string, data []byte, ctype, ext string) (string, error) {
	key := is3.AvatarObjectKey(userID, data, ext)
	if s.S3.Enabled() {
		if err := s.S3.Put(key, data, ctype); err != nil {
			return "", err
		}
		return s.S3.AvatarPublicURL(key), nil
	}

	rel := strings.TrimPrefix(key, "avatars/")
	dst := filepath.Join(s.localAvatarRoot(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return "", err
	}
	return s.Cfg.UIURL("/" + key), nil
}

// removeOldAvatar deletes an obsolete S3 or local avatar belonging to ownerID.
func (s *Server) removeOldAvatar(ownerID, oldURL, newURL string) {
	if oldURL == "" || oldURL == newURL {
		return
	}
	if s.S3.Enabled() {
		s.S3.RemoveOldAvatar(ownerID, oldURL, newURL)
		return
	}
	prefix := s.Cfg.UIURL("/avatars/" + ownerID + "/")
	if !strings.HasPrefix(oldURL, prefix) {
		return
	}
	name := strings.TrimPrefix(oldURL, prefix)
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return
	}
	p := filepath.Join(s.localAvatarRoot(), ownerID, name)
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		log.Printf("local avatar cleanup %s: %v", p, err)
	}
}

func (s *Server) handleServeAvatar(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("userID")
	file := r.PathValue("file")
	if !isSafePathSeg(userID) || !isSafePathSeg(file) {
		http.NotFound(w, r)
		return
	}
	p := filepath.Join(s.localAvatarRoot(), userID, file)
	if _, err := os.Stat(p); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, p)
}

func isSafePathSeg(seg string) bool {
	return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, `/\`)
}
