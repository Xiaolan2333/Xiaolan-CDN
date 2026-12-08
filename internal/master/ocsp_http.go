package master

import (
	"net/http"
	"strings"
)

// getOCSPStatus 返回证书 OCSP 装订的当前状态，便于排查 CA 不可达等问题。
func (s *Server) getOCSPStatus(w http.ResponseWriter, r *http.Request) {
	domainName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domainName == "" {
		writeErr(w, http.StatusBadRequest, "domain 必填")
		return
	}
	ok, expiresAt, errMsg := s.ocsp.status(domainName)
	out := map[string]any{"domain": domainName, "stapled": ok}
	if !expiresAt.IsZero() {
		out["expires_at"] = expiresAt
	}
	if errMsg != "" {
		out["error"] = errMsg
	}
	writeJSON(w, http.StatusOK, out)
}
