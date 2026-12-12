package master

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	st, err := s.store.GetSettings(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	if _, err := s.store.GetDomain(r.Context(), id); errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return
	}
	st, err := s.store.GetSettings(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var raw map[string]json.RawMessage
	if err := decodeJSON(w, r, &raw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 以现有设置为基准叠加请求字段，未提交的字段保持不变。
	// 未知字段直接报错，避免客户端拼错字段名时被静默丢弃、配置看似保存成功。
	if err := mergeDomainSettingsJSON(&st, raw); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if st.ResponseHeaders == nil {
		st.ResponseHeaders = map[string]string{}
	}
	if st.RequestHeaders == nil {
		st.RequestHeaders = map[string]string{}
	}
	if err := s.store.SaveSettings(r.Context(), id, st); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// mergeDomainSettingsJSON 把部分 JSON 字段合并到已有设置中。
// 使用 DisallowUnknownFields 明确拒绝未知字段，而不是静默忽略。
func mergeDomainSettingsJSON(st *model.DomainSettings, raw map[string]json.RawMessage) error {
	body, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(st)
}

func (s *Server) ListCdnRules(w http.ResponseWriter, r *http.Request) {
	var domainID int64
	if raw := r.URL.Query().Get("domain_id"); raw != "" {
		var err error
		domainID, err = parseQueryInt64(raw)
		if err != nil || domainID <= 0 {
			writeErr(w, http.StatusBadRequest, "无效的 domain_id")
			return
		}
	}
	if domainID > 0 && !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	rules, err := s.store.ListCdnRules(r.Context(), domainID, r.URL.Query().Get("category"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if domainID == 0 {
		u := mustUser(r)
		// 同 listRules：普通用户即使没有任何域名也必须过滤，不能因 allowed 为 nil 而放行全部。
		allowed, err := s.ownedDomainIDs(r.Context(), u)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !u.IsAdmin() {
			set := make(map[int64]bool, len(allowed))
			for _, id := range allowed {
				set[id] = true
			}
			filtered := make([]model.CdnRule, 0, len(rules))
			for _, rule := range rules {
				if set[rule.DomainID] {
					filtered = append(filtered, rule)
				}
			}
			rules = filtered
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) CreateCdnRule(w http.ResponseWriter, r *http.Request) {
	var rule model.CdnRule
	if err := decodeJSON(w, r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if rule.DomainID <= 0 {
		writeErr(w, http.StatusBadRequest, "domain_id 必填")
		return
	}
	if !s.canAccessDomain(r, rule.DomainID) {
		forbidden(w)
		return
	}
	if !s.checkQuota(w, r, "rule") {
		return
	}
	if rule.Category != "security" {
		rule.Category = "rewrite"
	}
	if rule.Conditions == nil {
		rule.Conditions = []model.Condition{}
	}
	if rule.Actions == nil {
		rule.Actions = []model.Action{}
	}
	rule.Enabled = true
	if err := s.store.CreateCdnRule(r.Context(), &rule); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) DeleteCdnRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domainID, err := s.store.GetCdnRuleDomainID(r.Context(), id)
	if err != nil || !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	if err := s.store.DeleteCdnRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) pushLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Logs []model.AccessLogEntry `json:"logs"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for i := range req.Logs {
		if req.Logs[i].NodeID == "" {
			req.Logs[i].NodeID = id
		}
	}
	if err := s.store.InsertLogs(r.Context(), req.Logs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": len(req.Logs)})
}

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domainFilter := q.Get("domain")
	search := strings.TrimSpace(q.Get("search"))
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	if size == 0 {
		size, _ = strconv.Atoi(q.Get("page_size"))
	}
	page, size = NormalizeLogPage(page, size)

	allowed, err := s.ownedDomainNames(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := mustUser(r)
	if !u.IsAdmin() && domainFilter != "" && !allowed[domainFilter] {
		forbidden(w)
		return
	}
	query := LogQuery{Domain: domainFilter, Search: search, Page: page, Size: size}
	if !u.IsAdmin() {
		// 普通用户只能在归属站点范围内分页，否则总数与页数都会算错。
		names := make([]string, 0, len(allowed))
		for name := range allowed {
			names = append(names, name)
		}
		query.Allowed = names
	}
	total, err := s.store.CountLogs(r.Context(), query)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 过滤后总数为 0 时，把越界页码拉回第 1 页，避免前端停在空白页。
	pages := int((total + int64(size) - 1) / int64(size))
	if pages == 0 {
		pages = 1
	}
	if query.Page > pages {
		query.Page = pages
	}
	logs, err := s.store.ListLogs(r.Context(), query)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": logs, "total": total, "page": query.Page, "size": size, "pages": pages,
	})
}

func parseQueryInt64(raw string) (int64, error) {
	return strconv.ParseInt(raw, 10, 64)
}
