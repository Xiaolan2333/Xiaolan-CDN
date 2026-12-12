package master

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// validRedirectHostname 校验用于域名匹配的主机名格式。
func validRedirectHostname(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, ch := range label {
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// redirectHostAllowed 判断域名匹配值是否在站点范围内。
// 单域名站点必须完全等于站点域名；通配符站点允许其匹配范围内的具体子域名。
type redirectRuleInput struct {
	MatchType  string `json:"match_type"`
	MatchValue string `json:"match_value"`
	TargetURL  string `json:"target_url"`
	StatusCode int    `json:"status_code"`
	KeepQuery  *bool  `json:"keep_query"`
}

func redirectRuleFromInput(in redirectRuleInput) model.RedirectRule {
	rule := model.RedirectRule{
		MatchType: in.MatchType, MatchValue: in.MatchValue, TargetURL: in.TargetURL,
		StatusCode: in.StatusCode, KeepQuery: true,
	}
	if in.KeepQuery != nil {
		rule.KeepQuery = *in.KeepQuery
	}
	return rule
}

func redirectHostAllowed(siteName, matchValue string) bool {
	site := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(siteName), "."))
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(matchValue), "."))
	if site == "" || host == "" {
		return false
	}
	if strings.HasPrefix(site, "*.") {
		suffix := site[1:] // ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	return host == site
}

// validateRedirectRuleInput 校验并归一化重定向规则。
func validateRedirectRuleInput(siteName string, rule *model.RedirectRule) error {
	rule.MatchType = strings.ToLower(strings.TrimSpace(rule.MatchType))
	if rule.MatchType == "" {
		rule.MatchType = "domain"
	}
	rule.MatchValue = strings.TrimSpace(rule.MatchValue)
	if rule.MatchValue == "" {
		return errors.New("匹配内容不能为空")
	}
	switch rule.MatchType {
	case "domain":
		host := strings.ToLower(strings.TrimSuffix(rule.MatchValue, "."))
		if strings.Contains(host, "://") || strings.ContainsAny(host, "/ \t\r\n") {
			return errors.New("域名匹配只能填写主机名，不能带协议或路径")
		}
		if !validRedirectHostname(host) {
			return errors.New("域名匹配格式无效")
		}
		if !redirectHostAllowed(siteName, host) {
			site := strings.TrimSuffix(strings.TrimSpace(siteName), ".")
			if strings.HasPrefix(site, "*.") {
				return fmt.Errorf("域名匹配必须属于站点 %s 的范围，例如 sub.%s", site, strings.TrimPrefix(site, "*."))
			}
			return fmt.Errorf("单域名站点只能匹配站点域名 %s", site)
		}
		rule.MatchValue = host
	case "url":
		value := rule.MatchValue
		if strings.Contains(value, "://") {
			u, err := url.Parse(value)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return errors.New("URL 匹配格式无效")
			}
			value = u.Path
			if value == "" {
				value = "/"
			}
		}
		if !strings.HasPrefix(value, "/") {
			return errors.New("URL 匹配必须以 / 开头，或填写完整的 http(s) URL")
		}
		if _, err := path.Match(value, "/"); err != nil {
			return errors.New("URL 匹配中的通配符格式无效")
		}
		rule.MatchValue = value
	default:
		return errors.New("匹配类型只能是域名或 URL")
	}
	rule.TargetURL = strings.TrimSpace(rule.TargetURL)
	if rule.TargetURL == "" {
		return errors.New("跳转目标地址不能为空")
	}
	if strings.ContainsAny(rule.TargetURL, "\r\n\t") {
		return errors.New("跳转目标地址包含非法字符")
	}
	target, err := url.Parse(rule.TargetURL)
	if err != nil {
		return errors.New("跳转目标地址格式无效")
	}
	if target.Scheme != "" && !strings.EqualFold(target.Scheme, "http") && !strings.EqualFold(target.Scheme, "https") {
		return errors.New("跳转目标只支持 http(s) URL 或以 / 开头的相对路径")
	}
	if target.Scheme == "" && !strings.HasPrefix(rule.TargetURL, "/") {
		return errors.New("跳转目标只支持 http(s) URL 或以 / 开头的相对路径")
	}
	if rule.StatusCode != http.StatusMovedPermanently && rule.StatusCode != http.StatusFound {
		rule.StatusCode = http.StatusFound
	}
	return nil
}

func (s *Server) listRedirectRules(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	rules, err := s.store.ListRedirectRules(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"redirects": rules})
}

func (s *Server) createRedirectRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	domain, err := s.store.GetDomain(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var in redirectRuleInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rule := redirectRuleFromInput(in)
	if err := validateRedirectRuleInput(domain.Name, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rule.DomainID = id
	rule.Enabled = true
	if err := s.store.CreateRedirectRule(r.Context(), &rule); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) deleteRedirectRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domainID, err := s.store.GetRedirectRuleDomainID(r.Context(), id)
	if err != nil || !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	if err := s.store.DeleteRedirectRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
