package node

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestMatchRedirectRuleDomainAndURL(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/old/index.html?a=1", nil)
	rules := []model.RedirectRule{
		{MatchType: "domain", MatchValue: "www.example.com", TargetURL: "https://new.example.com/", Enabled: true},
		{MatchType: "url", MatchValue: "/old/*", TargetURL: "https://new.example.com/old", Enabled: true},
	}
	rule := matchRedirectRule(req, rules)
	if rule == nil || rule.MatchType != "domain" {
		t.Fatalf("应优先命中第一条域名规则，实际 %+v", rule)
	}
	rules[0].Enabled = false
	rule = matchRedirectRule(req, rules)
	if rule == nil || rule.MatchType != "url" {
		t.Fatalf("域名规则禁用后应命中 URL 规则，实际 %+v", rule)
	}
}

func TestRedirectLocationKeepsQuery(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/old?a=1&b=2", nil)
	rule := &model.RedirectRule{TargetURL: "https://new.example.com/new", KeepQuery: true}
	if got := redirectLocation(rule, req); got != "https://new.example.com/new?a=1&b=2" {
		t.Fatalf("保留参数跳转地址错误: %q", got)
	}
	rule.TargetURL = "https://new.example.com/new?src=cdn"
	if got := redirectLocation(rule, req); got != "https://new.example.com/new?src=cdn&a=1&b=2" {
		t.Fatalf("追加参数跳转地址错误: %q", got)
	}
	rule.TargetURL = "https://new.example.com/new#section"
	if got := redirectLocation(rule, req); got != "https://new.example.com/new?a=1&b=2#section" {
		t.Fatalf("带锚点跳转地址错误: %q", got)
	}
	rule.KeepQuery = false
	if got := redirectLocation(rule, req); got != "https://new.example.com/new#section" {
		t.Fatalf("不保留参数时不应追加查询串: %q", got)
	}
}

func TestServeHTTPRedirectBypassesOrigin(t *testing.T) {
	st := model.DefaultDomainSettings()
	h, _, originCalls, _ := newGuardedHandler(t, st)
	h.configs.store(&model.Snapshot{Version: 2, Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: "http://127.0.0.1:1", DefaultTTL: 60,
		Settings: st,
		RedirectRules: []model.RedirectRule{{
			ID: 1, DomainID: 1, MatchType: "url", MatchValue: "/old",
			TargetURL: "https://new.example.com/new", StatusCode: http.StatusMovedPermanently,
			KeepQuery: true, Enabled: true,
		}},
	}}})
	req := httptest.NewRequest(http.MethodGet, "http://static.test/old?a=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("状态码 = %d, want 301; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "https://new.example.com/new?a=1" {
		t.Fatalf("Location = %q", got)
	}
	if originCalls.Load() != 0 {
		t.Fatal("命中重定向后不应回源")
	}
}
