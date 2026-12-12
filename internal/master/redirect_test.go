package master

import (
	"net/http"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestValidateRedirectRuleDomainScope(t *testing.T) {
	cases := []struct {
		name      string
		site      string
		matchType string
		value     string
		wantOK    bool
	}{
		{"单域名精确匹配", "example.com", "domain", "example.com", true},
		{"单域名拒绝其它子域名", "example.com", "domain", "www.example.com", false},
		{"通配符站点允许一级子域名", "*.example.com", "domain", "www.example.com", true},
		{"通配符站点允许多级子域名", "*.example.com", "domain", "a.b.example.com", true},
		{"通配符站点不包含根域名", "*.example.com", "domain", "example.com", false},
		{"通配符站点拒绝相似域名", "*.example.com", "domain", "evil-example.com", false},
		{"通配符站点拒绝前导点", "*.example.com", "domain", ".example.com", false},
		{"URL 路径允许", "example.com", "url", "/old/*", true},
		{"URL 必须是路径或完整 URL", "example.com", "url", "old", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule := model.RedirectRule{
				MatchType: tc.matchType, MatchValue: tc.value,
				TargetURL: "https://new.example.com/", StatusCode: http.StatusFound,
			}
			err := validateRedirectRuleInput(tc.site, &rule)
			if tc.wantOK && err != nil {
				t.Fatalf("应通过校验，实际错误: %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatal("应被拒绝，实际通过校验")
			}
		})
	}
}

func TestValidateRedirectRuleTargetAndStatus(t *testing.T) {
	rule := model.RedirectRule{
		MatchType: "domain", MatchValue: "example.com",
		TargetURL: "https://new.example.com/a", StatusCode: 200,
	}
	if err := validateRedirectRuleInput("example.com", &rule); err != nil {
		t.Fatal(err)
	}
	if rule.StatusCode != http.StatusFound {
		t.Fatalf("非法状态码应回落 302，实际 %d", rule.StatusCode)
	}
	rule.TargetURL = "javascript:alert(1)"
	if err := validateRedirectRuleInput("example.com", &rule); err == nil {
		t.Fatal("非 http(s) 跳转目标应被拒绝")
	}
}

func TestRedirectRuleKeepQueryDefaultsEnabled(t *testing.T) {
	rule := redirectRuleFromInput(redirectRuleInput{MatchType: "url", MatchValue: "/old", TargetURL: "https://new.example/"})
	if !rule.KeepQuery {
		t.Fatal("keep_query should default to true")
	}
	off := false
	rule = redirectRuleFromInput(redirectRuleInput{KeepQuery: &off})
	if rule.KeepQuery {
		t.Fatal("explicit keep_query=false should be respected")
	}
}
