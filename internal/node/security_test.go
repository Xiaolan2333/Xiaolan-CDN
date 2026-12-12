package node

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestHSTSHeader(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.HSTS = true
	st.HSTSMaxAgeDays = 30

	if got := hstsHeader(st, false); got != "" {
		t.Fatalf("非 HTTPS 不应返回 HSTS: %q", got)
	}
	if got := hstsHeader(st, true); got != "max-age=2592000" {
		t.Fatalf("30 天应换算为 2592000 秒，实际 %q", got)
	}
	st.HSTS = false
	if got := hstsHeader(st, true); got != "" {
		t.Fatalf("关闭 HSTS 后不应返回头，实际 %q", got)
	}
	// 未设置天数时按默认 365 天。
	st.HSTS = true
	st.HSTSMaxAgeDays = 0
	if got := hstsHeader(st, true); got != "max-age=31536000" {
		t.Fatalf("默认应为 365 天，实际 %q", got)
	}
}

func TestForceHTTPSStatus(t *testing.T) {
	cases := []struct {
		status int
		want   int
	}{
		{301, http.StatusMovedPermanently},
		{302, http.StatusFound},
		{0, http.StatusMovedPermanently},   // 无效值回退 301
		{307, http.StatusMovedPermanently}, // 只允许 301/302
	}
	for _, c := range cases {
		st := model.DefaultDomainSettings()
		st.ForceHTTPS = true
		st.ForceHTTPSStatus = c.status
		h, _, _, _ := newGuardedHandler(t, st)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/a", nil))
		if rec.Code != c.want {
			t.Errorf("status=%d 时应返回 %d，实际 %d", c.status, c.want, rec.Code)
		}
		if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://") {
			t.Errorf("跳转地址异常: %q", loc)
		}
	}
}

func TestShieldPageCustomization(t *testing.T) {
	page := renderShieldPage("<html>等待 {wait} 秒<script>location.replace('{url}')</script></html>", "/a?b=1", 5)
	if !strings.Contains(page, "等待 5 秒") {
		t.Fatalf("{wait} 未替换: %s", page)
	}
	if !strings.Contains(page, "location.replace('/a?b=1')") {
		t.Fatalf("{url} 未替换: %s", page)
	}
	// 无 script 的自定义页面应自动补跳转逻辑。
	page = renderShieldPage("<html>请稍候</html>", "/next", 5)
	if !strings.Contains(page, "location.replace") || !strings.Contains(page, "/next") {
		t.Fatalf("缺少自动补的跳转脚本: %s", page)
	}
	// 空模板使用内置页面。
	page = renderShieldPage("", "/x", 5)
	if !strings.Contains(page, "location.replace") {
		t.Fatal("空模板应使用内置页面")
	}
}

func TestShieldPageEscapesURL(t *testing.T) {
	page := renderShieldPage("<script>location.replace('{url}')</script>", `/a"b`, 5)
	if strings.Contains(page, `"/a"b"`) {
		t.Fatalf("URL 中的引号应被转义: %s", page)
	}
}

func TestShieldCustomPageServed(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.FiveSecondShield = true
	st.ShieldPage = "<html>CUSTOM-SHIELD {url}</html>"
	h, _, _, _ := newGuardedHandler(t, st)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://static.test/page", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("应被盾拦截，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "CUSTOM-SHIELD") {
		t.Fatalf("应返回自定义盾页面: %s", rec.Body.String())
	}
}

func TestGuardHSTSAfterCacheHit(t *testing.T) {
	// 关闭 HSTS 时，即使上游返回了旧头也不应下发。
	st := model.DefaultDomainSettings()
	st.HSTS = false
	h, _, _, _ := newGuardedHandler(t, st)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("关闭 HSTS 后不应返回头，实际 %q", got)
	}
}

func TestRefreshBackgroundKeepsURI(t *testing.T) {
	// 后台刷新写入的 meta.URL 应是真实 URI，便于按路径刷新匹配。
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("bg-body"))
	}))
	defer origin.Close()

	st := model.DefaultDomainSettings()
	h, cache, _, _ := newGuardedHandler(t, st)
	domain := &model.DomainConfig{ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60}
	p := serveParams{st: st, domainName: "static.test", domainID: 1, ctx: &requestContext{URL: "/bg.txt"}}
	req := httptest.NewRequest(http.MethodGet, "http://static.test/bg.txt", nil)
	h.refreshBackground(domain, "1", cacheKey("/bg.txt"), req, 60, p)

	entry, ok := cache.Get("1", cacheKey("/bg.txt"))
	if !ok {
		t.Fatal("后台刷新应写入缓存")
	}
	if entry.Meta.URL != "/bg.txt" {
		t.Fatalf("meta.URL 应为真实请求路径，实际 %q", entry.Meta.URL)
	}
}
