package node

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestMatchCacheRuleTypes(t *testing.T) {
	cases := []struct {
		name    string
		rule    model.RuleConfig
		path    string
		query   string
		matched bool
	}{
		{"全站", model.RuleConfig{Type: model.CacheMatchAll}, "/any/thing", "", true},
		{"首页根路径", model.RuleConfig{Type: model.CacheMatchHome}, "/", "", true},
		{"首页 index", model.RuleConfig{Type: model.CacheMatchHome}, "/index.html", "", true},
		{"首页不匹配子路径", model.RuleConfig{Type: model.CacheMatchHome}, "/page", "", false},
		{"扩展名带点", model.RuleConfig{Type: model.CacheMatchSuffix, Pattern: ".js"}, "/a/b.js", "", true},
		{"扩展名无点", model.RuleConfig{Type: model.CacheMatchSuffix, Pattern: "css"}, "/a/b.css", "", true},
		{"扩展名多值", model.RuleConfig{Type: model.CacheMatchSuffix, Pattern: "jpg, png"}, "/x.png", "", true},
		{"扩展名不匹配", model.RuleConfig{Type: model.CacheMatchSuffix, Pattern: ".js"}, "/a/b.css", "", false},
		{"目录前缀", model.RuleConfig{Type: model.CacheMatchPrefix, Pattern: "/static"}, "/static/a.js", "", true},
		{"目录前缀含尾斜杠", model.RuleConfig{Type: model.CacheMatchPrefix, Pattern: "/static/"}, "/static/a.js", "", true},
		{"目录前缀边界", model.RuleConfig{Type: model.CacheMatchPrefix, Pattern: "/static"}, "/statics/a.js", "", false},
		{"完整路径", model.RuleConfig{Type: model.CacheMatchExact, Pattern: "/index.html"}, "/index.html", "", true},
		{"完整路径不匹配", model.RuleConfig{Type: model.CacheMatchExact, Pattern: "/index.html"}, "/index.html2", "", false},
		{"通配符", model.RuleConfig{Type: model.CacheMatchGlob, Pattern: "/img/*.png"}, "/img/a.png", "", true},
		{"通配符不跨目录", model.RuleConfig{Type: model.CacheMatchGlob, Pattern: "/img/*.png"}, "/img/a/b.png", "", false},
		{"正则", model.RuleConfig{Type: model.CacheMatchRegex, Pattern: `\.(jpg|png)$`}, "/a/b.jpg", "", true},
		{"参数存在", model.RuleConfig{Type: model.CacheMatchParam, Pattern: "debug"}, "/a", "debug=1", true},
		{"参数等于", model.RuleConfig{Type: model.CacheMatchParam, Pattern: "id=1"}, "/a", "id=1&x=2", true},
		{"参数值不符", model.RuleConfig{Type: model.CacheMatchParam, Pattern: "id=1"}, "/a", "id=2", false},
		{"参数缺失", model.RuleConfig{Type: model.CacheMatchParam, Pattern: "id"}, "/a", "", false},
		{"旧语法前缀", model.RuleConfig{Pattern: "/api/*"}, "/api/v1", "", true},
		{"旧语法正则", model.RuleConfig{Pattern: "regex:^/old/"}, "/old/a", "", true},
	}
	for _, c := range cases {
		if got := matchCacheRule(c.rule, c.path, c.query); got != c.matched {
			t.Errorf("%s: matchCacheRule(%+v, %q, %q)=%v, want %v", c.name, c.rule, c.path, c.query, got, c.matched)
		}
	}
}

func TestRuleTTLPriority(t *testing.T) {
	domain := &model.DomainConfig{
		DefaultTTL: 3600,
		Rules: []model.RuleConfig{
			{Type: model.CacheMatchSuffix, Pattern: ".js", TTL: 60},
			{Type: model.CacheMatchAll, TTL: 120},
		},
	}
	if got := ruleTTL(domain, "/a.js", ""); got != 60 {
		t.Fatalf("应按顺序命中第一条规则: %d", got)
	}
	if got := ruleTTL(domain, "/a.css", ""); got != 120 {
		t.Fatalf("未命中后缀时应命中全站规则: %d", got)
	}
	empty := &model.DomainConfig{DefaultTTL: 300}
	if got := ruleTTL(empty, "/a", ""); got != 300 {
		t.Fatalf("无规则应返回默认 TTL: %d", got)
	}
}

// staleOrigin 构造一个可切换“正常/故障”的源站。
func newGuardedHandler(t *testing.T, settings model.DomainSettings) (*Handler, *Cache, *atomic.Int64, *atomic.Bool) {
	t.Helper()
	var down atomic.Bool
	var calls atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("origin-body"))
	}))
	t.Cleanup(origin.Close)

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "test-shield-key", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: settings,
	}}})
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5,
		StaleWhileRevalidateSec: 3600}, "test-node", cache, configs, &Stats{}, logger)
	return h, cache, &calls, &down
}

// TestWebSocketBypassesSecurityAndL2 校验 WebSocket 透传不经过安全规则、
// 5 秒盾或站点重定向，并且始终在边缘节点直接回源，不通过 L2 转发。
func TestWebSocketBypassesSecurityAndL2(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.FiveSecondShield = true
	st.ForceHTTPS = true
	st.L2Enabled = true
	st.L2NodeID = "l2-node"
	h, _, _, _ := newGuardedHandler(t, st)

	var originCalled atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalled.Store(true)
		w.Header().Set("X-Origin", "1")
		_, _ = w.Write([]byte("ws-origin"))
	}))
	t.Cleanup(origin.Close)

	domain := &model.DomainConfig{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: st,
		CdnRules: []model.CdnRule{{
			Category: "security", Enabled: true,
			Conditions: []model.Condition{{Field: "path", Op: "prefix", Value: "/ws"}},
			Actions:    []model.Action{{Type: "deny"}},
		}},
		RedirectRules: []model.RedirectRule{{
			ID: 1, DomainID: 1, MatchType: "url", MatchValue: "/ws",
			TargetURL: "https://redirect.example/", StatusCode: http.StatusFound, Enabled: true,
		}},
	}
	h.configs.store(&model.Snapshot{Version: 2, ShieldKey: "test-shield-key",
		Domains: []model.DomainConfig{*domain}})

	req := httptest.NewRequest(http.MethodGet, "https://static.test/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden || rec.Code == http.StatusFound || rec.Code == http.StatusServiceUnavailable {
		t.Fatalf("WebSocket 不应触发安全规则、重定向或 5 秒盾，实际 %d", rec.Code)
	}
	if !originCalled.Load() {
		t.Fatal("WebSocket 应直接回源")
	}
	if got := rec.Header().Get("X-Origin"); got != "1" {
		t.Fatalf("响应未来自直连源站: %q", got)
	}
}

// TestWebSocketAppliesResponseHeaders 校验 WS 升级路径会带上站点级响应头。
func TestWebSocketAppliesResponseHeaders(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.ResponseHeaders = map[string]string{"X-Site": "cdn"}
	h, _, _, _ := newGuardedHandler(t, st)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "1")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	t.Cleanup(origin.Close)

	h.configs.store(&model.Snapshot{Version: 3, ShieldKey: "test-shield-key", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: st,
	}}})

	req := httptest.NewRequest(http.MethodGet, "http://static.test/ws", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Site"); got != "cdn" {
		t.Fatalf("WS 升级路径应带站点响应头，实际 %q", got)
	}
}

func TestStaleFallbackWhenOriginFails(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.StatusTTL = 0
	h, cache, _, down := newGuardedHandler(t, st)

	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if first.Code != http.StatusOK || first.Body.String() != "origin-body" {
		t.Fatalf("首次请求异常: %d %q", first.Code, first.Body.String())
	}

	// 人为把缓存置为过期，并让源站故障。
	key := cacheKey("/a.txt")
	entry, ok := cache.Get("1", key)
	if !ok {
		t.Fatal("缓存未写入")
	}
	entry.Meta.ExpiresAt = time.Now().Add(-time.Minute)
	if err := cache.putMeta("1", key, entry.Meta); err != nil {
		t.Fatal(err)
	}
	down.Store(true)

	second := httptest.NewRecorder()
	h.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if got := second.Header().Get("X-Cdn-Cache"); got != "STALE" {
		t.Fatalf("源站故障时应返回过时缓存，得到 %q", got)
	}
	if second.Body.String() != "origin-body" {
		t.Fatalf("过时缓存内容异常: %q", second.Body.String())
	}
}

func TestStaleDisabledReturnsError(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.StaleEnabled = false
	h, cache, _, down := newGuardedHandler(t, st)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	key := cacheKey("/a.txt")
	entry, ok := cache.Get("1", key)
	if !ok {
		t.Fatal("缓存未写入")
	}
	entry.Meta.ExpiresAt = time.Now().Add(-time.Minute)
	if err := cache.putMeta("1", key, entry.Meta); err != nil {
		t.Fatal(err)
	}
	down.Store(true)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if rec.Header().Get("X-Cdn-Cache") == "STALE" {
		t.Fatal("关闭过时缓存后不应返回 STALE")
	}
	if rec.Code != http.StatusInternalServerError && rec.Code != http.StatusBadGateway {
		t.Fatalf("关闭过时缓存且源站故障应透传错误，实际 %d", rec.Code)
	}
}

// TestStoreFailedFallsBackToStaleOnce 校验"新内容不可缓存时回退旧内容"这条路径
// 只写出一次响应：旧实现先把新响应写出、再回退陈旧缓存，导致重复 WriteHeader
// 并把旧正文接到新正文之后（客户端拿到损坏内容，且 X-Cdn-Cache 仍是 EXPIRED）。
func TestStoreFailedFallsBackToStaleOnce(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.StatusTTL = 60
	h, cache, _, down := newGuardedHandler(t, st)

	// 先正常缓存一份内容。
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	key := cacheKey("/a.txt")
	entry, ok := cache.Get("1", key)
	if !ok {
		t.Fatal("缓存未写入")
	}
	// 语法上让对象过期，并让源站随后返回不可缓存的 500。
	entry.Meta.ExpiresAt = time.Now().Add(-time.Minute)
	if err := cache.putMeta("1", key, entry.Meta); err != nil {
		t.Fatal(err)
	}
	down.Store(true)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if got := rec.Header().Get("X-Cdn-Cache"); got != "STALE" {
		t.Fatalf("源站 5xx 时应返回陈旧内容，实际 cache=%q", got)
	}
	if body := rec.Body.String(); body != "origin-body" {
		t.Fatalf("响应正文应为陈旧内容，实际 %q", body)
	}
}

// TestExpiredStoreFailedKeepsStaleBody 校验过期对象重新回源但新内容不可缓存
// （例如源站返回 no-store）时，最终返回的仍是完整、单一的正文。
func TestExpiredStoreFailedKeepsStaleBody(t *testing.T) {
	var noStore atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if noStore.Load() {
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte("fresh-unstorable"))
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("origin-body"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	st := model.DefaultDomainSettings()
	st.StatusTTL = 0 // 非 200 不缓存
	configs := NewConfigClient("n1", "t", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "k", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: st,
	}}})
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5,
		StaleWhileRevalidateSec: 3600}, "n1", cache, configs, &Stats{}, logger)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://static.test/x.txt", nil))
	key := cacheKey("/x.txt")
	entry, ok := cache.Get("1", key)
	if !ok {
		t.Fatal("缓存未写入")
	}
	entry.Meta.ExpiresAt = time.Now().Add(-time.Minute)
	entry.Meta.ETag = "" // 强制走无条件回源，进入 storeFailed 分支
	entry.Meta.LastModified = ""
	if err := cache.putMeta("1", key, entry.Meta); err != nil {
		t.Fatal(err)
	}
	noStore.Store(true)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/x.txt", nil))
	if got := rec.Header().Get("X-Cdn-Cache"); got != "STALE" {
		t.Fatalf("新内容不可缓存时应回退陈旧内容，实际 %q", got)
	}
	if body := rec.Body.String(); body != "origin-body" {
		t.Fatalf("不应把不可缓存的新内容与旧内容混写，实际 %q", body)
	}
}

func TestFiveSecondShield(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.FiveSecondShield = true
	h, _, _, _ := newGuardedHandler(t, st)

	req := httptest.NewRequest(http.MethodGet, "https://static.test/page?x=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("首次访问应被 5 秒盾拦截，实际 %d", rec.Code)
	}
	if rec.Header().Get("X-Cdn-Guard") != "challenge" {
		t.Fatalf("缺少 5 秒盾标记: %q", rec.Header().Get("X-Cdn-Guard"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("5 秒盾页面不应被缓存: %q", rec.Header().Get("Cache-Control"))
	}
	body := rec.Body.String()
	if !strings.Contains(body, "location.replace") || !strings.Contains(body, "/page?x=1") {
		t.Fatalf("等待页应包含跳转脚本与原始路径: %s", body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("5 秒盾应下发验证 Cookie")
	}
	if !cookies[0].Secure {
		t.Fatal("5 秒盾验证 Cookie 必须带 Secure")
	}

	// 关键：刚拿到 503 立刻重试必须仍被拦截，否则自动化客户端可绕过等待。
	pass := httptest.NewRequest(http.MethodGet, "https://static.test/page?x=1", nil)
	for _, c := range cookies {
		pass.AddCookie(c)
	}
	blocked := httptest.NewRecorder()
	h.ServeHTTP(blocked, pass)
	if blocked.Code != http.StatusServiceUnavailable {
		t.Fatalf("未等满 5 秒应继续被拦截，实际 %d", blocked.Code)
	}

	// 推进时钟到等待满 5 秒后，带 Cookie 重试应放行。
	h.shield.now = func() time.Time { return time.Now().Add(shieldWaitSec * time.Second) }
	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, pass)
	if ok.Code != http.StatusOK || ok.Body.String() != "origin-body" {
		t.Fatalf("通过 5 秒盾后应正常回源: %d %q", ok.Code, ok.Body.String())
	}
}

func TestFiveSecondShieldRedirectsHTTPToHTTPS(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.FiveSecondShield = true
	h, _, _, _ := newGuardedHandler(t, st)
	req := httptest.NewRequest(http.MethodGet, "http://static.test/page?x=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("5 秒盾下 HTTP 请求应 301 到 HTTPS，实际 %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://static.test/page?x=1" {
		t.Fatalf("跳转地址错误: %q", got)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("HTTP 响应不应下发盾 Cookie")
	}
}

func TestFiveSecondShieldRejectsBadCookie(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.FiveSecondShield = true
	h, _, _, _ := newGuardedHandler(t, st)
	req := httptest.NewRequest(http.MethodGet, "https://static.test/page", nil)
	req.AddCookie(&http.Cookie{Name: shieldCookie, Value: "9999999999.forged"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("伪造 Cookie 应继续被拦截，实际 %d", rec.Code)
	}
}

func TestGuardRedirectProtection(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.GuardRedirect = true
	h, _, _, _ := newGuardedHandler(t, st)

	open := httptest.NewRecorder()
	h.ServeHTTP(open, httptest.NewRequest(http.MethodGet, "http://static.test/redirect-open", nil))
	// 源站返回 200，没有 Location，不应误伤。
	if open.Code != http.StatusOK {
		t.Fatalf("无跳转的响应不应被拦截: %d", open.Code)
	}

	// 构造一个返回外部跳转的源站。
	for _, target := range []string{"https://evil.example/x", "javascript:alert(1)"} {
		if h.redirectAllowed(httptest.NewRequest(http.MethodGet, "http://static.test/", nil), "static.test", target, 5) {
			t.Errorf("危险跳转 %q 应被拦截", target)
		}
	}
	if !h.redirectAllowed(httptest.NewRequest(http.MethodGet, "http://static.test/", nil), "static.test", "/relative", 5) {
		t.Error("相对路径跳转应被允许")
	}
	if !h.redirectAllowed(httptest.NewRequest(http.MethodGet, "http://static.test/", nil), "static.test", "https://static.test/a", 5) {
		t.Error("同域跳转应被允许")
	}
	// 跳转层级超限。
	over := httptest.NewRequest(http.MethodGet, "http://static.test/", nil)
	over.AddCookie(&http.Cookie{Name: "cdn_hops", Value: "5"})
	if h.redirectAllowed(over, "static.test", "/loop", 5) {
		t.Error("跳转次数超限应被拦截")
	}
	// 通配符站点允许子域。
	if !h.redirectAllowed(httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil), "*.example.com", "https://b.example.com/x", 5) {
		t.Error("通配符站点的子域跳转应被允许")
	}
}

func TestSameHost(t *testing.T) {
	cases := []struct {
		target, host string
		want         bool
	}{
		{"a.test", "a.test", true},
		{"a.test:8080", "a.test", true},
		{"A.TEST", "a.test", true},
		{"b.test", "a.test", false},
		{"x.example.com", "*.example.com", true},
		{"x.other.com", "*.example.com", false},
	}
	for _, c := range cases {
		if got := sameHost(c.target, c.host); got != c.want {
			t.Errorf("sameHost(%q, %q)=%v, want %v", c.target, c.host, got, c.want)
		}
	}
}

func TestCacheKeyForRespectsSettings(t *testing.T) {
	ignore := model.DomainSettings{CacheKeyQuery: "ignore"}
	if cacheKeyFor(ignore, "/a?x=1") != cacheKey("/a") {
		t.Error("忽略参数时应只按路径计算 Key")
	}
	keep := model.DomainSettings{CacheKeyQuery: "all"}
	if cacheKeyFor(keep, "/a?x=1") == cacheKey("/a") {
		t.Error("保留参数时 Key 应包含查询串")
	}
	insensitive := model.DomainSettings{CacheKeyCase: "insensitive"}
	if cacheKeyFor(insensitive, "/A") != cacheKey("/a") {
		t.Error("忽略大小写时应小写化")
	}
	if !strings.HasPrefix(cacheKeyFor(keep, "/a"), "0") && len(cacheKeyFor(keep, "/a")) != 64 {
		t.Error("Cache Key 应为 64 位十六进制")
	}
}
