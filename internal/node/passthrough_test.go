package node

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// newPassthroughHandler 构造一个带分路径回源的节点（站点 static.test）。
func newPassthroughHandler(t *testing.T, origin string, routes []model.OriginRoute, settings model.DomainSettings) *Handler {
	t.Helper()
	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{Version: 1, Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin, DefaultTTL: 60,
		OriginRoutes: routes, Settings: settings,
	}}})
	return NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)
}

// TestPassthroughMethodsForwardToOrigin 校验所有非 GET/HEAD 方法：
// 方法、请求体、Host 与分路径回源规则（含 Host 重写）全部正确直通，
// 响应头透传且标记 X-Cdn-Cache=BYPASS。
func TestPassthroughMethodsForwardToOrigin(t *testing.T) {
	echo := func(tag string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Origin", tag)
			_, _ = io.WriteString(w, tag+"|"+r.Method+"|"+r.Host+"|"+r.URL.Path+"|"+string(body))
		}))
	}
	main := echo("main")
	defer main.Close()
	route := echo("route")
	defer route.Close()

	h := newPassthroughHandler(t, main.URL, []model.OriginRoute{{
		ID: 1, DomainID: 1, PathPattern: "/api", Origin: route.URL, HostRewrite: "api.example.com", Enabled: true,
	}}, model.DefaultDomainSettings())

	// 命中分路径回源：Host 使用路由的 Host 重写。
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "http://static.test/api/x", strings.NewReader("body-"+method))
		h.ServeHTTP(rec, req)
		want := "route|" + method + "|api.example.com|/api/x|body-" + method
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Fatalf("%s 直通应命中分路径源站: code=%d body=%q want=%q", method, rec.Code, rec.Body.String(), want)
		}
		if got := rec.Header().Get("X-Cdn-Cache"); got != "BYPASS" {
			t.Fatalf("%s 应标记不缓存: %q", method, got)
		}
		if got := rec.Header().Get("X-Origin"); got != "route" {
			t.Fatalf("%s 应来自分路径源站: %q", method, got)
		}
	}

	// 未命中路由：回主源站，Host 使用访问域名。
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://static.test/other",
		strings.NewReader("payload")))
	want := "main|POST|static.test|/other|payload"
	if rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Fatalf("未命中路由的 POST 应回主源站并使用访问 Host: code=%d body=%q want=%q",
			rec.Code, rec.Body.String(), want)
	}

}

// TestPassthroughNotCached 校验写请求不参与缓存：两次 POST 都必须回源。
func TestPassthroughNotCached(t *testing.T) {
	var calls atomic.Int64
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer echo.Close()

	h := newPassthroughHandler(t, echo.URL, nil, model.DefaultDomainSettings())
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://static.test/p",
			strings.NewReader("x")))
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("第 %d 次 POST 应直通成功: code=%d body=%q", i+1, rec.Code, rec.Body.String())
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("POST 不应命中缓存，源站应收到 2 次，实际 %d", calls.Load())
	}
}

// TestPassthroughForwardsRequestHeaders 校验站点级回源请求头在直通链路上生效。
func TestPassthroughForwardsRequestHeaders(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Site-Header"))
	}))
	defer echo.Close()

	st := model.DefaultDomainSettings()
	st.RequestHeaders = map[string]string{"X-Site-Header": "from-config"}
	h := newPassthroughHandler(t, echo.URL, nil, st)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://static.test/h",
		strings.NewReader("x")))
	if rec.Code != http.StatusOK || rec.Body.String() != "from-config" {
		t.Fatalf("站点回源请求头应透传到源站: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestCacheMethodPolicy(t *testing.T) {
	if !cacheLookupMethod(http.MethodGet) || !cacheLookupMethod(http.MethodHead) {
		t.Fatal("GET/HEAD 应允许读取缓存")
	}
	if cacheLookupMethod(http.MethodPost) || cacheLookupMethod(http.MethodPut) || cacheLookupMethod(http.MethodTrace) {
		t.Fatal("非 GET/HEAD 不应读取缓存")
	}
	if !cacheStoreMethod(http.MethodGet) {
		t.Fatal("GET 应允许写入缓存")
	}
	if cacheStoreMethod(http.MethodHead) || cacheStoreMethod(http.MethodPost) {
		t.Fatal("HEAD 和非 GET 方法不应写入缓存")
	}
}

func TestHeadUsesGetCacheButDoesNotPoisonIt(t *testing.T) {
	var calls atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "5")
			return
		}
		_, _ = io.WriteString(w, "hello")
	}))
	defer origin.Close()
	h := newPassthroughHandler(t, origin.URL, nil, model.DefaultDomainSettings())

	// HEAD 未命中时可以回源，但不能写入一个空正文缓存对象。
	head := httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "http://static.test/a.txt", nil))
	if head.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("首次 HEAD 应正常回源: code=%d calls=%d", head.Code, calls.Load())
	}

	// 随后的 GET 必须真正回源并拿到正文，证明 HEAD 没有污染 GET 缓存。
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if get.Code != http.StatusOK || get.Body.String() != "hello" || calls.Load() != 2 {
		t.Fatalf("HEAD 后的 GET 应重新回源: code=%d body=%q calls=%d", get.Code, get.Body.String(), calls.Load())
	}

	// GET 已写缓存后，HEAD 可以直接复用缓存，只回源一次。
	head = httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "http://static.test/a.txt", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || calls.Load() != 2 {
		t.Fatalf("GET 缓存后的 HEAD 应命中缓存且无正文: code=%d body=%q calls=%d", head.Code, head.Body.String(), calls.Load())
	}
	if got := head.Header().Get("X-Cdn-Cache"); got != "HIT" {
		t.Fatalf("HEAD 应命中 GET 缓存，实际缓存状态 %q", got)
	}
}

func TestPassthroughModeBypassesSecurityRulesAndCache(t *testing.T) {
	var calls atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Origin-Seen", "1")
		_, _ = io.WriteString(w, "origin-body")
	}))
	defer origin.Close()

	st := model.DefaultDomainSettings()
	st.Passthrough = true
	st.FiveSecondShield = true // 透传模式不应返回盾页面
	h := newPassthroughHandler(t, origin.URL, nil, st)
	h.configs.store(&model.Snapshot{Version: 2, Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
		Settings: st,
		CdnRules: []model.CdnRule{{
			ID: 1, DomainID: 1, Category: "security", Priority: 100, Enabled: true,
			Actions: []model.Action{{Type: "deny"}},
		}},
	}}})

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://static.test/p", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "origin-body" {
			t.Fatalf("第 %d 次 GET 应直接回源: code=%d body=%q", i+1, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Cdn-Cache"); got != "BYPASS" {
			t.Fatalf("透传模式应标记 BYPASS，实际 %q", got)
		}
	}
	// POST 也必须直接透传，且不能被缓存或安全规则拦截。
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://static.test/p", strings.NewReader("payload"))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "origin-body" {
		t.Fatalf("POST 应直接透传: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if calls.Load() != 3 {
		t.Fatalf("透传模式不应读取或写入缓存，源站应收到 3 次请求，实际 %d", calls.Load())
	}
}


func TestPassthroughModeRespectsSiteGuards(t *testing.T) {
	t.Run("paused", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("paused site must not reach origin")
		}))
		defer origin.Close()
		st := model.DefaultDomainSettings()
		st.Passthrough = true
		st.Paused = true
		h := newPassthroughHandler(t, origin.URL, nil, st)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/p", nil))
		if rec.Code != http.StatusTeapot {
			t.Fatalf("paused site should return 418, got %d", rec.Code)
		}
	})

	t.Run("traffic limit", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("quota-exceeded site must not reach origin")
		}))
		defer origin.Close()
		st := model.DefaultDomainSettings()
		st.Passthrough = true
		st.TrafficLimitBytes = 100
		h := newPassthroughHandler(t, origin.URL, nil, st)
		h.configs.store(&model.Snapshot{Version: 2, Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
			TrafficUsed: 100, Settings: st,
		}}})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/p", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("quota-exceeded site should return 503, got %d", rec.Code)
		}
	})

	t.Run("force https", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("HTTP request should redirect before origin")
		}))
		defer origin.Close()
		st := model.DefaultDomainSettings()
		st.Passthrough = true
		st.ForceHTTPS = true
		h := newPassthroughHandler(t, origin.URL, nil, st)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/p?x=1", nil))
		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("force HTTPS should return 301, got %d", rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "https://static.test/p?x=1" {
			t.Fatalf("unexpected redirect location: %q", got)
		}
	})

	t.Run("site redirect", func(t *testing.T) {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("redirected request must not reach origin")
		}))
		defer origin.Close()
		st := model.DefaultDomainSettings()
		st.Passthrough = true
		h := newPassthroughHandler(t, origin.URL, nil, st)
		h.configs.store(&model.Snapshot{Version: 2, Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: st,
			RedirectRules: []model.RedirectRule{{
				ID: 1, DomainID: 1, MatchType: "url", MatchValue: "/p",
				TargetURL: "https://redirect.example/new", StatusCode: http.StatusFound, KeepQuery: true, Enabled: true,
			}},
		}}})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/p?x=1", nil))
		if rec.Code != http.StatusFound {
			t.Fatalf("site redirect should return 302, got %d", rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "https://redirect.example/new?x=1" {
			t.Fatalf("unexpected redirect location: %q", got)
		}
	})
}
