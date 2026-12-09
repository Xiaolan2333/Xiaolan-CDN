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

// TestPassthroughMethodsForwardToOrigin 校验 POST/PUT/PATCH/DELETE/OPTIONS：
// 方法、请求体、Host 与分路径回源规则（含 Host 重写）全部正确直通，
// 响应头透传且标记 X-Cdn-Cache=BYPASS；TRACE 等方法仍然 405。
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
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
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

	// 未支持的写方法仍拒绝。
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodTrace, "http://static.test/x", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("TRACE 应返回 405，实际 %d", rec.Code)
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
