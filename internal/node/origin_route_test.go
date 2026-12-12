package node

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// newOriginRouteHandler 构造一个带分路径回源规则的节点：
// 主源站返回 "main-content"，分路径源站返回 "route-content"。
func newOriginRouteHandler(t *testing.T, insecure bool, routeOrigin string, pattern string) (*Handler, *httptest.Server, *httptest.Server) {
	t.Helper()
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main-content"))
	}))
	route := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("route-content:" + r.URL.Path))
	}))
	if routeOrigin == "" {
		routeOrigin = route.URL
	}

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = insecure
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: main.URL, DefaultTTL: 60,
			OriginRoutes: []model.OriginRoute{{
				ID: 1, DomainID: 1, PathPattern: pattern, Origin: routeOrigin, Enabled: true,
			}},
			Settings: st,
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)
	return h, main, route
}

func get(t *testing.T, h *Handler, target string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Code, rec.Body.String()
}

// TestOriginRouteHTTPSInsecure 分路径回源使用 HTTPS 源站时，
// 域名的「HTTPS 回源忽略证书」必须同样生效。
func TestOriginRouteHTTPSInsecure(t *testing.T) {
	h, main, route := newOriginRouteHandler(t, true, "", "/api")
	defer main.Close()
	defer route.Close()

	code, body := get(t, h, "http://static.test/api/users")
	if code != http.StatusOK || !strings.Contains(body, "route-content") {
		t.Fatalf("分路径 HTTPS 回源应忽略证书并命中分路径源站: code=%d body=%q", code, body)
	}

	// 未命中规则的路径走主源站。
	code, body = get(t, h, "http://static.test/index.html")
	if code != http.StatusOK || !strings.Contains(body, "main-content") {
		t.Fatalf("未命中规则的路径应回主源站: code=%d body=%q", code, body)
	}
}

// TestOriginRouteHTTPSVerifyFails 忽略证书关闭时，自签 HTTPS 源站必须失败
// （证明上面的开关确实参与分路径回源的 TLS 校验）。
func TestOriginRouteHTTPSVerifyFails(t *testing.T) {
	h, main, route := newOriginRouteHandler(t, false, "", "/api")
	defer main.Close()
	defer route.Close()

	code, _ := get(t, h, "http://static.test/api/users")
	if code == http.StatusOK {
		t.Fatal("未开启忽略证书时，自签 HTTPS 源站不应回源成功")
	}
}

// TestOriginRouteMatches 常见路径匹配写法的行为。
func TestOriginRouteMatches(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"/api", "/api", true},
		{"/api", "/api/x", true},
		{"/api", "/apiX", false},
		{"/api/", "/api/x", true},
		{"/api/", "/api", true},
		{"/", "/", true},
		{"/", "/x", true},
		// 兼容 glob 习惯写法："/api/*" 与 "/api" 等价（前缀匹配）。
		{"/api/*", "/api/x", true},
		{"/api/*", "/api", true},
		{"/api/*", "/apix", false},
		{"regex:^/api", "/api/x", true},
		{"regex:^/api", "/xapi", false},
	}
	for _, c := range cases {
		if got := originRouteMatches(c.pattern, c.path); got != c.want {
			t.Errorf("originRouteMatches(%q, %q)=%v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

// TestPrefetchFollowsOriginRoutesAndInsecure 预热必须与正常回源同语义：
// 分路径回源规则与「HTTPS 回源忽略证书」都要生效。
func TestPrefetchFollowsOriginRoutesAndInsecure(t *testing.T) {
	routePaths := make(chan string, 8)
	tlsRoute := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case routePaths <- r.URL.Path:
		default:
		}
		_, _ = w.Write([]byte("route-content:" + r.URL.Path))
	}))
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main-content"))
	}))
	defer tlsRoute.Close()
	defer main.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = true
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 7, Name: "static.test", Origin: main.URL, DefaultTTL: 60,
			OriginRoutes: []model.OriginRoute{{
				ID: 1, DomainID: 7, PathPattern: "/api", Origin: tlsRoute.URL, Enabled: true,
			}},
			Settings: st,
		}},
	})
	admin := NewAdminHandler(config.Node{Token: "test-token-01", DataDir: tmp, MaxObjectMB: 1},
		"test-node", cache, configs, &Stats{}, nil, nil, logger)

	raw, err := json.Marshal(map[string]any{"domain": "static.test", "paths": []string{"/api/users", "/other"}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/prefetch", bytes.NewReader(raw))
	req.Header.Set("X-Node-Token", "test-token-01")
	rec := httptest.NewRecorder()
	admin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("预热应成功: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"cached":2`) {
		t.Fatalf("两个路径都应预热成功: %s", rec.Body.String())
	}
	// /api/users 必须真的走了 HTTPS 分路径源站（否则收不到请求记录）。
	select {
	case p := <-routePaths:
		if p != "/api/users" {
			t.Fatalf("分路径预热应打到分路径源站: %s", p)
		}
	default:
		t.Fatal("分路径源站未收到预热请求")
	}
	// 缓存里应存在预热结果。
	if _, ok := cache.Get("7", cacheKeyFor(st, "/api/users")); !ok {
		t.Fatal("分路径路径应被预热进缓存")
	}
	if _, ok := cache.Get("7", cacheKeyFor(st, "/other")); !ok {
		t.Fatal("主源站路径应被预热进缓存")
	}
}

// TestPrefetchInsecureOffFailsOnSelfSigned 忽略证书关闭时，自签 HTTPS 源站
// 的预热应失败（不进缓存），证明开关在预热路径同样生效。
func TestPrefetchInsecureOffFailsOnSelfSigned(t *testing.T) {
	tlsRoute := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("route-content"))
	}))
	defer tlsRoute.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = false
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 8, Name: "secure.test", Origin: tlsRoute.URL, DefaultTTL: 60, Settings: st,
		}},
	})
	admin := NewAdminHandler(config.Node{Token: "test-token-01", DataDir: tmp, MaxObjectMB: 1},
		"test-node", cache, configs, &Stats{}, nil, nil, logger)

	raw, _ := json.Marshal(map[string]any{"domain": "secure.test", "paths": []string{"/x"}})
	req := httptest.NewRequest(http.MethodPost, "/prefetch", bytes.NewReader(raw))
	req.Header.Set("X-Node-Token", "test-token-01")
	rec := httptest.NewRecorder()
	admin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("预热接口应正常返回: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"cached":1`) {
		t.Fatalf("忽略证书关闭时自签 HTTPS 源站不应预热成功: %s", rec.Body.String())
	}
	if _, ok := cache.Get("8", cacheKeyFor(st, "/x")); ok {
		t.Fatal("不应把失败的预热写进缓存")
	}
}

// TestOriginSNIIsolatedPerHostRewrite 回归：同一回源地址、不同 Host 重写的
// 两个站点，各自的请求必须用各自 SNI 建立的 TLS 连接。
// Go 连接池键不含 SNI，若共用 transport 会把第二个请求复用到
// 第一个 SNI 的连接上（发往源站错误的虚拟主机）。
func TestOriginSNIIsolatedPerHostRewrite(t *testing.T) {
	sniSeen := make(chan string, 8)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			select {
			case sniSeen <- r.TLS.ServerName:
			default:
			}
		}
		_, _ = w.Write([]byte("tls-content"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = true
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{
			{ID: 1, Name: "one.test", Origin: origin.URL, DefaultTTL: 60,
				Settings: model.DomainSettings{OriginInsecure: true, HostRewrite: "one.example.com"}},
			{ID: 2, Name: "two.test", Origin: origin.URL, DefaultTTL: 60,
				Settings: model.DomainSettings{OriginInsecure: true, HostRewrite: "two.example.com"}},
		},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	if code, body := get(t, h, "http://one.test/x"); code != http.StatusOK || !strings.Contains(body, "tls-content") {
		t.Fatalf("站点一应回源成功: code=%d body=%q", code, body)
	}
	select {
	case sni := <-sniSeen:
		if sni != "one.example.com" {
			t.Fatalf("站点一的 SNI 应为 one.example.com: %q", sni)
		}
	default:
		t.Fatal("源站未收到站点一的请求")
	}

	if code, body := get(t, h, "http://two.test/y"); code != http.StatusOK || !strings.Contains(body, "tls-content") {
		t.Fatalf("站点二应回源成功: code=%d body=%q", code, body)
	}
	select {
	case sni := <-sniSeen:
		if sni != "two.example.com" {
			t.Fatalf("站点二的 SNI 必须是 two.example.com（复用站点一连接说明连接池按地址共享了错误 SNI）: %q", sni)
		}
	default:
		t.Fatal("源站未收到站点二的请求")
	}
}

// TestWebSocketProxySNIAndUpgrade 端到端：两个站点共用同一 WSS 源站、
// 不同 Host 重写——各自动态 SNI 握手、强制 HTTP/1.1 协商、101 升级
// 与双向数据透传都必须正常（strict SNI 源站 WSS 兼容性）。
func TestWebSocketProxySNIAndUpgrade(t *testing.T) {
	type seen struct {
		sni   string
		proto string
	}
	sniSeen := make(chan seen, 8)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{sni: "", proto: r.Proto}
		if r.TLS != nil {
			s.sni = r.TLS.ServerName
		}
		select {
		case sniSeen <- s:
		default:
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected websocket", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, _ := hj.Hijack()
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		_, _ = conn.Write([]byte("ws-payload"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	// httptest 的自签证书不覆盖重写域名，按真实 strict SNI 场景开启忽略证书。
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{
			{ID: 1, Name: "one.test", Origin: origin.URL, DefaultTTL: 60,
				Settings: model.DomainSettings{HostRewrite: "one.example.com", OriginInsecure: true}},
			{ID: 2, Name: "two.test", Origin: origin.URL, DefaultTTL: 60,
				Settings: model.DomainSettings{HostRewrite: "two.example.com", OriginInsecure: true}},
		},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)
	node := httptest.NewServer(h)
	defer node.Close()

	// wsProbe 用原始 TCP 发起 WS 升级请求，返回节点透传的状态行与后续负载。
	wsProbe := func(nodeURL, host string) (string, string) {
		u, err := url.Parse(nodeURL)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("GET /x HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("读取 WS 响应失败: %v", err)
		}
		payload, _ := io.ReadAll(br)
		return resp.Status, string(payload)
	}

	for _, tc := range []struct {
		host, wantSNI string
	}{{"one.test", "one.example.com"}, {"two.test", "two.example.com"}} {
		status, payload := wsProbe(node.URL, tc.host)
		if !strings.Contains(status, "101") || !strings.Contains(payload, "ws-payload") {
			t.Fatalf("%s 的 WS 升级应成功并透传数据: status=%q payload=%q", tc.host, status, payload)
		}
		select {
		case s := <-sniSeen:
			if s.sni != tc.wantSNI {
				t.Fatalf("%s 的 TLS SNI 应为 %q: %q", tc.host, tc.wantSNI, s.sni)
			}
			if s.proto != "HTTP/1.1" {
				t.Fatalf("WS 升级必须走 HTTP/1.1（h2 上无法 Upgrade），实际 %q", s.proto)
			}
		default:
			t.Fatal("源站未收到升级请求")
		}
	}
}

// TestOriginHostAndSNIFollowAccessHost 未配置 Host 重写时，HTTPS 回源的
// Host 头与 TLS SNI 都必须使用客户端访问的域名（浏览器直连源站语义）；
// strict SNI / 按 Host 分流的源站依赖这一点。
func TestOriginHostAndSNIFollowAccessHost(t *testing.T) {
	type seen struct {
		host string
		sni  string
	}
	got := make(chan seen, 4)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{host: r.Host}
		if r.TLS != nil {
			s.sni = r.TLS.ServerName
		}
		select {
		case got <- s:
		default:
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
			Settings: model.DomainSettings{OriginInsecure: true},
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	if code, body := get(t, h, "http://static.test/x"); code != http.StatusOK || !strings.Contains(body, "ok") {
		t.Fatalf("未配置 Host 重写时应回源成功: code=%d body=%q", code, body)
	}
	select {
	case s := <-got:
		if s.host != "static.test" {
			t.Fatalf("回源 Host 应为访问域名 static.test: %q", s.host)
		}
		if s.sni != "static.test" {
			t.Fatalf("TLS SNI 应跟随访问域名 static.test: %q", s.sni)
		}
	default:
		t.Fatal("源站未收到请求")
	}
}

// TestOriginSNIFollowsHostRewrite TLS SNI 必须跟随 Host 重写：
// 回源地址（尤其 IP 直连）与源站证书域名不一致时，strict SNI 源站
// 在握手阶段就回 handshake_failure，Host 请求头来不及表达。
func TestOriginSNIFollowsHostRewrite(t *testing.T) {
	sniSeen := make(chan string, 4)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			select {
			case sniSeen <- r.TLS.ServerName:
			default:
			}
		}
		_, _ = w.Write([]byte("tls-content"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = true
	st.HostRewrite = "rewrite.example.com"
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60, Settings: st,
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	// 源站地址是 127.0.0.1：默认不会发 SNI，SNI 必须来自 Host 重写。
	code, body := get(t, h, "http://static.test/x")
	if code != http.StatusOK || !strings.Contains(body, "tls-content") {
		t.Fatalf("Host 重写 + 忽略证书应回源成功: code=%d body=%q", code, body)
	}
	select {
	case sni := <-sniSeen:
		if sni != "rewrite.example.com" {
			t.Fatalf("TLS SNI 应跟随 Host 重写: %q", sni)
		}
	default:
		t.Fatal("源站未收到请求")
	}
}

// TestRefreshBackgroundNoDoublePath 后台刷新必须复用 fetchOrigin 的
// 统一地址构造：源站地址带路径时不能再叠加一次路径。
func TestRefreshBackgroundNoDoublePath(t *testing.T) {
	seen := make(chan string, 4)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.URL.RequestURI():
		default:
		}
		_, _ = w.Write([]byte("refreshed"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL + "/base", DefaultTTL: 60, Settings: st,
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	domain := configs.Snapshot().Domains[0]
	p := serveParams{st: st, domainName: "static.test", domainID: 1}
	req := httptest.NewRequest(http.MethodGet, "http://static.test/foo", nil)
	key := cacheKeyFor(st, "/foo")
	h.refreshBackground(&domain, "1", key, req, 60, p)

	select {
	case got := <-seen:
		if got != "/base/foo" {
			t.Fatalf("后台刷新应请求 /base/foo，实际 %q（双重路径说明回源地址被二次拼接）", got)
		}
	default:
		t.Fatal("源站未收到刷新请求")
	}
	if entry, ok := cache.Get("1", key); !ok {
		t.Fatal("刷新结果应写入缓存")
	} else {
		data, err := os.ReadFile(entry.BodyPath)
		if err != nil || string(data) != "refreshed" {
			t.Fatalf("缓存内容异常: %v %q", err, data)
		}
	}
}

// TestOriginRouteOriginWithoutScheme 历史数据可能存了不带协议的分路径回源
// 地址；节点必须自动补全协议，否则命中该规则的所有路径都会构造 URL 失败（502），
// 而 "/" 走主源站正常——正是"除了 / 其它都不正常"的成因。
func TestOriginRouteOriginWithoutScheme(t *testing.T) {
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main-content"))
	}))
	route := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("route-content:" + r.URL.Path))
	}))
	defer main.Close()
	defer route.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	st.OriginInsecure = true
	// 模拟历史脏数据：回源地址不带协议。
	bareOrigin := strings.TrimPrefix(route.URL, "http://")
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: main.URL, DefaultTTL: 60,
			OriginRoutes: []model.OriginRoute{{
				ID: 1, DomainID: 1, PathPattern: "/api", Origin: bareOrigin, Enabled: true,
			}},
			Settings: st,
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	code, body := get(t, h, "http://static.test/api/users")
	if code != http.StatusOK || !strings.Contains(body, "route-content") {
		t.Fatalf("无协议的分路径回源地址应被补全协议后正常回源: code=%d body=%q", code, body)
	}
}

func TestOriginRouteMatchSuffixBoundary(t *testing.T) {
	cases := []struct {
		pattern, requestPath, wantSuffix string
		wantOK                           bool
	}{
		{"/api", "/api", "", true},
		{"/api", "/api/", "/", true},
		{"/api", "/api/a.png", "/a.png", true},
		{"/api/", "/api/a.png", "/a.png", true},
		{"/api", "/apix", "", false},
		{"regex:^/api(?:/|$)", "/api/a.png", "a.png", true},
		{"regex:^/api(?:/|$)", "/apix", "", false},
	}
	for _, tc := range cases {
		suffix, ok := originRouteMatch(tc.pattern, tc.requestPath)
		if ok != tc.wantOK || suffix != tc.wantSuffix {
			t.Errorf("originRouteMatch(%q, %q)=(%q,%v), want (%q,%v)",
				tc.pattern, tc.requestPath, suffix, ok, tc.wantSuffix, tc.wantOK)
		}
	}
	if got := joinOriginPath("/api", "/13323.png"); got != "/api/13323.png" {
		t.Fatalf("joinOriginPath 双斜杠规范化错误: %q", got)
	}
	if got := joinOriginPath("/api/", "13323.png"); got != "/api/13323.png" {
		t.Fatalf("joinOriginPath 前缀映射错误: %q", got)
	}
	if got := originEndpoint("https://api.example.com/base/?x=1"); got != "https://api.example.com" {
		t.Fatalf("originEndpoint 应只保留 scheme://host[:port]，实际 %q", got)
	}
}

func TestOriginRoutePrefixRewriteExample(t *testing.T) {
	type observed struct {
		method, path, query, host string
	}
	seen := make(chan observed, 1)
	route := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- observed{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, host: r.Host}
		_, _ = w.Write([]byte("route-content"))
	}))
	defer route.Close()
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("main-content"))
	}))
	defer main.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	st := model.DefaultDomainSettings()
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: main.URL, DefaultTTL: 60,
			OriginRoutes: []model.OriginRoute{{
				ID: 1, DomainID: 1, PathPattern: "/api", Origin: route.URL,
				HostRewrite: "www.zako.ltd", PathRewrite: "/api", Priority: 100, Enabled: true,
			}},
			Settings: st,
		}},
	})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"http://static.test/api/13323.png?x=1", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "route-content" {
		t.Fatalf("命中分路径规则失败: code=%d body=%q", rec.Code, rec.Body.String())
	}
	select {
	case got := <-seen:
		if got.method != http.MethodGet || got.path != "/api/13323.png" ||
			got.query != "x=1" || got.host != "www.zako.ltd" {
			t.Fatalf("回源请求不符合前缀映射语义: %+v", got)
		}
	default:
		t.Fatal("分路径源站未收到请求")
	}
}

func TestOriginRouteWithoutHostRewriteUsesVisitorHost(t *testing.T) {
	domain := &model.DomainConfig{
		Name: "static.test", Origin: "http://origin.example",
		OriginRoutes: []model.OriginRoute{{
			ID: 1, DomainID: 1, PathPattern: "/api", PathRewrite: "/api", Enabled: true,
		}},
	}
	st := model.DefaultDomainSettings()
	st.HostRewrite = "global.example.com"
	r := httptest.NewRequest(http.MethodGet, "http://static.test/api/a.png?x=1", nil)
	origin, hostRewrite, uri := resolveOriginTarget(domain, r, serveParams{st: st})
	if origin != "http://origin.example" || hostRewrite != "" || uri != "/api/a.png?x=1" {
		t.Fatalf("未配置规则 Host 时应使用访问者 Host: origin=%q hostRewrite=%q uri=%q",
			origin, hostRewrite, uri)
	}
}

func TestResolveOriginTargetUsesFirstMatchingRoute(t *testing.T) {
	domain := &model.DomainConfig{
		Name: "static.test", Origin: "http://default.example",
		OriginRoutes: []model.OriginRoute{
			{ID: 2, PathPattern: "/api", Origin: "http://high.example", PathRewrite: "/high", Priority: 100, Enabled: true},
			{ID: 1, PathPattern: "/", Origin: "http://low.example", PathRewrite: "/low", Priority: 1, Enabled: true},
		},
	}
	r := httptest.NewRequest(http.MethodGet, "http://static.test/api/a.png?x=1", nil)
	origin, _, uri := resolveOriginTarget(domain, r, serveParams{st: model.DefaultDomainSettings()})
	if origin != "http://high.example" || uri != "/high/a.png?x=1" {
		t.Fatalf("应按快照顺序命中第一条规则: origin=%q uri=%q", origin, uri)
	}
}

func TestWebSocketUsesOriginRouteAndHostRewrite(t *testing.T) {
	type observed struct {
		uri, host string
	}
	seen := make(chan observed, 1)
	routeOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- observed{uri: r.URL.RequestURI(), host: r.Host}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected websocket", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, _ := hj.Hijack()
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		_, _ = conn.Write([]byte("ws-route-payload"))
	}))
	defer routeOrigin.Close()
	mainHit := make(chan struct{}, 1)
	mainOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case mainHit <- struct{}{}:
		default:
		}
		http.Error(w, "main origin should not be used", http.StatusBadGateway)
	}))
	defer mainOrigin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{Version: 1, Domains: []model.DomainConfig{{
		ID: 1, Name: "ws.test", Origin: mainOrigin.URL, DefaultTTL: 60,
		OriginRoutes: []model.OriginRoute{{
			ID: 1, DomainID: 1, PathPattern: "/socket", Origin: routeOrigin.URL,
			HostRewrite: "ws.internal", PathRewrite: "/backend", Enabled: true,
		}},
		Settings: model.DefaultDomainSettings(),
	}}})
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, &Stats{}, logger)
	node := httptest.NewServer(h)
	defer node.Close()

	u, _ := url.Parse(node.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /socket/chat?room=1 HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("读取 WS 响应失败: %v", err)
	}
	payload, _ := io.ReadAll(br)
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.Contains(string(payload), "ws-route-payload") {
		t.Fatalf("WS 分路径回源失败: status=%d payload=%q", resp.StatusCode, payload)
	}
	select {
	case got := <-seen:
		if got.uri != "/backend/chat?room=1" || got.host != "ws.internal" {
			t.Fatalf("WS 回源请求不符合分路径规则: %+v", got)
		}
	default:
		t.Fatal("分路径 WS 源站未收到请求")
	}
	select {
	case <-mainHit:
		t.Fatal("WS 请求不应回主源站")
	default:
	}
}
