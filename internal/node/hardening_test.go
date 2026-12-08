package node

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestAdminRequiresToken 确保管理面不会把证书私钥暴露给未鉴权的请求。
func TestAdminRequiresToken(t *testing.T) {
	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Node{Token: "secret-token"}
	configs := NewConfigClient("n1", "secret-token", logger)
	configs.store(&model.Snapshot{Version: 1, Domains: []model.DomainConfig{{
		ID: 1, Name: "a.test", CertPEM: "PRIVATE-CERT", KeyPEM: "PRIVATE-KEY",
	}}})
	h := NewAdminHandler(cfg, "n1", cache, configs, &Stats{},
		NewLogCollector(8), NewUsageTracker(), logger).Handler()

	for _, path := range []string{"/config", "/stats", "/healthz"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s 未鉴权应返回 401，实际 %d", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "PRIVATE-KEY") {
			t.Errorf("%s 泄露了证书私钥", path)
		}
	}

	// 带正确令牌应可访问。
	req := httptest.NewRequest(http.MethodGet, "/config", nil)
	req.Header.Set("X-Node-Token", "secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("正确令牌应放行，实际 %d", rec.Code)
	}
}

// TestFetchCleansTempFiles 确保回源临时文件在请求结束后被删除。
func TestFetchCleansTempFiles(t *testing.T) {
	h, _, _, _ := newGuardedHandler(t, model.DefaultDomainSettings())
	tmpDir := filepath.Join(h.cfg.DataDir, "tmp")

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/file.txt", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("请求失败: %d", rec.Code)
		}
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("残留临时文件: %s", e.Name())
	}
}

// TestStatsDrainReturnsDelta 校验上报的是增量而非累计值。
func TestStatsDrainReturnsDelta(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	s := &Stats{}
	s.Requests.Add(10)
	s.Hits.Add(4)
	first := s.Drain(cache)
	if first.Requests != 10 || first.Hits != 4 {
		t.Fatalf("首次增量异常: %+v", first)
	}
	// 没有新请求时应上报 0，而不是再次上报 10。
	second := s.Drain(cache)
	if second.Requests != 0 || second.Hits != 0 {
		t.Fatalf("第二次应上报 0，实际 %+v", second)
	}
	// 失败回填。
	s.Restore(first)
	if got := s.Drain(cache); got.Requests != 10 {
		t.Fatalf("回填后应再次上报 10，实际 %d", got.Requests)
	}
}

// TestL2HopRequiresSignature 校验客户端伪造 X-Cdn-L2-Hop 无效。
func TestL2HopRequiresSignature(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	req.Header.Set(l2HopHeader, "1")
	if isL2Hop(req, "token") {
		t.Fatal("没有签名的跳转标记应被忽略")
	}
	req.Header.Set(l2HopSigHeader, l2HopSignature("token", req.Host, req.URL.RequestURI()))
	if !isL2Hop(req, "token") {
		t.Fatal("带正确签名的跳转标记应被接受")
	}
	// 换路径后签名失效。
	req2 := httptest.NewRequest(http.MethodGet, "http://a.test/y", nil)
	req2.Header.Set(l2HopHeader, "1")
	req2.Header.Set(l2HopSigHeader, l2HopSignature("token", "a.test", "/x"))
	if isL2Hop(req2, "token") {
		t.Fatal("签名应绑定请求路径，换路径后必须失效")
	}
}

// TestL2HopUsesClusterKey 校验边沿节点 A 用集群密钥签名后，L2 节点 B 能验证通过
// （若用各自的节点令牌，跨节点必然验签失败，防环会失效）。
func TestL2HopUsesClusterKey(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	// 两个节点：不同的节点令牌，相同的集群密钥。
	a := NewConfigClient("node-a", "token-a", logger)
	a.store(&model.Snapshot{Version: 1, ShieldKey: "cluster-key"})
	b := NewConfigClient("node-b", "token-b", logger)
	b.store(&model.Snapshot{Version: 1, ShieldKey: "cluster-key"})

	req := httptest.NewRequest(http.MethodGet, "http://static.test/x", nil)
	req.Header.Set(l2HopHeader, "1")
	// 模拟 A 发送：用 A 视角的集群密钥签名。
	req.Header.Set(l2HopSigHeader, l2HopSignature(a.ShieldKey(), "static.test", "/x"))

	// B 校验：应通过（因为用的是集群密钥而非 A 的节点令牌）。
	if !isL2Hop(req, b.ShieldKey()) {
		t.Fatal("集群密钥签名的跳转标记应被另一节点接受")
	}
	// 用 B 的节点令牌去验必须失败，证明没有回退到单节点令牌。
	if isL2Hop(req, "token-b") {
		t.Fatal("不应使用节点令牌校验集群跳转签名")
	}
}

// TestClientIPIgnoresUntrustedXFF 防止伪造 XFF 绕过限流。
func TestClientIPIgnoresUntrustedXFF(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://a.test/", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("不可信来源应忽略 XFF，实际 %s", got)
	}
	// 来自本机（可信代理）时使用 XFF 中最右侧的非可信地址。
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
	if got := clientIP(req); got != "198.51.100.7" {
		t.Fatalf("可信代理应取最右侧非可信地址，实际 %s", got)
	}
}

// TestCacheDecisionSkipsPrivate 校验私有响应与带凭据请求不被缓存。
func TestCacheDecisionSkipsPrivate(t *testing.T) {
	base := func() *fetched {
		return &fetched{status: 200, header: http.Header{}}
	}
	// 正常可缓存。
	req := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	if ok, ttl := cacheDecision(req, base(), 60, 30); !ok || ttl != 60 {
		t.Fatalf("普通响应应可缓存: ok=%v ttl=%d", ok, ttl)
	}
	// 带业务 Cookie 不缓存。
	reqWithCookie := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	reqWithCookie.Header.Set("Cookie", "session=1")
	if ok, _ := cacheDecision(reqWithCookie, base(), 60, 30); ok {
		t.Fatal("带 Cookie 的请求不应缓存")
	}
	// 只带 CDN 自身的盾/跳转 Cookie 时必须仍可缓存，
	// 否则开启 5 秒盾的站点永远无法命中缓存。
	reqGuard := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	reqGuard.Header.Set("Cookie", shieldCookie+"=1.2.sig; cdn_hops=1")
	if ok, _ := cacheDecision(reqGuard, base(), 60, 30); !ok {
		t.Fatal("仅带 CDN 控制 Cookie 时不应影响缓存")
	}
	// 私有 + 盾 Cookie 混合仍不缓存。
	reqMixed := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	reqMixed.Header.Set("Cookie", shieldCookie+"=1.2.sig; session=1")
	if ok, _ := cacheDecision(reqMixed, base(), 60, 30); ok {
		t.Fatal("混有业务 Cookie 时不应缓存")
	}
	// private 不缓存。
	res := base()
	res.header.Set("Cache-Control", "private, max-age=60")
	if ok, _ := cacheDecision(req, res, 60, 30); ok {
		t.Fatal("private 响应不应缓存")
	}
	// public 覆盖凭据限制。
	res = base()
	res.header.Set("Cache-Control", "public, max-age=60")
	if ok, _ := cacheDecision(reqWithCookie, res, 60, 30); !ok {
		t.Fatal("显式 public 的响应应允许缓存")
	}
	// Vary: Cookie 不缓存（Key 不含该维度）。
	res = base()
	res.header.Set("Vary", "Cookie")
	if ok, _ := cacheDecision(req, res, 60, 30); ok {
		t.Fatal("Vary 含 Cookie 时不应缓存")
	}
}

// TestStatusTTLZeroDisablesCaching 校验 status_ttl=0 表示不缓存错误响应。
func TestStatusTTLZeroDisablesCaching(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://a.test/x", nil)
	res := &fetched{status: 404, header: http.Header{}}
	if ok, _ := cacheDecision(req, res, 3600, 0); ok {
		t.Fatal("status_ttl=0 时不应缓存 404")
	}
	if ok, ttl := cacheDecision(req, res, 3600, 60); !ok || ttl != 60 {
		t.Fatalf("设置 status_ttl 后应缓存 404: ok=%v ttl=%d", ok, ttl)
	}
}

// TestPurgeRootPathDoesNotWipeSite 校验刷新 "/" 只删除根路径对象。
func TestPurgeRootPathDoesNotWipeSite(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	put := func(uri string) {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}, Size: 5}
		if err := cache.Put("9", cacheKey(uri), meta, strings.NewReader("hello"), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	put("/")
	put("/a.txt")
	put("/dir/b.txt")

	if err := cache.PurgePath("9", "/"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("9", cacheKey("/")); ok {
		t.Fatal("根路径对象应被清除")
	}
	if _, ok := cache.Get("9", cacheKey("/a.txt")); !ok {
		t.Fatal("其它路径不应被清除")
	}
	if _, ok := cache.Get("9", cacheKey("/dir/b.txt")); !ok {
		t.Fatal("子目录对象不应被清除")
	}
}

// TestRateLimiterSweeps 校验过期限流桶会被清理。
func TestRateLimiterSweeps(t *testing.T) {
	rl := newRateLimiter()
	rl.allow("1.1.1.1", 1, 100, 0)
	rl.allow("2.2.2.2", 1, 100, 0)
	if len(rl.buckets) != 2 {
		t.Fatalf("应创建 2 个桶，实际 %d", len(rl.buckets))
	}
	// 模拟一分钟前最后一次清扫，并把桶时间推到过去。
	rl.lastSweep = time.Now().Add(-2 * time.Minute)
	for _, b := range rl.buckets {
		b.resetAt = time.Now().Add(-time.Minute)
	}
	rl.allow("3.3.3.3", 1, 100, 0)
	if len(rl.buckets) != 1 {
		t.Fatalf("过期桶应被清理，剩余 %d", len(rl.buckets))
	}
}

// TestShieldKeySharedAcrossNodes 校验两个节点用同一密钥时 Cookie 通用。
func TestShieldKeySharedAcrossNodes(t *testing.T) {
	a := newShield()
	b := newShield()
	a.set("shared-key")
	b.set("shared-key")

	req := httptest.NewRequest(http.MethodGet, "http://a.test/", nil)
	req.RemoteAddr = "203.0.113.5:1111"
	rec := httptest.NewRecorder()
	a.pass(rec, req, "a.test", time.Hour)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("应下发盾 Cookie")
	}

	// 未等满挑战时长时必须拒绝（即便签名合法）。
	early := httptest.NewRequest(http.MethodGet, "http://a.test/", nil)
	early.RemoteAddr = "203.0.113.5:2222"
	for _, c := range cookies {
		early.AddCookie(c)
	}
	if b.allow(early, "a.test") {
		t.Fatal("未等满 5 秒不应通过校验")
	}

	next := httptest.NewRequest(http.MethodGet, "http://a.test/", nil)
	next.RemoteAddr = "203.0.113.5:2222"
	for _, c := range cookies {
		next.AddCookie(c)
	}
	// 两个节点共享密钥，且时钟推进到等待结束后，B 必须接受 A 下发的 Cookie。
	advanced := time.Now().Add(shieldWaitSec * time.Second)
	b.now = func() time.Time { return advanced }
	if !b.allow(next, "a.test") {
		t.Fatal("共享密钥下另一节点应接受该 Cookie")
	}

	// 不同密钥必须失败。
	c := newShield()
	c.set("other-key")
	c.now = func() time.Time { return advanced }
	if c.allow(next, "a.test") {
		t.Fatal("不同密钥不应通过校验")
	}
}

// TestShieldPageEscapesSingleQuote 防止自定义盾页单引号注入。
func TestShieldPageEscapesSingleQuote(t *testing.T) {
	page := renderShieldPage("<script>location.replace('{url}')</script>", "/x');alert(1);('", 5)
	if strings.Contains(page, "/x');alert(1);('") {
		t.Fatalf("单引号未转义，存在注入: %s", page)
	}
}

// TestPurgeSkipsInFlightWrite 校验按域名刷新时不会删掉正在写入的对象目录。
func TestPurgeSkipsInFlightWrite(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 64<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	// 预置一个已完成对象，确保 PurgeDomain 有东西可删。
	done := Meta{URL: "/done.txt", Status: 200, Headers: map[string][]string{}}
	if err := cache.Put("1", cacheKey("/done.txt"), done, strings.NewReader("done"), 1<<20); err != nil {
		t.Fatal(err)
	}

	key := cacheKey("/inflight.txt")
	okey := objectKey("1", key)
	cache.markWriting(okey) // 模拟另一个请求正在写这个对象
	defer cache.unmarkWriting(okey)

	// 在索引里登记该对象（模拟已有一份旧副本正在被替换）。
	cache.idx.Store(okey, Meta{URL: "/inflight.txt", Status: 200, Size: 4})
	cache.entries.Add(1)
	cache.bytes.Add(4)

	if err := cache.PurgeDomain("1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("1", cacheKey("/done.txt")); ok {
		t.Fatal("已完成对象应被清除")
	}
	if _, ok := cache.idx.Load(okey); !ok {
		t.Fatal("正在写入的对象不应被清除")
	}
}
func TestPutEvictsOldestUntilFits(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 10<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	// 每个对象 4MB，总上限 10MB：最多容纳 2 个。
	put := func(uri string, size int) error {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}}
		return cache.Put("1", cacheKey(uri), meta, strings.NewReader(strings.Repeat("x", size)), 1<<30)
	}
	if err := put("/a", 4<<20); err != nil {
		t.Fatal(err)
	}
	// 通过 meta 时间戳无法直接排序，改用等待 + 修改文件时间模拟“旧”。
	oldBody := filepath.Join(cache.objectDir("1", cacheKey("/a")), "body")
	oldTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(oldBody, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := put("/b", 4<<20); err != nil {
		t.Fatal(err)
	}
	// 再写 4MB 会超限（12MB > 10MB），应淘汰最旧的 /a。
	if err := put("/c", 4<<20); err != nil {
		t.Fatalf("应通过淘汰腾出空间后成功写入: %v", err)
	}
	if _, ok := cache.Get("1", cacheKey("/a")); ok {
		t.Fatal("/a 是最旧对象，应被淘汰")
	}
	if _, ok := cache.Get("1", cacheKey("/b")); !ok {
		t.Fatal("/b 应保留")
	}
	if _, ok := cache.Get("1", cacheKey("/c")); !ok {
		t.Fatal("/c 应保留")
	}
	if _, total := cache.Stats(); total > 10<<20 {
		t.Fatalf("淘汰后总大小应在上限内，实际 %d", total)
	}
}

// TestPutRejectsObjectLargerThanTotal 校验单个对象大于总容量时直接拒绝，
// 不会清空整个缓存。
func TestPutRejectsObjectLargerThanTotal(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 8<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{URL: "/keep", Status: 200, Headers: map[string][]string{}}
	if err := cache.Put("1", cacheKey("/keep"), meta, strings.NewReader(strings.Repeat("k", 2<<20)), 1<<30); err != nil {
		t.Fatal(err)
	}

	// 试图写入 10MB（> 8MB 总容量）应失败，且已有对象不受影响。
	big := Meta{URL: "/big", Status: 200, Headers: map[string][]string{}}
	if err := cache.Put("1", cacheKey("/big"), big, strings.NewReader(strings.Repeat("b", 10<<20)), 1<<30); err == nil {
		t.Fatal("超过总容量的对象应写入失败")
	}
	if _, ok := cache.Get("1", cacheKey("/keep")); !ok {
		t.Fatal("写入失败不应淘汰已有对象")
	}
}

// TestPutReplacesSameKeyWithoutAccounting 校验同 key 覆盖不会重复累计大小。
func TestPutReplacesSameKeyWithoutAccounting(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 10<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{URL: "/a", Status: 200, Headers: map[string][]string{}}
	if err := cache.Put("1", cacheKey("/a"), meta, strings.NewReader(strings.Repeat("x", 3<<20)), 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := cache.Put("1", cacheKey("/a"), meta, strings.NewReader(strings.Repeat("y", 2<<20)), 1<<30); err != nil {
		t.Fatal(err)
	}
	entries, total := cache.Stats()
	if entries != 1 {
		t.Fatalf("覆盖后条目数应为 1，实际 %d", entries)
	}
	if total != 2<<20 {
		t.Fatalf("覆盖后大小应为 2MB，实际 %d", total)
	}
}
func TestCacheLimitsFromMaster(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 10<<30, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got := cache.MaxTotalBytes(); got != 10<<30 {
		t.Fatalf("默认总容量异常: %d", got)
	}
	if got := cache.MaxObjectBytes(); got != 0 {
		t.Fatalf("默认单文件上限应为 0（由本地配置决定），实际 %d", got)
	}

	cache.SetLimits(64<<20, 512<<20)
	if got := cache.MaxObjectBytes(); got != 64<<20 {
		t.Fatalf("单文件上限未生效: %d", got)
	}
	if got := cache.MaxTotalBytes(); got != 512<<20 {
		t.Fatalf("总容量上限未生效: %d", got)
	}

	// 主控改回 0 表示回落到本地默认值（文档承诺的行为），
	// 不能继续停留在上次下发的小限额。
	cache.SetLimits(0, 0)
	if got := cache.MaxObjectBytes(); got != 0 {
		t.Fatalf("0 应回落到本地单文件默认值，实际 %d", got)
	}
	if got := cache.MaxTotalBytes(); got != 10<<30 {
		t.Fatalf("0 应回落到本地总容量默认值，实际 %d", got)
	}

	// 本地配置了单文件上限时，0 回落到该本地上限。
	cache.SetLocalObjectLimit(8 << 20)
	cache.SetLimits(1<<20, 0)
	if got := cache.MaxObjectBytes(); got != 1<<20 {
		t.Fatalf("主控指定值应覆盖本地值: %d", got)
	}
	cache.SetLimits(0, 0)
	if got := cache.MaxObjectBytes(); got != 8<<20 {
		t.Fatalf("0 应回落到本地单文件上限，实际 %d", got)
	}
}

// TestCacheCleanupRespectsDynamicTotal 校验调小总容量后清理会淘汰超额对象。
func TestCacheCleanupRespectsDynamicTotal(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 10<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"/a.bin", "/b.bin", "/c.bin"} {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}, Size: 4 << 20}
		if err := cache.Put("1", cacheKey(uri), meta, strings.NewReader(strings.Repeat("x", 4<<20)), 8<<20); err != nil {
			t.Fatal(err)
		}
	}
	// 收紧到 5MB，只能保留 1 个对象。
	cache.SetLimits(0, 5<<20)
	cache.Cleanup()
	_, total := cache.Stats()
	if total > 5<<20 {
		t.Fatalf("清理后仍超过新上限: %d", total)
	}
}

// TestFetchRespectsDynamicObjectLimit 校验动态单文件上限影响超大对象判定。
func TestFetchRespectsDynamicObjectLimit(t *testing.T) {
	body := strings.Repeat("y", 3<<20) // 3MB
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 64<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	// 单文件上限设为 1MB，3MB 响应应流式透传且不缓存。
	cache.SetLimits(1<<20, 0)
	configs := NewConfigClient("n1", "t", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "k", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
	}}})
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 512, OriginTimeoutSec: 5}, "n1", cache, configs, &Stats{}, logger)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/big.bin", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != len(body) {
		t.Fatalf("超大对象应透传完整内容: %d / %d", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("X-Cdn-Oversize") != "1" {
		t.Fatal("应标注为超限透传")
	}
	if entries, _ := cache.Stats(); entries != 0 {
		t.Fatalf("超限对象不应缓存，实际 %d 条", entries)
	}
}
func TestPausedDomainReturnsTeapot(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.Paused = true
	h, _, _, _ := newGuardedHandler(t, st)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/index.html", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("暂停站点应返回 418，实际 %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("暂停站点不应返回页面，实际 %q", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "" {
		t.Fatalf("暂停站点不应声明 Content-Type，实际 %q", ct)
	}
}

// TestConfigSnapshotPersistedAcrossRestart 校验节点重启后可从本地快照恢复。
func TestConfigSnapshotPersistedAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	logger := log.New(io.Discard, "", 0)

	first := NewConfigClient("n1", "token", logger)
	first.SetCachePath(path)
	first.store(&model.Snapshot{
		Version: 7, ShieldKey: "k",
		Domains: []model.DomainConfig{{ID: 1, Name: "a.test", Origin: "http://127.0.0.1:2", DefaultTTL: 30}},
	})
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("配置快照应写入本地: %v", err)
	}

	// 模拟重启：新客户端只加载本地快照，不访问主控。
	restarted := NewConfigClient("n1", "token", logger)
	restarted.SetCachePath(path)
	if !restarted.LoadCached() {
		t.Fatal("应能从本地快照恢复配置")
	}
	if snap := restarted.Snapshot(); snap == nil || snap.Version != 7 {
		t.Fatalf("恢复的配置异常: %+v", snap)
	}
	if d := restarted.index().lookup("a.test"); d == nil || d.DefaultTTL != 30 {
		t.Fatalf("恢复后域名索引异常: %+v", d)
	}
	if restarted.ShieldKey() != "k" {
		t.Fatal("盾密钥应从快照恢复")
	}
}

// TestLoadCachedIgnoresCorruptFile 校验损坏或空的本地配置被忽略。
func TestLoadCachedIgnoresCorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	logger := log.New(io.Discard, "", 0)

	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewConfigClient("n1", "t", logger)
	c.SetCachePath(path)
	if c.LoadCached() {
		t.Fatal("损坏的配置文件应被忽略")
	}
	if c.Snapshot() != nil {
		t.Fatal("损坏配置不应生效")
	}

	// 空域名列表也视为无效，避免用空配置覆盖线上。
	if err := os.WriteFile(path, []byte(`{"version":1,"domains":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := NewConfigClient("n1", "t", logger)
	c2.SetCachePath(path)
	if c2.LoadCached() {
		t.Fatal("空配置不应被视为可用")
	}
}
func TestUnknownDomainReturnsTeapot(t *testing.T) {
	h, _, _, _ := newGuardedHandler(t, model.DefaultDomainSettings())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://not-bound.test/a", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("未绑定域名应返回 418，实际 %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("418 不应返回响应体，实际 %q", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "" {
		t.Fatalf("418 不应声明 Content-Type，实际 %q", ct)
	}
}

// TestHeadResponseKeepsContentLength 校验首次 HEAD 未命中时返回真实长度。
func TestHeadResponseKeepsContentLength(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "9")
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("hello cdn"))
		}
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("n1", "t", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "k", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
	}}})
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5}, "n1", cache, configs, &Stats{}, logger)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "http://static.test/a.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD 应返回 200，实际 %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != "9" {
		t.Fatalf("HEAD 应返回源站长度 9，实际 %q", got)
	}
}

// TestOversizeStreamsInsteadOfFailing 校验超过缓存上限的对象直接透传而不是 502。
func TestOversizeStreamsInsteadOfFailing(t *testing.T) {
	body := strings.Repeat("x", 2<<20) // 2MB
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 8<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("n1", "t", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "k", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
	}}})
	// 上限 1MB，响应 2MB。
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5}, "n1", cache, configs, &Stats{}, logger)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/big.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("超大对象应透传 200，实际 %d", rec.Code)
	}
	if got := rec.Body.Len(); got != len(body) {
		t.Fatalf("响应长度应为 %d，实际 %d", len(body), got)
	}
	if rec.Header().Get("X-Cdn-Oversize") != "1" {
		t.Fatalf("应标注超限透传，实际 %q", rec.Header().Get("X-Cdn-Oversize"))
	}
	// 不应进入缓存。
	if entries, _ := cache.Stats(); entries != 0 {
		t.Fatalf("超大对象不应缓存，缓存条目 %d", entries)
	}
	// 临时文件应清理。
	entries, err := os.ReadDir(filepath.Join(tmp, "tmp"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("残留临时文件 %d 个", len(entries))
	}
}
