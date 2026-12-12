package node

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	cryptoTLS "crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// Handler 是数据面 HTTP 处理器。
type Handler struct {
	cfg           config.Node
	nodeID        string
	cache         *Cache
	configs       *ConfigClient
	stats         *Stats
	origin        *http.Client // 基础回源客户端（websocket 兼容使用）
	originTimeout time.Duration
	// originClients 按 TLS 关键参数缓存回源客户端，见 originClient。
	originCache map[originTLSKey]*http.Client
	// wsTransports 按 TLS 关键参数缓存 WebSocket 反代 transport，见 wsTransport。
	wsTransports map[wsTLSKey]*http.Transport
	acmeClient   *http.Client
	rateLimit    *rateLimiter
	usage        *UsageTracker
	logs         *LogCollector
	shield       *shield
	shieldKey    atomic.Pointer[string] // 最近一次同步的集群盾密钥
	log          *log.Logger
	mu           sync.Mutex
	inflight     map[string]chan struct{}
}

// NewHandler 创建数据面处理器。
func NewHandler(cfg config.Node, nodeID string, cache *Cache, configs *ConfigClient, stats *Stats, logger *log.Logger) *Handler {
	timeout := time.Duration(cfg.OriginTimeoutSec) * time.Second
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
	}
	noRedirect := &http.Client{
		Timeout: timeout, Transport: transport,
		// 默认把重定向原样透传给客户端；配置 follow_redirect 时使用 follow 客户端。
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Handler{
		cfg: cfg, nodeID: nodeID, cache: cache, configs: configs, stats: stats, log: logger,
		inflight:      make(map[string]chan struct{}),
		origin:        noRedirect,
		originTimeout: timeout,
		originCache:   map[originTLSKey]*http.Client{},
		wsTransports:  map[wsTLSKey]*http.Transport{},
		acmeClient:    &http.Client{Timeout: 10 * time.Second},
		rateLimit:     newRateLimiter(),
		shield:        newShield(),
		usage:         NewUsageTracker(), logs: NewLogCollector(2048),
	}
}

// originTLSKey 是回源 http.Client 的缓存键。
//
// Go 连接池键（connectMethodKey）只含 proxy/scheme/addr，**不含 TLS SNI**：
// 同一回源地址、不同 Host 重写（不同 SNI）的请求若共用 transport，
// 会复用按另一个 SNI 建立的 TLS 连接，请求被发到源站错误的虚拟主机。
// 因此每个 SNI 一个 transport（独立连接池），SNI 固定写入 TLS 配置。
type originTLSKey struct {
	sni      string
	h2       bool
	insecure bool
	follow   bool
}

// makeOriginDialTLS 为回源 transport 生成 DialTLSContext。
//
// SNI/ServerName 固定为 sni（空则用目标地址的主机名，与 Go 默认一致）；
// 该 transport 的所有连接使用同一 SNI，与连接池键的划分一一对应。
// 设置 DialTLSContext 后 Go 会忽略 transport 的 TLSClientConfig，
// 因此忽略证书开关由闭包参数捕获；
// NextProtos 与 transport 的 HTTP/2 策略保持一致，避免
// 「协商出 h2 但 transport 不支持」的协议错配。
func makeOriginDialTLS(h2, insecure bool, sni string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg := &cryptoTLS.Config{InsecureSkipVerify: insecure}
		if sni != "" {
			cfg.ServerName = sni
		} else {
			cfg.ServerName = host
		}
		if h2 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		} else {
			cfg.NextProtos = []string{"http/1.1"}
		}
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		raw, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := cryptoTLS.Client(raw, cfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := conn.HandshakeContext(hsCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
}

var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true,
	"proxy-authorization": true, "te": true, "trailer": true,
	"transfer-encoding": true, "upgrade": true, "accept-encoding": true,
	"host": true, "if-none-match": true, "if-modified-since": true,
	"range": true, "if-range": true,
	"x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true,
}

var passHeaders = []string{
	"Content-Type", "Content-Encoding", "Content-Language", "Content-Disposition",
	"Cache-Control", "Expires", "ETag", "Last-Modified", "Vary", "Accept-Ranges",
	"Content-Range", "Set-Cookie",
	"Location", "Link", "Timing-Allow-Origin", "Content-Security-Policy",
	"Access-Control-Allow-Origin", "Access-Control-Allow-Headers",
	"Access-Control-Allow-Methods", "Access-Control-Expose-Headers",
	"Access-Control-Max-Age",
}

func pickHeaders(src http.Header) map[string][]string {
	out := make(map[string][]string)
	for _, name := range passHeaders {
		if values := src.Values(name); len(values) > 0 {
			out[name] = append([]string(nil), values...)
		}
	}
	return out
}

func hostOnly(raw string) string {
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// findDomain 先精确匹配站点，再匹配通配符站点（如 *.example.com）。
// 请求热路径使用 snapshotIndex.lookup，此函数仅供测试与兜底。
func findDomain(snap *model.Snapshot, host string) *model.DomainConfig {
	return buildSnapshotIndex(snap).lookup(host)
}

// matchPattern 兼容旧的 pattern 语法：前缀 /*、glob、regex:。
func matchPattern(pattern, requestPath string) bool {
	if strings.HasPrefix(pattern, "regex:") {
		re, err := compileCached(strings.TrimPrefix(pattern, "regex:"))
		return err == nil && re.MatchString(requestPath)
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/")
	}
	ok, err := path.Match(pattern, requestPath)
	return err == nil && ok
}

// inferMatchType 在规则无 type 时按 pattern 语法推断，兼容存量数据。
func inferMatchType(pattern string) string {
	switch {
	case strings.HasPrefix(pattern, "regex:"):
		return model.CacheMatchRegex
	case strings.HasSuffix(pattern, "/*"):
		return model.CacheMatchPrefix
	case strings.Contains(pattern, "*"):
		return model.CacheMatchGlob
	case strings.Contains(pattern, "=") || pattern == "":
		return model.CacheMatchParam
	default:
		return model.CacheMatchExact
	}
}

// matchSuffix 判断请求路径是否属于指定扩展名（逗号分隔，可带点）。
func matchSuffix(pattern, requestPath string) bool {
	ext := path.Ext(requestPath)
	if ext == "" {
		return false
	}
	for _, part := range strings.Split(pattern, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, ".") {
			p = "." + p
		}
		if strings.EqualFold(ext, p) {
			return true
		}
	}
	return false
}

// matchParam 匹配查询参数，支持：
//   - "debug"           仅判断参数存在
//   - "id=1"            参数等于指定值
//   - "id"              参数存在（多组用 & 连接，如 "a=1&b"）
func matchParam(pattern, rawQuery string) bool {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(pattern, "&") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if key, val, ok := strings.Cut(part, "="); ok {
			if !values.Has(key) {
				return false
			}
			if val != "" && !containsValue(values[key], val) {
				return false
			}
			continue
		}
		if !values.Has(part) {
			return false
		}
	}
	return true
}

func containsValue(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// matchCacheRule 判断一条缓存规则是否命中当前请求。
// requestPath 为未解码的路径，rawQuery 为原始查询串。
func matchCacheRule(rule model.RuleConfig, requestPath, rawQuery string) bool {
	matchType := rule.Type
	if matchType == "" {
		matchType = inferMatchType(rule.Pattern)
	}
	switch matchType {
	case model.CacheMatchAll:
		return true
	case model.CacheMatchHome:
		return requestPath == "/" || requestPath == "/index.html"
	case model.CacheMatchSuffix:
		return matchSuffix(rule.Pattern, requestPath)
	case model.CacheMatchPrefix:
		prefix := strings.TrimSuffix(strings.TrimSuffix(rule.Pattern, "*"), "/")
		if prefix == "" {
			return true
		}
		return requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/")
	case model.CacheMatchExact:
		return requestPath == rule.Pattern
	case model.CacheMatchGlob:
		ok, err := path.Match(rule.Pattern, requestPath)
		return err == nil && ok
	case model.CacheMatchRegex:
		pattern := strings.TrimPrefix(rule.Pattern, "regex:")
		re, err := compileCached(pattern)
		return err == nil && re.MatchString(requestPath)
	case model.CacheMatchParam:
		return matchParam(rule.Pattern, rawQuery)
	default:
		return matchPattern(rule.Pattern, requestPath)
	}
}

// ruleTTL 按优先级返回命中的缓存 TTL；没有命中返回默认值。
func ruleTTL(domain *model.DomainConfig, requestPath, rawQuery string) int {
	for _, rule := range domain.Rules {
		if matchCacheRule(rule, requestPath, rawQuery) {
			return rule.TTL
		}
	}
	return domain.DefaultTTL
}

// matchRedirectRule 返回第一条命中的站点重定向规则。
// 域名规则匹配请求 Host；URL 规则匹配 URL 路径，支持与缓存规则相同的 * 通配符语法。
func matchRedirectRule(r *http.Request, rules []model.RedirectRule) *model.RedirectRule {
	host := hostOnly(r.Host)
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled {
			continue
		}
		switch rule.MatchType {
		case "domain":
			if strings.EqualFold(host, strings.TrimSuffix(rule.MatchValue, ".")) {
				return rule
			}
		case "url":
			if matchPattern(rule.MatchValue, r.URL.Path) {
				return rule
			}
		}
	}
	return nil
}

// redirectLocation 生成最终跳转地址；保留参数时把原查询串合并到目标地址。
func redirectLocation(rule *model.RedirectRule, r *http.Request) string {
	if !rule.KeepQuery || r.URL.RawQuery == "" {
		return rule.TargetURL
	}
	u, err := url.Parse(rule.TargetURL)
	if err != nil {
		return rule.TargetURL
	}
	if u.RawQuery == "" {
		u.RawQuery = r.URL.RawQuery
	} else {
		u.RawQuery += "&" + r.URL.RawQuery
	}
	return u.String()
}

func cacheableStatus(code int) bool {
	switch code {
	case http.StatusOK, http.StatusNonAuthoritativeInfo, http.StatusNoContent,
		http.StatusMultipleChoices, http.StatusMovedPermanently, http.StatusNotFound,
		http.StatusMethodNotAllowed, http.StatusGone, http.StatusRequestURITooLong,
		http.StatusNotImplemented:
		return true
	default:
		return false
	}
}

// serveParams 携带一次请求中的加速配置与规则结果。
type serveParams struct {
	st          model.DomainSettings
	reqHeaders  map[string]string
	respHeaders map[string]string
	statusTTL   int
	browserTTL  int
	ctx         *requestContext
	domainName  string
	domainID    int64
}

func mergeHeaders(base map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// ServeHTTP 实现 http.Handler。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Xiaolan-CDN")
	h.stats.Requests.Add(1)
	if !methodAllowed(r.Method) {
		h.stats.Errors.Add(1)
		w.Header().Set("X-Cdn-Error", "method_not_allowed")
		http.Error(w, "仅支持 GET/HEAD 与 POST/PUT/PATCH/DELETE/OPTIONS", http.StatusMethodNotAllowed)
		return
	}
	// ACME HTTP-01 校验：应答随配置快照下发，节点本地直接返回，
	// 不再回源主控（节点不发起任何出站请求）。
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		if h.serveChallenge(w, r, path.Base(r.URL.Path)) {
			return
		}
		http.NotFound(w, r)
		return
	}
	idx := h.configs.index()
	if idx == nil {
		h.stats.Errors.Add(1)
		w.Header().Set("X-Cdn-Error", "config_not_ready")
		http.Error(w, "节点配置尚未就绪", http.StatusServiceUnavailable)
		return
	}
	domain := idx.lookup(hostOnly(r.Host))
	if domain == nil {
		// 域名不在本节点绑定范围内：返回 418 且不带响应体，不暴露任何信息。
		h.stats.Errors.Add(1)
		w.WriteHeader(http.StatusTeapot)
		return
	}
	st := domain.Settings
	ctx := newRequestContext(r)
	ctx.LogEnabled = st.AccessLog

	if domain.Paused || st.Paused {
		// 暂停的站点与未绑定域名同等对待：418 且不返回任何页面/信息。
		h.stats.Errors.Add(1)
		h.recordLog(domain.Name, ctx, http.StatusTeapot, "PAUSED", 0, "site_paused")
		w.WriteHeader(http.StatusTeapot)
		return
	}
	if st.TrafficLimitBytes > 0 && domain.TrafficUsed >= st.TrafficLimitBytes {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Cdn-Error", "quota_exceeded")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, quotaPage)
		}
		return
	}

	proto := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		proto = "https"
	}
	// 来自上游节点、且带有集群密钥签名的 L2 回源请求：安全策略与强制跳转已
	// 在边缘节点判决过。这里再执行一次 5 秒盾/频控/强制 HTTPS 会把挑战页或
	// 301 当成正常内容回给边缘，最终透传给用户，导致站点被 L2 网关"劫持"。
	viaL2 := isL2Hop(r, h.clusterKey())
	if st.ForceHTTPS && proto != "https" && !viaL2 {
		status := st.ForceHTTPSStatus
		if status != http.StatusMovedPermanently && status != http.StatusFound {
			status = http.StatusMovedPermanently
		}
		h.writeSimple(w, r, st, ctx, status, "",
			"redirect", map[string]string{"Location": "https://" + r.Host + r.URL.RequestURI()})
		return
	}

	// WebSocket 透传仍检查暂停、流量上限与强制 HTTPS，但跳过 5 秒盾、
	// 访问管控、频控、站点重定向、规则引擎和缓存，并在边缘节点直接回源。
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		p := serveParams{st: st, reqHeaders: mergeHeaders(st.RequestHeaders, nil),
			respHeaders: mergeHeaders(st.ResponseHeaders, nil), ctx: ctx,
			domainName: domain.Name, domainID: domain.ID}
		h.serveWebSocket(w, r, domain, p)
		return
	}

	// 透传模式保留站点暂停、流量上限、强制 HTTPS 与站点重定向检查；
	// 其余安全防护、规则匹配和缓存全部跳过，只做流式回源。
	if st.Passthrough {
		if !viaL2 {
			if rule := matchRedirectRule(r, domain.RedirectRules); rule != nil {
				status := rule.StatusCode
				if status != http.StatusMovedPermanently && status != http.StatusFound {
					status = http.StatusFound
				}
				h.writeSimple(w, r, st, ctx, status, "", "redirect",
					map[string]string{"Location": redirectLocation(rule, r)})
				h.recordLog(domain.Name, ctx, status, "redirect", 0, "redirect")
				return
			}
		}
		p := serveParams{
			st: st, reqHeaders: mergeHeaders(st.RequestHeaders, nil),
			respHeaders: mergeHeaders(st.ResponseHeaders, nil), ctx: ctx,
			domainName: domain.Name, domainID: domain.ID,
		}
		h.servePassthrough(w, r, domain, p)
		return
	}

	// 5 秒盾 Cookie 必须是 Secure。HTTP 请求下发 Secure Cookie 会被浏览器丢弃，
	// 反而造成无限挑战；因此盾开启时若当前不是 HTTPS，先 301 到 HTTPS。
	if st.FiveSecondShield && proto != "https" && !viaL2 {
		status := st.ForceHTTPSStatus
		if status != http.StatusMovedPermanently && status != http.StatusFound {
			status = http.StatusMovedPermanently
		}
		location := "https://" + r.Host + r.URL.RequestURI()
		h.writeSimple(w, r, st, ctx, status, "", "redirect", map[string]string{"Location": location})
		h.recordLog(domain.Name, ctx, status, "redirect", 0, "shield_https_redirect")
		return
	}

	// 5 秒盾：未通过校验的请求返回等待页，5 秒后自动带 Cookie 重试。
	// 密钥由主控下发并集群共享，多节点间 Cookie 可通用。
	if st.FiveSecondShield && !viaL2 {
		h.syncShieldKey()
		if !h.shield.allow(r, domain.Name) {
			p := serveParams{st: st, reqHeaders: st.RequestHeaders,
				respHeaders: map[string]string{}, ctx: ctx, domainName: domain.Name, domainID: domain.ID}
			h.serveShield(w, r, p)
			return
		}
	}

	// 安全防护：访问管控 / 频控。L2 回源请求跳过（边缘已执行）。
	sec := evalRules(domain.CdnRules, ctx, "security")
	if viaL2 {
		sec.deny = false
		sec.rateLimit = nil
	}
	if sec.deny {
		h.blockRequest(w, r, domain, ctx, "block")
		return
	}
	if sec.rateLimit != nil && !h.allowRateLimit(domain, ctx, sec.rateLimit) {
		h.blockRequest(w, r, domain, ctx, "rate_limit")
		return
	}
	// 站点级重定向：命中后直接返回，不再进入缓存、分路径回源或源站。
	// L2 回源请求由边缘节点执行，避免把跳转响应当作普通内容回传。
	if !viaL2 {
		if rule := matchRedirectRule(r, domain.RedirectRules); rule != nil {
			status := rule.StatusCode
			if status != http.StatusMovedPermanently && status != http.StatusFound {
				status = http.StatusFound
			}
			h.writeSimple(w, r, st, ctx, status, "", "redirect",
				map[string]string{"Location": redirectLocation(rule, r)})
			h.recordLog(domain.Name, ctx, status, "redirect", 0, "redirect")
			return
		}
	}

	// 非 GET/HEAD（写方法与预检）：直通源站，不缓存。
	// 访问管控 / 频控已在上面执行；分路径回源与 Host/SNI 规则在直通链路内
	// 复用（resolveOriginTarget / originSNIFor），保证与 GET 回源一致。
	// 规则引擎的 URL 改写/自定义应答只作用于 GET/HEAD，避免改变写请求语义。
	if !cacheLookupMethod(r.Method) {
		p := serveParams{st: st, reqHeaders: mergeHeaders(st.RequestHeaders, nil),
			respHeaders: mergeHeaders(st.ResponseHeaders, nil), ctx: ctx,
			domainName: domain.Name, domainID: domain.ID}
		h.servePassthrough(w, r, domain, p)
		return
	}

	// 规则引擎。
	out := evalRules(domain.CdnRules, ctx, "rewrite")
	if out.redirectURL != "" {
		if st.GuardRedirect {
			p := serveParams{st: st, reqHeaders: st.RequestHeaders,
				respHeaders: map[string]string{}, ctx: ctx, domainName: domain.Name, domainID: domain.ID}
			if h.guardRedirect(w, r, domain.Name, out.redirectStatus, out.redirectURL, p) {
				return
			}
		}
		h.writeSimple(w, r, st, ctx, out.redirectStatus, "",
			"redirect", map[string]string{"Location": out.redirectURL})
		return
	}
	if out.customStatus > 0 {
		h.writeSimple(w, r, st, ctx, out.customStatus, out.customBody, "custom", nil)
		return
	}

	req := r
	uri := r.URL.RequestURI()
	if out.rewritePath != "" {
		req = r.Clone(r.Context())
		u := *r.URL
		u.Path = out.rewritePath
		u.RawPath = ""
		req.URL = &u
		uri = req.URL.RequestURI()
	}
	keySource := uri
	if st.CacheKeyQuery == "ignore" {
		keySource = req.URL.Path
	}
	if st.CacheKeyCase == "insensitive" {
		keySource = strings.ToLower(keySource)
	}
	key := cacheKey(keySource)
	ttl := ruleTTL(domain, req.URL.Path, req.URL.RawQuery)
	if out.cacheTTL != nil {
		ttl = *out.cacheTTL
	}
	statusTTL := st.StatusTTL
	if out.statusTTL != nil {
		statusTTL = *out.statusTTL
	}
	browserTTL := st.BrowserTTL
	if out.browserTTL != nil {
		browserTTL = *out.browserTTL
	}
	p := serveParams{
		st: st, reqHeaders: mergeHeaders(st.RequestHeaders, out.reqHeaders),
		respHeaders: mergeHeaders(st.ResponseHeaders, out.respHeaders),
		statusTTL:   statusTTL, browserTTL: browserTTL, ctx: ctx,
		domainName: domain.Name, domainID: domain.ID,
	}

	domainKey := strconv.FormatInt(domain.ID, 10)
	if ttl <= 0 {
		h.serveBypass(w, req, domain, domainKey, key, p)
		return
	}
	flightKey := domainKey + ":" + key
	for attempt := 0; attempt < 3; attempt++ {
		entry, cached := h.cache.Get(domainKey, key)
		if cached && time.Now().Before(entry.Meta.ExpiresAt) {
			h.serveEntry(w, req, entry, "HIT", p)
			return
		}
		var prevExpiry time.Time
		if cached {
			prevExpiry = entry.Meta.ExpiresAt
		}
		// 未命中或已过期都先抢占单飞：过期对象若不加锁，会在过期瞬间
		// 被大量并发请求同时重校验/回源，形成回源风暴。
		wait, release, leader := h.acquire(flightKey)
		if leader {
			// 拿到领导权后重查一次：可能已有 leader 刚完成写入或续期。
			fresh, ok := h.cache.Get(domainKey, key)
			if ok && time.Now().Before(fresh.Meta.ExpiresAt) {
				release()
				h.serveEntry(w, req, fresh, "HIT", p)
				return
			}
			defer release()
			if ok {
				h.handleStale(w, req, domain, domainKey, key, fresh, ttl, p)
			} else {
				h.fetchAndServe(w, req, domain, domainKey, key, ttl, p)
			}
			return
		}
		// 跟随者等待 leader 完成；客户端取消则立即返回。
		select {
		case <-wait:
		case <-req.Context().Done():
			return
		}
		// leader 已经处理过一次但对象仍处于过期状态（例如回源失败或 304 后
		// 过期时间未前进）：此时直接复用陈旧内容，避免每个跟随者都重复回源。
		if after, ok := h.cache.Get(domainKey, key); ok &&
			after.Meta.ExpiresAt.Equal(prevExpiry) && h.canServeStale(r, after, p) {
			h.serveEntry(w, req, after, "STALE", p)
			return
		}
	}
	// 极端情况下（例如 leader 回源失败且未写缓存）由当前请求兜底回源。
	h.fetchAndServe(w, req, domain, domainKey, key, ttl, p)
}

// canServeStale 判断过期对象能否在陈旧窗口内直接返回。
func (h *Handler) canServeStale(r *http.Request, entry *Entry, p serveParams) bool {
	if entry == nil || r.Method == http.MethodHead {
		return false
	}
	window := h.staleWindow(p)
	if window <= 0 || time.Since(entry.Meta.StoredAt) > window {
		return false
	}
	return true
}

// acquire 返回等待通道、释放函数和是否为 leader。
// 非 leader 必须阻塞在 wait 上，直到 leader 完成回源并关闭通道。
func (h *Handler) acquire(key string) (wait <-chan struct{}, release func(), leader bool) {
	h.mu.Lock()
	if ch, ok := h.inflight[key]; ok {
		h.mu.Unlock()
		return ch, func() {}, false
	}
	ch := make(chan struct{})
	h.inflight[key] = ch
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.inflight, key)
		close(ch)
		h.mu.Unlock()
	}, true
}

// allowRateLimit 按安全规则里的 rate_limit 动作做固定窗口限流。
// 返回 false 表示本次请求应被拦截（同样会写入日志）。
func (h *Handler) allowRateLimit(domain *model.DomainConfig, ctx *requestContext, act *model.Action) bool {
	window := act.Window
	if window <= 0 {
		window = 10
	}
	threshold := act.Threshold
	if threshold <= 0 {
		threshold = 60
	}
	ban := act.Ban
	if ban <= 0 {
		ban = 120
	}
	feature := act.Key
	switch feature {
	case "", "ip":
		feature = ctx.IP
	case "path":
		feature = ctx.Path
	case "url":
		feature = ctx.URL
	}
	return h.rateLimit.allow(strconv.FormatInt(domain.ID, 10)+":"+feature, window, threshold, ban)
}

func (h *Handler) blockRequest(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig, ctx *requestContext, action string) {
	h.stats.Errors.Add(1)
	h.recordLog(domain.Name, ctx, http.StatusForbidden, "BLOCK", 0, action)
	body := blockPage
	if domain.Settings.CustomErrorPage != "" {
		body = domain.Settings.CustomErrorPage
	}
	h.writeSimple(w, r, domain.Settings, ctx, http.StatusForbidden, body, action, nil)
}

// hstsHeader 返回 HSTS 响应头；开启时按天换算 max-age，关闭时不发送。
func hstsHeader(st model.DomainSettings, https bool) string {
	if !https || !st.HSTS {
		return ""
	}
	days := st.HSTSMaxAgeDays
	if days <= 0 {
		days = 365
	}
	return "max-age=" + strconv.Itoa(days*86400)
}

func (h *Handler) writeSimple(w http.ResponseWriter, r *http.Request, st model.DomainSettings, ctx *requestContext,
	status int, body, cacheStatus string, extra map[string]string) {
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	// 站点级响应头同样要作用于规则应答、拦截页与强制跳转，
	// 否则「修改响应头」只在回源/缓存路径生效，行为不一致。
	for k, v := range st.ResponseHeaders {
		w.Header().Set(k, v)
	}
	if value := hstsHeader(st, r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")); value != "" {
		w.Header().Set("Strict-Transport-Security", value)
	}
	w.Header().Set("X-Cdn-Cache", cacheStatus)
	w.Header().Set("X-Cdn-Node", h.nodeID)
	w.WriteHeader(status)
	if r.Method != http.MethodHead && body != "" {
		n, _ := io.WriteString(w, body)
		h.stats.BytesSent.Add(int64(n))
	}
}

func (h *Handler) recordLog(domain string, ctx *requestContext, status int, cache string, bytes int64, action string) {
	if ctx == nil || !ctx.LogEnabled {
		return
	}
	// URL 记录完整地址（scheme://host + 请求 URI），便于直接复现请求；
	// Path 保留纯路径，供列表精简展示与旧数据兼容。
	fullURL := ctx.URL
	if ctx.Host != "" {
		fullURL = ctx.Scheme + "://" + ctx.Host + ctx.URL
	}
	h.logs.Push(model.AccessLogEntry{
		NodeID: h.nodeID, Domain: domain, IP: ctx.IP, Method: ctx.Method,
		Scheme: ctx.Scheme, Protocol: ctx.Protocol,
		URL: fullURL, Path: ctx.Path, Status: status, Cache: cache, Bytes: bytes,
		UA: ctx.UA, Referer: ctx.Referer, Action: action,
		Timestamp: time.Now(),
	})
}

// LogCollector 返回该处理器的日志收集器。
func (h *Handler) LogCollector() *LogCollector { return h.logs }

// syncShieldKey 在密钥变化时更新 Handler 的盾密钥（惰性同步，避免每个请求都写原子变量）。
func (h *Handler) syncShieldKey() {
	key := h.configs.ShieldKey()
	if key == "" {
		return
	}
	if prev := h.shieldKey.Load(); prev != nil && *prev == key {
		return
	}
	h.shield.set(key)
	h.shieldKey.Store(&key)
}

// UsageTracker 返回该处理器的用量收集器。
func (h *Handler) UsageTracker() *UsageTracker { return h.usage }

// staleWindow 返回陈旧内容可返回的最长时长。
func (h *Handler) staleWindow(p serveParams) time.Duration {
	if p.st.StaleEnabled && p.st.StaleWindowSec > 0 {
		return time.Duration(p.st.StaleWindowSec) * time.Second
	}
	if !p.st.StaleEnabled {
		return 0
	}
	return time.Duration(h.cfg.StaleWhileRevalidateSec) * time.Second
}

// serveStale 返回陈旧内容，并标注原因。
func (h *Handler) serveStale(w http.ResponseWriter, r *http.Request, entry *Entry, p serveParams, reason string) bool {
	if !h.canServeStale(r, entry, p) {
		return false
	}
	h.stats.Errors.Add(1)
	h.log.Printf("回退过时缓存 %s（%s）", p.ctx.URL, reason)
	h.serveEntry(w, r, entry, "STALE", p)
	return true
}

func (h *Handler) handleStale(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig,
	domainKey, key string, entry *Entry, ttl int, p serveParams) {
	// 缓存预刷新：即将过期时直接返回旧内容，后台异步刷新。
	if p.st.CachePrefetchSec > 0 && time.Until(entry.Meta.ExpiresAt) < time.Duration(p.st.CachePrefetchSec)*time.Second {
		go h.refreshBackground(domain, domainKey, key, r, ttl, p)
		h.serveEntry(w, r, entry, "STALE", p)
		return
	}
	staleOK := h.canServeStale(r, entry, p)
	// 没有校验器、超出陈旧窗口或 HEAD 请求：直接回源。
	if !staleOK && (entry.Meta.ETag == "" && entry.Meta.LastModified == "" || r.Method == http.MethodHead ||
		time.Since(entry.Meta.StoredAt) > h.staleWindow(p)) {
		h.fetchAndServe(w, r, domain, domainKey, key, ttl, p)
		return
	}

	// 有条件校验器时先做 304 校验，失败则回退过时缓存。
	if entry.Meta.ETag != "" || entry.Meta.LastModified != "" {
		res, err := h.fetchOrigin(w, r.Context(), domain, r, entry.Meta.ETag, entry.Meta.LastModified, p)
		if err != nil {
			if errors.Is(err, errStreamed) {
				return
			}
			if !h.serveStale(w, r, entry, p, "revalidate_error") {
				h.writeOriginError(w, r, err)
			}
			return
		}
		defer res.close()
		if res.status == http.StatusNotModified {
			if err := h.cache.Touch(domainKey, key, time.Now().Add(time.Duration(ttl)*time.Second)); err != nil {
				h.log.Printf("更新缓存元数据失败: %v", err)
			}
			h.stats.Revalidated.Add(1)
			entry.Meta.ExpiresAt = time.Now().Add(time.Duration(ttl) * time.Second)
			h.serveEntry(w, r, entry, "REVALIDATED", p)
			return
		}
		if res.status >= 500 {
			if !h.serveStale(w, r, entry, p, "origin_5xx") {
				h.serveFetched(w, r, res, nil, "EXPIRED", p)
			}
			return
		}
		hdr, stored := h.storeFetched(r, domainKey, key, res, ttl, p)
		if !stored {
			// 新内容不可缓存（如源站返回 no-store 或写入失败）时，继续提供旧内容。
			// 注意：此处响应尚未写出，才能安全地改为返回陈旧内容。
			if h.serveStale(w, r, entry, p, "store_failed") {
				return
			}
		}
		h.serveFetched(w, r, res, hdr, "EXPIRED", p)
		return
	}

	h.fetchAndServe(w, r, domain, domainKey, key, ttl, p)
}

// writeOriginError 在没有任何可用缓存时返回 502。
func (h *Handler) writeOriginError(w http.ResponseWriter, r *http.Request, err error) {
	h.stats.Errors.Add(1)
	h.log.Printf("回源失败 %s: %v", r.URL.RequestURI(), err)
	w.Header().Set("X-Cdn-Error", "origin_error")
	http.Error(w, "回源失败", http.StatusBadGateway)
}

// refreshBackground 后台刷新即将过期的缓存条目。
//
// 直接把客户端原始请求交给 fetchOrigin：分路径回源、参数忽略、Host 重写、
// TLS SNI 全部在 fetchOrigin/buildOriginRequest 内统一处理。
// 之前自行拼 target（主源站 + 路径）再交给 fetchOrigin 二次拼接，
// 源站地址带路径时会拼出双重路径（/base/base/foo），且绕过分路径回源规则。
func (h *Handler) refreshBackground(domain *model.DomainConfig, domainKey, key string, r *http.Request, ttl int, p serveParams) {
	uri := r.URL.RequestURI()
	if uri == "" {
		uri = "/"
	}
	res, err := h.fetchOrigin(nil, context.Background(), domain, r, "", "", p)
	if err != nil {
		// 后台刷新没有客户端可透传，超大对象或失败都直接放弃。
		return
	}
	defer res.close()
	if cacheableStatus(res.status) {
		meta := Meta{URL: uri, Status: res.status, Headers: pickHeaders(res.header),
			StoredAt: time.Now(), ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
			ETag: res.header.Get("ETag"), LastModified: res.header.Get("Last-Modified"), Size: res.size}
		if _, err := res.body.Seek(0, io.SeekStart); err == nil {
			_ = h.cache.Put(domainKey, key, meta, res.body, h.maxObjectBytes())
		}
	}
}

// maxObjectBytes 返回单文件缓存上限：优先主控下发的值，其次本地配置。
func (h *Handler) maxObjectBytes() int64 {
	if v := h.cache.MaxObjectBytes(); v > 0 {
		return v
	}
	return h.cfg.MaxObjectMB << 20
}

func (h *Handler) fetchAndServe(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig,
	domainKey, key string, ttl int, p serveParams) {
	res, err := h.fetchOrigin(w, r.Context(), domain, r, "", "", p)
	if err != nil {
		if errors.Is(err, errStreamed) {
			return // 响应已流式写给客户端
		}
		// 回源失败：若磁盘上仍有该对象的陈旧副本，优先返回它。
		if entry, ok := h.cache.Get(domainKey, key); ok && h.serveStale(w, r, entry, p, "origin_error") {
			return
		}
		h.writeOriginError(w, r, err)
		return
	}
	defer res.close()
	// X-Cdn-L2 由 serveFetched/serveBypass 内的 setL2Header 统一设置，
	// 这里不要再设一次：Header().Set 虽然幂等，但 serveBypass 路径会
	// 产生重复的同一个头（抓包能看到两行 X-Cdn-L2）。
	hdr, stored := h.storeFetched(r, domainKey, key, res, ttl, p)
	if !stored {
		// 新内容无法写入缓存（如 no-store 或磁盘错误）：若旧副本仍在窗口内则回退。
		// 响应尚未写出，回退不会产生重复 WriteHeader。
		if entry, ok := h.cache.Get(domainKey, key); ok && h.serveStale(w, r, entry, p, "store_failed") {
			return
		}
	}
	h.serveFetched(w, r, res, hdr, "MISS", p)
}

func (h *Handler) serveBypass(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig,
	domainKey, key string, p serveParams) {
	res, err := h.fetchOrigin(w, r.Context(), domain, r, "", "", p)
	if err != nil {
		if errors.Is(err, errStreamed) {
			return
		}
		if entry, ok := h.cache.Get(domainKey, key); ok && h.serveStale(w, r, entry, p, "origin_error") {
			return
		}
		h.log.Printf("回源失败（不缓存） %s: %v", r.URL.RequestURI(), err)
		h.stats.Errors.Add(1)
		w.Header().Set("X-Cdn-Error", "origin_error")
		http.Error(w, "回源失败", http.StatusBadGateway)
		return
	}
	defer res.close()
	setL2Header(w, res)
	h.stats.Misses.Add(1)
	h.writeResponse(w, r, res.status, responseHeaders(res), res.body, res.size, "BYPASS", 0, p)
}

// cacheLookupMethod 表示允许进入缓存读取链路的方法。
// HEAD 可以复用 GET 缓存；其它方法必须直接回源。
func cacheLookupMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// cacheStoreMethod 表示允许写入缓存的方法。
// HEAD 没有实体正文，不能把空响应体写成缓存对象；因此只缓存 GET 响应。
func cacheStoreMethod(method string) bool {
	return method == http.MethodGet
}

// cacheDecision 判断一次回源响应能否写入缓存。
// 返回 (是否可缓存, 生效 TTL)。
//
// 规则：
//   - 只有 GET 且状态码可缓存；
//   - 请求带 Authorization / Cookie 时默认不缓存（可能含用户私有数据，除非源站显式 public）；
//   - 响应 Cache-Control 含 no-store / private，或带 Set-Cookie / Vary:* 时不缓存；
//   - 非 200 响应用 status_ttl；status_ttl=0 表示“明确不缓存错误响应”，
//     而不是回退到默认 TTL（否则把 404 缓存一小时）。
func cacheDecision(r *http.Request, res *fetched, ttl, statusTTL int) (bool, int) {
	if !cacheStoreMethod(r.Method) || !cacheableStatus(res.status) {
		return false, 0
	}
	effectiveTTL := ttl
	if res.status != http.StatusOK {
		// status_ttl 为 0 时表示不缓存该类响应。
		if statusTTL <= 0 {
			return false, 0
		}
		effectiveTTL = statusTTL
	}
	if effectiveTTL <= 0 {
		return false, 0
	}
	cc := strings.ToLower(res.header.Get("Cache-Control"))
	// Set-Cookie 响应可能携带用户会话或个性化状态，任何情况下都不能缓存，
	// 即使源站同时声明 Cache-Control: public。
	if res.header.Get("Set-Cookie") != "" {
		return false, 0
	}
	public := strings.Contains(cc, "public")
	if !public {
		if strings.Contains(cc, "no-store") || strings.Contains(cc, "private") {
			return false, 0
		}
		if r.Header.Get("Authorization") != "" || hasForeignCookies(r) {
			return false, 0
		}
	}
	for _, vary := range res.header.Values("Vary") {
		v := strings.TrimSpace(strings.ToLower(vary))
		// Vary: * 永不缓存；其余 Vary 字段（Cookie/Authorization 等）会
		// 让同一 URL 的响应因请求头不同而不同，而当前 Key 不含这些维度，
		// 为避免串数据也一律不缓存。
		if v != "" && v != "accept-encoding" {
			return false, 0
		}
	}
	return true, effectiveTTL
}

// hasForeignCookies 判断请求是否携带业务 Cookie（排除 CDN 自身的控制 Cookie）。
//
// 5 秒盾会下发 cdn_guard、跳转防护会下发 cdn_hops。如果把它们也算作
// "带 Cookie 的请求"，开启 5 秒盾的站点将永远无法缓存任何内容，
// 因此这里只统计其它 Cookie。
func hasForeignCookies(r *http.Request) bool {
	header := r.Header.Get("Cookie")
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ";") {
		name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch name {
		case shieldCookie, "cdn_hops":
			continue
		case "":
			continue
		default:
			return true
		}
	}
	return false
}

// storeFetched 只负责把回源响应写入缓存，绝不写响应体。
// 返回缓存使用的响应头（与今后命中缓存时下发的头一致）；第二个返回值表示是否写入成功。
//
// 拆分的原因：写入失败（如源站 no-store、磁盘错误、对象超限）时，调用方仍有机会
// 改为返回磁盘上的旧副本。如果这里已经写出响应，再回退陈旧缓存就会产生
// "superfluous WriteHeader" 并把旧正文接在新正文之后，客户端拿到损坏内容。
func (h *Handler) storeFetched(r *http.Request, domainKey, key string, res *fetched, ttl int,
	p serveParams) (http.Header, bool) {
	canStore, effectiveTTL := cacheDecision(r, res, ttl, p.statusTTL)
	if !canStore {
		return nil, false
	}
	meta := Meta{
		URL: originalURI(r, p), Status: res.status, Headers: pickHeaders(res.header),
		StoredAt: time.Now(), ExpiresAt: time.Now().Add(time.Duration(effectiveTTL) * time.Second),
		ETag: res.header.Get("ETag"), LastModified: res.header.Get("Last-Modified"),
		Size: res.size,
	}
	// 把 L2 使用状态随缓存一起保存：命中缓存时不再回源，
	// 若不记录，监控就完全看不出这份内容是经 L2 还是直连源站拿到的。
	if res.l2 != "" {
		if meta.Headers == nil {
			meta.Headers = map[string][]string{}
		}
		meta.Headers["X-Cdn-L2"] = []string{res.l2}
	}
	if _, err := res.body.Seek(0, io.SeekStart); err != nil {
		return nil, false
	}
	if err := h.cache.Put(domainKey, key, meta, res.body, h.maxObjectBytes()); err != nil {
		h.log.Printf("写入缓存失败 %s: %v", r.URL.RequestURI(), err)
		return nil, false
	}
	return headersFromMap(meta.Headers), true
}

// serveFetched 把回源响应写给客户端。
// hdr 为 nil 时直接使用源站响应头（但仍会剔除 hop-by-hop 头）；
// 缓存命中路径传入的是精简后的头，保证 MISS 与后续 HIT 的响应头一致。
func (h *Handler) serveFetched(w http.ResponseWriter, r *http.Request, res *fetched, hdr http.Header,
	statusLabel string, p serveParams) {
	if _, err := res.body.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "回源内容不可读", http.StatusBadGateway)
		return
	}
	if hdr == nil {
		hdr = responseHeaders(res)
	}
	h.stats.Misses.Add(1)
	h.writeResponse(w, r, res.status, hdr, res.body, res.size, statusLabel, 0, p)
}

// originalURI 返回客户端原始请求 URI（用于按路径刷新匹配）。
//
// 规则引擎的 rewrite 会把请求路径改写成回源路径，写入缓存时若记录改写后的
// URI，用户在控制台按原始 URL 刷新就永远匹配不到该对象。
// serveParams.ctx 在进入规则引擎前已保存原始 URL。
func originalURI(r *http.Request, p serveParams) string {
	if p.ctx != nil && p.ctx.URL != "" {
		return p.ctx.URL
	}
	return r.URL.RequestURI()
}

// responseHeaders 复制源站响应头并剔除 hop-by-hop 头，避免把连接级头透传给客户端。
func responseHeaders(res *fetched) http.Header {
	hdr := res.header.Clone()
	for k := range hdr {
		if hopByHop[strings.ToLower(k)] {
			hdr.Del(k)
		}
	}
	return hdr
}

func headersFromMap(in map[string][]string) http.Header {
	out := make(http.Header, len(in))
	for k, values := range in {
		for _, v := range values {
			out.Add(k, v)
		}
	}
	return out
}

// l2HopHeader / l2HopSigHeader 标记“本请求来自上游节点并经 L2 转发”。
// 签名必须使用**集群共享密钥**（Snapshot.ShieldKey）而不是各节点自己的令牌，
// 否则边沿节点 A 签名的请求到 L2 节点 B 验签永远失败，防环形同虚设。
const (
	l2HopHeader    = "X-Cdn-L2-Hop"
	l2HopSigHeader = "X-Cdn-L2-Signature"
)

// clusterKey 返回用于节点间通信签名的集群共享密钥。
func (h *Handler) clusterKey() string { return h.configs.ShieldKey() }

// l2HopSignature 计算 L2 跳转标记的签名。
func l2HopSignature(token, host, uri string) string {
	if token == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(host + "|" + uri))
	return hex.EncodeToString(mac.Sum(nil))
}

// isL2Hop 校验请求是否确实由上游节点经 L2 转发而来。
func isL2Hop(r *http.Request, token string) bool {
	if r.Header.Get(l2HopHeader) == "" {
		return false
	}
	got := r.Header.Get(l2HopSigHeader)
	if token == "" || got == "" {
		return false
	}
	want := l2HopSignature(token, r.Host, r.URL.RequestURI())
	return hmac.Equal([]byte(got), []byte(want))
}

// originRouteMatch 匹配分路径回源规则，并返回命中前缀之后的剩余路径。
//
// 匹配对象是客户端 URL Path（不含 Query），规则按优先级从高到低扫描，
// 调用方命中第一条即停止。前缀语义带路径边界："/api" 与 "/api/" 等价，
// 匹配 "/api" 与 "/api/..."，不会匹配 "/apix"；兼容旧写法 "/api/*"。
// "regex:" 前缀使用正则匹配，路径改写时把正则匹配结束位置之后的路径作为 suffix。
func originRouteMatch(pattern, requestPath string) (suffix string, ok bool) {
	if strings.HasPrefix(pattern, "regex:") {
		re, err := compileCached(strings.TrimPrefix(pattern, "regex:"))
		if err != nil {
			return "", false
		}
		loc := re.FindStringIndex(requestPath)
		if loc == nil {
			return "", false
		}
		return requestPath[loc[1]:], true
	}
	prefix := strings.TrimSpace(pattern)
	prefix = strings.TrimSuffix(prefix, "/*")
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		return requestPath, true
	}
	if requestPath == prefix {
		return "", true
	}
	if strings.HasPrefix(requestPath, prefix+"/") {
		return requestPath[len(prefix):], true
	}
	return "", false
}

// originEndpoint 只保留回源地址的 scheme://host[:port]，忽略历史配置里可能存在的路径。
// 分路径回源的路径由 PathRewrite 单独生成，避免把旧地址中的路径重复拼进目标 URL。
func originEndpoint(base string) string {
	base = normalizeOriginBase(base)
	u, err := url.Parse(base)
	if err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return base
}

// originRouteMatches 是 originRouteMatch 的布尔封装，供测试与简单判断使用。
func originRouteMatches(pattern, requestPath string) bool {
	_, ok := originRouteMatch(pattern, requestPath)
	return ok
}

// normalizeOriginPath 保证路径以 / 开头，并折叠连续斜杠。
func normalizeOriginPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	var b strings.Builder
	b.Grow(len(p))
	prevSlash := false
	for _, ch := range p {
		if ch == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteRune(ch)
	}
	out := b.String()
	if out == "" {
		return "/"
	}
	return out
}

// joinOriginPath 把回源路径前缀与匹配后剩余路径拼起来，避免出现双斜杠。
func joinOriginPath(prefix, suffix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return normalizeOriginPath(suffix)
	}
	if suffix == "" {
		return normalizeOriginPath(prefix)
	}
	return normalizeOriginPath(strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(suffix, "/"))
}

// normalizeOriginBase 补全回源地址的协议并规整尾部斜杠。
//
// 主源站地址在创建域名时已校验必须带 http:// / https://，但历史数据与
// 早期版本的分路径回源没有校验：不带协议的地址直接拼接会让节点构造
// 回源请求失败（http.NewRequest 对相对 URL 报错），命中该源站的所有
// 路径都 502，而 "/" 走主源站正常——正是"除了 / 其它都不正常"的成因。
// 缺协议时默认按 http:// 处理（与节点配置里 host:port 的语义一致）。
func normalizeOriginBase(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return ""
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return "http://" + base
	}
	return base
}

type fetched struct {
	status int
	header http.Header
	body   *os.File
	size   int64
	spool  bool   // true 表示落盘的是完整响应（超限时由上游直接透传）
	l2     string // X-Cdn-L2 响应提示：used / fallback / fallback-error / 空
}

// close 关闭并删除回源临时文件。
// 所有拿到 *fetched 的调用方都必须 defer res.close()，否则临时文件会持续堆积。
func (f *fetched) close() {
	if f == nil || f.body == nil {
		return
	}
	name := f.body.Name()
	_ = f.body.Close()
	_ = os.Remove(name)
	f.body = nil
}

// discardFetched 立即清理不再使用的结果。
func discardFetched(f *fetched) { f.close() }

// l2Selection 描述域名配置的 L2 回源目标；reason 非空表示配置存在但不可用。
type l2Selection struct {
	target  string
	display string
	reason  string
}

// selectL2Origin 从配置快照中选出可用的 L2 节点，并在异常时给出可读原因。
func (h *Handler) selectL2Origin(r *http.Request, p serveParams) *l2Selection {
	if !p.st.L2Enabled || strings.TrimSpace(p.st.L2NodeID) == "" {
		return nil
	}
	// 上一跳已经过 L2，避免 L2 之间互相回源形成环路。
	// 该标记必须由节点用集群密钥签名，客户端无法伪造（否则加个头就能跳过 L2）。
	if isL2Hop(r, h.clusterKey()) {
		return nil
	}
	idx := h.configs.index()
	if idx == nil {
		return &l2Selection{reason: "配置快照未就绪"}
	}
	if n, ok := idx.nodes[p.st.L2NodeID]; ok {
		if n.ID == h.nodeID {
			return &l2Selection{display: n.DisplayLabel(), reason: "所选节点就是当前节点"}
		}
		if !n.IsL2 {
			return &l2Selection{display: n.DisplayLabel(), reason: "所选节点不是 L2 节点"}
		}
		if n.Status != "online" || strings.TrimSpace(n.Address) == "" {
			return &l2Selection{display: n.DisplayLabel(), reason: "节点离线或无可用地址"}
		}
		return &l2Selection{target: "http://" + strings.TrimSpace(n.Address), display: n.DisplayLabel()}
	}
	return &l2Selection{reason: "所选节点不存在"}
}

// sniHost 从 Host 重写值中取出 SNI 用的主机名（去端口）。
func sniHost(host string) string {
	if hs, _, err := net.SplitHostPort(host); err == nil {
		return hs
	}
	return host
}

// wsTLSKey 是 WebSocket 反代 transport 的缓存键。
type wsTLSKey struct {
	sni      string
	insecure bool
}

// wsTransport 为 WebSocket 反代构建专用 transport。
//
//   - 只协商 HTTP/1.1：WebSocket 升级（101）是 HTTP/1.1 语义，h2 上无法
//     完成 Upgrade（Go 不支持 WS over h2），因此不受站点 HTTP2Origin
//     设置影响，源站协商出 h2 会让反代直接失败；
//   - TLS SNI 跟随 Host 重写（strict SNI 源站与普通回源语义对齐）；
//   - 忽略证书跟随站点「HTTPS 回源忽略证书」设置；
//   - 同键共享连接池，池内 TLS 连接的 SNI 一致。
func (h *Handler) wsTransport(sni string, insecure bool) *http.Transport {
	key := wsTLSKey{sni: sni, insecure: insecure}
	h.mu.Lock()
	defer h.mu.Unlock()
	if t, ok := h.wsTransports[key]; ok {
		return t
	}
	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: h.originTimeout,
		DisableCompression:    true,
		// WS 升级必须走 HTTP/1.1：非 nil 空 map 关闭 h2 自动协商。
		TLSNextProto:    map[string]func(string, *cryptoTLS.Conn) http.RoundTripper{},
		TLSClientConfig: &cryptoTLS.Config{InsecureSkipVerify: insecure},
	}
	if sni != "" {
		t.TLSClientConfig.ServerName = sni
	}
	h.wsTransports[key] = t
	return t
}

// originClient 返回该请求应使用的回源客户端（按 TLS 关键参数缓存）。
//
// sni 为空表示 HTTPS 源站未做 Host 重写（SNI 用源站地址自身）或 HTTP 源站。
// 缓存按 sni/h2/insecure/follow 划分：同一键的请求共享一个连接池，
// 池内所有 TLS 连接的 SNI 一致，避免跨虚拟主机复用错误连接。
func (h *Handler) originClient(sni string, p serveParams) *http.Client {
	key := originTLSKey{sni: sni, h2: p.st.HTTP2Origin, insecure: p.st.OriginInsecure, follow: p.st.FollowRedirect}
	h.mu.Lock()
	defer h.mu.Unlock()
	if c, ok := h.originCache[key]; ok {
		return c
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: h.originTimeout,
		DisableCompression:    true,
	}
	if key.h2 {
		transport.ForceAttemptHTTP2 = true
	} else {
		// 禁用 HTTP/2 回源：TLSNextProto 设为非 nil 空 map 关闭自动协商。
		transport.TLSNextProto = map[string]func(string, *cryptoTLS.Conn) http.RoundTripper{}
	}
	transport.DialTLSContext = makeOriginDialTLS(key.h2, key.insecure, sni)
	client := &http.Client{Timeout: h.originTimeout, Transport: transport}
	if !key.follow {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	h.originCache[key] = client
	return client
}

func (h *Handler) buildOriginRequest(ctx context.Context, r *http.Request, target, hostRewrite string,
	viaL2 bool, ifNoneMatch, ifModifiedSince string, p serveParams) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if hopByHop[lower] || lower == strings.ToLower(l2HopHeader) || lower == strings.ToLower(l2HopSigHeader) {
			continue
		}
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	if ifModifiedSince != "" {
		req.Header.Set("If-Modified-Since", ifModifiedSince)
	}
	if r.Method == http.MethodHead {
		req.Method = http.MethodHead
	}
	req.Header.Set("X-Forwarded-Host", r.Host)
	proto := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		proto = "https"
	}
	req.Header.Set("X-Forwarded-Proto", proto)
	for k, v := range p.reqHeaders {
		req.Header.Set(k, v)
	}
	// 回源头必须在自定义请求头之后写入，确保内容始终是访问者 IP。
	setOriginClientIP(req, r)
	if viaL2 {
		// L2 节点按同一域名命中自己的配置与缓存，并带上可验证的跳转标记。
		// 签名必须基于**实际发给 L2 的** Host 与请求 URI：分路径回源可能改写路径、
		// 忽略参数也可能去掉查询串，若仍用客户端原始 URI 签名，L2 端验签必然失败，
		// 防环标记失效（L2 之间可能互相回源）。
		req.Host = p.domainName
		req.Header.Set(l2HopHeader, "1")
		req.Header.Set(l2HopSigHeader, l2HopSignature(h.clusterKey(), req.Host, req.URL.RequestURI()))
	} else if hostRewrite != "" {
		req.Host = hostRewrite
	} else {
		// 未配置 Host 重写：回源 Host 使用客户端访问的域名（浏览器直连
		// 源站的语义），源站按 Host 分流到对应站点。TLS SNI 同步跟随
		// 访问域名（见 fetchOrigin），Host 与 SNI 保持一致。
		// 需要按源站地址发送 Host 时，在「回源配置」填写 Host 重写。
		req.Host = r.Host
	}
	return req, nil
}

var (
	// errStreamed 表示响应已经直接写给客户端（超大对象流式透传），调用方无需再处理。
	errStreamed = errors.New("response streamed")
	// errOversizeNoWriter 表示对象超过缓存上限且没有可写客户端（如后台刷新）。
	errOversizeNoWriter = errors.New("object exceeds cache limit")
)

// fetchOnce 拉取源站响应。
// 对象超过 MaxObjectMB 时不再报错，而是先落一小段到临时文件，
// 再把已读部分与剩余流直接写给客户端（不缓存），避免大文件无法分发。
func (h *Handler) fetchOnce(req *http.Request, client *http.Client, w http.ResponseWriter, r *http.Request, p serveParams) (*fetched, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	tmpDir := filepath.Join(h.cfg.DataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(tmpDir, "origin-*.body")
	if err != nil {
		return nil, err
	}
	// 单文件上限由主控下发（cache.MaxObjectBytes），未配置时回退本地配置。
	maxBytes := h.cache.MaxObjectBytes()
	if maxBytes <= 0 {
		maxBytes = h.cfg.MaxObjectMB << 20
	}
	// maxBytes <= 0 表示不限制：此时不能用 LimitReader(..., maxBytes+1)，
	// 否则 maxBytes+1 会溢出成负数并读到空响应。
	var written int64
	if maxBytes > 0 {
		written, err = io.Copy(tmp, io.LimitReader(resp.Body, maxBytes+1))
	} else {
		written, err = io.Copy(tmp, resp.Body)
	}
	if err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, err
	}
	if maxBytes > 0 && written > maxBytes {
		if w == nil || r == nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return nil, errOversizeNoWriter
		}
		// 超出缓存上限：流式透传，不进入缓存。
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			return nil, err
		}
		h.streamOversize(w, r, resp, tmp, p)
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, errStreamed
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return nil, err
	}
	return &fetched{status: resp.StatusCode, header: resp.Header.Clone(), body: tmp, size: written}, nil
}

// streamOversize 把已读取的片段与源站剩余内容直接写给客户端。
func (h *Handler) streamOversize(w http.ResponseWriter, r *http.Request, resp *http.Response, first *os.File, p serveParams) {
	hdr := resp.Header.Clone()
	for k := range hdr {
		if hopByHop[strings.ToLower(k)] {
			hdr.Del(k)
		}
	}
	if p.st.HSTS {
		if v := hstsHeader(p.st, r.TLS != nil); v != "" {
			hdr.Set("Strict-Transport-Security", v)
		}
	}
	for k, v := range p.respHeaders {
		hdr.Set(k, v)
	}
	hdr.Set("X-Cdn-Cache", "BYPASS")
	hdr.Set("X-Cdn-Node", h.nodeID)
	hdr.Set("X-Cdn-Oversize", "1")
	h.stats.Misses.Add(1)

	// 客户端断开时尽早结束。
	done := make(chan struct{})
	go func() {
		select {
		case <-r.Context().Done():
			_ = resp.Body.Close()
		case <-done:
		}
	}()
	defer close(done)

	for k, values := range hdr {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	n, _ := io.Copy(w, first)
	h.stats.BytesSent.Add(n)
	if p.ctx != nil {
		h.usage.Add(p.domainID, n)
	}
	rest, _ := io.Copy(w, resp.Body)
	h.stats.BytesSent.Add(rest)
	if p.ctx != nil {
		h.usage.Add(p.domainID, rest)
	}
	h.stats.OriginBytes.Add(rest)
	if p.ctx != nil {
		h.recordLog(p.domainName, p.ctx, resp.StatusCode, "BYPASS", n+rest, "-")
	}
}

func setL2Header(w http.ResponseWriter, res *fetched) {
	if res != nil && res.l2 != "" {
		w.Header().Set("X-Cdn-L2", res.l2)
	}
}

// resolveOriginTarget 计算回源基址、Host 重写与请求 URI。
//
// 供普通回源（fetchOrigin）与直通回源（servePassthrough）共用：
// 分路径回源匹配、参数忽略与路径改写在两条链路上必须完全一致。
func resolveOriginTarget(domain *model.DomainConfig, r *http.Request, p serveParams) (originBase, hostRewrite, uri string) {
	keepQuery := p.st.OriginParams != "ignore"
	requestPath := r.URL.Path
	if requestPath == "" {
		requestPath = "/"
	}
	uri = requestPath
	if keepQuery && r.URL.RawQuery != "" {
		uri = requestPath + "?" + r.URL.RawQuery
	}
	originBase = domain.Origin
	hostRewrite = p.st.HostRewrite
	for i := range domain.OriginRoutes {
		route := &domain.OriginRoutes[i]
		if !route.Enabled {
			continue
		}
		suffix, matched := originRouteMatch(route.PathPattern, requestPath)
		if !matched {
			continue
		}
		if route.Origin != "" {
			originBase = originEndpoint(route.Origin)
		}
		// 命中规则后，未配置回源 Host 时使用访问者的 Host；
		// 不沿用域名级的全局 HostRewrite，符合分路径规则的独立语义。
		hostRewrite = route.HostRewrite
		if route.PathRewrite != "" {
			rewritten := route.PathRewrite
			if strings.Contains(rewritten, "{path}") {
				rewritten = strings.ReplaceAll(rewritten, "{path}", requestPath)
			} else {
				rewritten = joinOriginPath(rewritten, suffix)
			}
			uri = normalizeOriginPath(rewritten)
			if keepQuery && r.URL.RawQuery != "" {
				uri += "?" + r.URL.RawQuery
			}
		}
		break
	}
	if uri == "" {
		uri = "/"
	}
	return originBase, hostRewrite, uri
}

// originSNIFor 计算 HTTPS 回源的 TLS SNI：未配置 Host 重写时用客户端访问的
// Host，配置了重写（域名级/分路径）则用重写域名——SNI 在握手阶段发送，
// 与回源 Host 头保持一致，源站按虚拟主机路由（strict SNI）时才能命中。
// HTTP 源站不涉及 TLS。
func originSNIFor(r *http.Request, originBase, hostRewrite string) string {
	if !strings.HasPrefix(strings.ToLower(originBase), "https://") {
		return ""
	}
	if hostRewrite != "" {
		return sniHost(hostRewrite)
	}
	return hostOnly(r.Host)
}

func (h *Handler) fetchOrigin(w http.ResponseWriter, ctx context.Context, domain *model.DomainConfig, r *http.Request,
	ifNoneMatch, ifModifiedSince string, p serveParams) (*fetched, error) {
	originBase, hostRewrite, uri := resolveOriginTarget(domain, r, p)
	client := h.originClient(originSNIFor(r, originBase, hostRewrite), p)
	l2Header := ""

	if l2 := h.selectL2Origin(r, p); l2 != nil {
		if l2.reason != "" {
			h.log.Printf("L2 回源跳过，直接回源源站: 域名=%s 路径=%s L2节点=%s 原因=%s",
				domain.Name, uri, l2.display, l2.reason)
			l2Header = "fallback"
		} else {
			h.log.Printf("L2 回源: 域名=%s 路径=%s L2节点=%s 目标=%s", domain.Name, uri, l2.display, l2.target)
			l2Req, err := h.buildOriginRequest(ctx, r, strings.TrimRight(l2.target, "/")+uri, "",
				true, ifNoneMatch, ifModifiedSince, p)
			if err != nil {
				return nil, err
			}
			res, err := h.fetchOnce(l2Req, client, w, r, p)
			switch {
			case errors.Is(err, errStreamed):
				return nil, err
			case err != nil:
				h.log.Printf("L2 回源失败，回退源站: 域名=%s L2节点=%s 错误=%v", domain.Name, l2.display, err)
				l2Header = "fallback-error"
			case res.status >= 500:
				h.log.Printf("L2 回源失败，回退源站: 域名=%s L2节点=%s 状态=%d", domain.Name, l2.display, res.status)
				discardFetched(res)
				l2Header = "fallback-error"
			default:
				res.l2 = "used"
				return res, nil
			}
		}
	}

	req, err := h.buildOriginRequest(ctx, r, normalizeOriginBase(originBase)+uri, hostRewrite,
		false, ifNoneMatch, ifModifiedSince, p)
	if err != nil {
		return nil, err
	}
	res, err := h.fetchOnce(req, client, w, r, p)
	if err != nil {
		return nil, err
	}
	res.l2 = l2Header
	return res, nil
}

func (h *Handler) serveEntry(w http.ResponseWriter, r *http.Request, entry *Entry, cacheStatus string, p serveParams) {
	if clientNotModified(r, entry.Meta) {
		hdr := make(http.Header)
		for _, name := range []string{"ETag", "Cache-Control", "Expires", "Set-Cookie"} {
			if v := entry.Meta.Headers[name]; len(v) > 0 {
				hdr[name] = v
			}
		}
		h.applyCommon(w, hdr, cacheStatus, 0, p.st.HTTP3)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.stats.Hits.Add(1)
	f, err := os.Open(entry.BodyPath)
	if err != nil {
		h.stats.Errors.Add(1)
		http.Error(w, "缓存文件丢失", http.StatusBadGateway)
		return
	}
	defer f.Close()
	age := int64(0)
	if d := time.Since(entry.Meta.StoredAt); d > 0 {
		age = int64(d.Seconds())
	}
	hdr := headersFromMap(entry.Meta.Headers)
	// 缓存里保存的 X-Cdn-L2 是「这份内容当初怎么拿到的」的历史事实。
	// 但 L2 配置可能在缓存有效期内被改掉（开启/关闭/换节点），
	// 直接把历史值当当前状态返回会让监控长期看到错误信息。
	// 这里按当前配置重新标注：
	//   - 当前未启用 L2 或已清除 → 不再声称 used；
	//   - 当前有可用的 L2 → 只有当初确实经 L2 才保留 used。
	switch {
	case !p.st.L2Enabled || strings.TrimSpace(p.st.L2NodeID) == "":
		hdr.Del("X-Cdn-L2")
	case hdr.Get("X-Cdn-L2") == "used":
		// 历史事实与当前配置一致，保留。
	default:
		// 当初没走 L2（或走了但失败）而现在配置了 L2：
		// 命中缓存不产生新的 L2 交互，不能谎称 used，标记为缓存命中。
		delete(hdr, "X-Cdn-L2")
	}
	h.writeResponse(w, r, entry.Meta.Status, hdr, f, entry.Meta.Size, cacheStatus, age, p)
}

func clientNotModified(r *http.Request, meta Meta) bool {
	if inm := r.Header.Get("If-None-Match"); inm != "" && meta.ETag != "" {
		if inm == "*" || strings.Contains(inm, meta.ETag) {
			return true
		}
	}
	if ims := r.Header.Get("If-Modified-Since"); ims != "" && meta.LastModified != "" {
		t1, err1 := http.ParseTime(ims)
		t2, err2 := http.ParseTime(meta.LastModified)
		if err1 == nil && err2 == nil && !t2.Truncate(time.Second).After(t1) {
			return true
		}
	}
	return false
}

func (h *Handler) applyCommon(w http.ResponseWriter, hdr http.Header, cacheStatus string, age int64, http3Enabled bool) {
	for name, values := range hdr {
		for _, v := range values {
			w.Header().Add(name, v)
		}
	}
	w.Header().Set("X-Cdn-Cache", cacheStatus)
	w.Header().Set("X-Cdn-Node", h.nodeID)
	w.Header().Set("Server", "Xiaolan-CDN")
	if http3Enabled {
		_, port, err := net.SplitHostPort(h.cfg.HTTPSAddr)
		if err != nil || port == "" {
			port = "443"
		}
		w.Header().Set("Alt-Svc", "h3=\""+port+"\"; ma=86400")
	}
	if age > 0 {
		w.Header().Set("Age", strconv.FormatInt(age, 10))
	}
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func compressible(contentType string) bool {
	ct := strings.ToLower(contentType)
	for _, prefix := range []string{"text/", "application/javascript", "application/x-javascript",
		"application/json", "application/xml", "application/xhtml+xml", "image/svg+xml", "application/rss+xml"} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

func (h *Handler) writeResponse(w http.ResponseWriter, r *http.Request, status int, hdr http.Header,
	body io.ReaderAt, size int64, cacheStatus string, age int64, p serveParams) {
	start, end := int64(0), size-1
	code := status
	if rng := r.Header.Get("Range"); rng != "" && status == http.StatusOK {
		s, e, ok := parseRange(rng, size)
		if !ok {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
			w.Header().Set("X-Cdn-Cache", cacheStatus)
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		start, end, code = s, e, http.StatusPartialContent
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	}
	if hdr == nil {
		hdr = make(http.Header)
	}
	// 302 跳转防护：源站或规则产生的 3xx 只允许同域、有限层级跳转。
	if p.st.GuardRedirect && code >= 300 && code < 400 {
		loc := hdr.Get("Location")
		if loc == "" || !h.redirectAllowed(r, p.domainName, loc, p.st.GuardMaxHops) {
			h.stats.Errors.Add(1)
			h.recordLog(p.domainName, p.ctx, http.StatusForbidden, "BLOCK", 0, "redirect_blocked")
			w.Header().Set("X-Cdn-Guard", "redirect_blocked")
			h.writeSimple(w, r, p.st, p.ctx, http.StatusForbidden, blockPage, "BLOCK", nil)
			return
		}
		// 放行的源站跳转同样要累加层级，否则 guard_max_hops 对
		// 源站 3xx 链完全不生效（只校验了目标，没有计数）。
		bumpHops(w, r, p.st.GuardMaxHops)
		hdr.Set("X-Cdn-Guard", "redirect")
	}
	// 自定义错误页面替换响应正文。
	if code >= 400 && p.st.CustomErrorPage != "" {
		body = bytes.NewReader([]byte(p.st.CustomErrorPage))
		size = int64(len(p.st.CustomErrorPage))
		start, end = 0, size-1
		hdr.Set("Content-Type", "text/html; charset=utf-8")
	}
	// 浏览器缓存 TTL 不应覆盖源站显式声明的 no-cache/no-store/private 等指令。
	originCC := strings.ToLower(hdr.Get("Cache-Control"))
	if p.browserTTL > 0 && !strings.Contains(originCC, "no-cache") &&
		!strings.Contains(originCC, "no-store") && !strings.Contains(originCC, "private") {
		hdr.Set("Cache-Control", "max-age="+strconv.Itoa(p.browserTTL))
	}
	if value := hstsHeader(p.st, r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")); value != "" {
		hdr.Set("Strict-Transport-Security", value)
	} else {
		// 关闭 HSTS 时移除上游可能带回的旧头，避免沿用历史配置。
		hdr.Del("Strict-Transport-Security")
	}
	for k, v := range p.respHeaders {
		hdr.Set(k, v)
	}
	doGzip := p.st.Gzip && code == http.StatusOK && r.Header.Get("Range") == "" &&
		hdr.Get("Content-Encoding") == "" && compressible(hdr.Get("Content-Type")) &&
		strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip") && size > 0
	// HEAD 回源时源站不返回正文，实际长度在响应的 Content-Length 中；
	// 这里在写入前先保留原始 Content-Length，size=0 时用它兜底。
	originLength := hdr.Get("Content-Length")
	hdr.Del("Content-Length")
	if size > 0 && !doGzip {
		hdr.Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	} else if size <= 0 && originLength != "" && !doGzip && code != http.StatusNoContent {
		// 首次 HEAD：body 为空但源站声明了长度，按原值返回。
		hdr.Set("Content-Length", originLength)
	}
	hdr.Set("Accept-Ranges", "bytes")
	if doGzip {
		hdr.Set("Content-Encoding", "gzip")
		hdr.Add("Vary", "Accept-Encoding")
	}
	h.applyCommon(w, hdr, cacheStatus, age, p.st.HTTP3)
	w.WriteHeader(code)
	written := int64(0)
	if r.Method != http.MethodHead && body != nil && code != http.StatusNoContent &&
		code != http.StatusNotModified && code != http.StatusRequestedRangeNotSatisfiable && start <= end {
		section := io.NewSectionReader(body, start, end-start+1)
		if doGzip {
			cw := &countingWriter{w: w}
			gz := gzip.NewWriter(cw)
			_, _ = io.Copy(gz, section)
			_ = gz.Close()
			written = cw.n
		} else {
			cw := &countingWriter{w: w}
			_, _ = io.Copy(cw, section)
			written = cw.n
		}
	}
	h.stats.BytesSent.Add(written)
	h.usage.Add(p.domainID, written)
	if cacheStatus != "HIT" && cacheStatus != "STALE" && cacheStatus != "REVALIDATED" {
		h.stats.OriginBytes.Add(written)
	}
	if p.ctx != nil {
		h.recordLog(p.domainName, p.ctx, code, cacheStatus, written, "-")
	}
}

func parseRange(value string, size int64) (int64, int64, bool) {
	if !strings.HasPrefix(value, "bytes=") || size <= 0 {
		return 0, 0, false
	}
	spec := strings.TrimSpace(strings.Split(strings.TrimPrefix(value, "bytes="), ",")[0])
	if strings.HasPrefix(spec, "-") {
		suffix, err := strconv.ParseInt(spec[1:], 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false
		}
		start := size - suffix
		if start < 0 {
			start = 0
		}
		return start, size - 1, true
	}
	parts := strings.SplitN(spec, "-", 2)
	start, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false
	}
	end := size - 1
	if len(parts) == 2 && parts[1] != "" {
		end, err = strconv.ParseInt(parts[1], 10, 64)
		if err != nil || end < start {
			return 0, 0, false
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end, true
}
