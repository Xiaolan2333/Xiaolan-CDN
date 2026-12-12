package node

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// 5 秒盾：首次访问返回 503 + 延时刷新页面，浏览器等待 5 秒后自动带令牌重试，
// 通过后写入 HMAC 签名的 Cookie，在有效期内不再拦截。
//
// 302 跳转防护：对源站返回的 3xx 只允许同域跳转与有限层级，
// 阻止被利用做开放重定向或跳转链攻击；同时用 Cookie 记录已处理跳转次数，
// 避免重定向循环。

const shieldCookie = "cdn_guard"

// shieldWaitSec 是 5 秒盾要求客户端等待的秒数。
// Cookie 里记录签发时间，未满该时长前一律视为未通过，
// 防止脚本拿到 503 响应后立刻重试绕过等待。
const shieldWaitSec = 5

// shieldCookieTTL 是 5 秒盾验证 Cookie 的签名有效期上限。
const shieldCookieTTL = 24 * time.Hour

type shield struct {
	secret atomic.Pointer[[]byte]
	// now 是可注入的时钟，nil 表示 time.Now；测试用它在不等待真实 5 秒的情况下推进时间。
	now func() time.Time
}

func (s *shield) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// shardKey 是集群共享的 5 秒盾签名密钥，由主控生成并随配置下发。
// 多节点部署时必须共享同一密钥，否则客户端在 A 节点通过验证后，
// 请求被调度到 B 节点会因验签失败而再次被挑战，形成死循环。
type shieldSecret []byte

func newShield() *shield {
	s := &shield{}
	s.set("")
	return s
}

// set 更新密钥；传入空值表示尚未获得集群密钥。
func (s *shield) set(secret string) {
	var key []byte
	if secret != "" {
		key = []byte(secret)
	}
	s.secret.Store(&key)
}

func (s *shield) key() []byte {
	p := s.secret.Load()
	if p == nil {
		return nil
	}
	return *p
}

// sign 对 host|ip|issued|exp 做 HMAC。issued 是签发时间，
// 用于强制客户端真正等待 shieldWaitSec 秒后才能通过。
func (s *shield) sign(host, ip string, issued, exp int64) string {
	key := s.key()
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(host + "|" + ip + "|" + strconv.FormatInt(issued, 10) + "|" + strconv.FormatInt(exp, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

// allow 判断请求是否已通过 5 秒盾校验。
// 除验签与过期检查外，还要求距签发时间已满 shieldWaitSec 秒，
// 否则自动化客户端可以立即重试跳过等待，盾就失去意义。
func (s *shield) allow(r *http.Request, host string) bool {
	if len(s.key()) == 0 {
		// 尚未拿到集群密钥时不信任任何 Cookie，按未通过处理。
		return false
	}
	c, err := r.Cookie(shieldCookie)
	if err != nil {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return false
	}
	// 兼容值为 issued.exp.sig，解析失败即视为无效。
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false
	}
	now := s.clock().Unix()
	if exp < now {
		return false
	}
	if now < issued+shieldWaitSec {
		// 还没等满挑战时长。
		return false
	}
	return hmac.Equal([]byte(parts[2]), []byte(s.sign(host, clientIP(r), issued, exp)))
}

// pass 为通过校验的请求下发 Cookie。issued 记录签发时间，
// allow 会拒绝签发后未满 shieldWaitSec 秒的 Cookie。
func (s *shield) pass(w http.ResponseWriter, r *http.Request, host string, ttl time.Duration) {
	if ttl <= 0 || ttl > shieldCookieTTL {
		ttl = shieldCookieTTL
	}
	now := s.clock()
	issued := now.Unix()
	exp := now.Add(ttl).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     shieldCookie,
		Value:    strconv.FormatInt(issued, 10) + "." + strconv.FormatInt(exp, 10) + "." + s.sign(host, clientIP(r), issued, exp),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
		Secure:   true,
	})
}

// setOriginClientIP 把回源请求的 X-Forwarded-For 设置为真实访问者 IP。
// 不使用客户端原始 XFF，避免伪造；来源经过可信代理时由 clientIP 解析。
// clientIP 返回真实客户端 IP。
// 只有在请求来自可信代理（本机/内网或配置的前缀）时才使用 X-Forwarded-For，
// 并取最右侧的非可信地址；否则直接使用连接地址，防止伪造 XFF 绕过限流与盾。
func setOriginClientIP(dst, src *http.Request) {
	if dst == nil || src == nil {
		return
	}
	if ip := clientIP(src); ip != "" {
		dst.Header.Set("X-Forwarded-For", ip)
	}
}

func clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if !trustedProxy(remote) {
		return remote
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remote
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" {
			continue
		}
		if !trustedProxy(ip) {
			return ip
		}
	}
	return strings.TrimSpace(parts[0])
}

// trustedProxy 判断地址是否属于可信代理（本机回环与私有网段）。
// 公网部署如前置负载均衡，应把 LB 网段加入 CDN_TRUSTED_PROXIES。
func trustedProxy(ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return true
	}
	for _, cidr := range extraTrustedProxies() {
		if cidr.Contains(addr) {
			return true
		}
	}
	return false
}

var trustedProxyOnce atomic.Value // []*net.IPNet

func extraTrustedProxies() []*net.IPNet {
	if v := trustedProxyOnce.Load(); v != nil {
		return v.([]*net.IPNet)
	}
	var nets []*net.IPNet
	for _, item := range strings.Split(os.Getenv("CDN_TRUSTED_PROXIES"), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			if ip := net.ParseIP(item); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if _, n, err := net.ParseCIDR(item); err == nil {
			nets = append(nets, n)
		}
	}
	trustedProxyOnce.Store(nets)
	return nets
}

// defaultShieldPage 是 5 秒盾的默认等待页：5 秒后自动跳转到 {url}。
const defaultShieldPage = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>安全检查中</title>
<style>body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f172a;color:#e2e8f0;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{text-align:center}h1{font-size:20px;margin:0 0 10px}p{color:#94a3b8;margin:0}
.bar{margin:18px auto 0;width:220px;height:4px;background:#1e293b;border-radius:2px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:#38bdf8;animation:g 5s linear forwards}
@keyframes g{to{width:100%}}</style></head>
<body><div class="box"><h1>正在检查您的浏览器</h1><p>请稍候，页面将自动跳转</p>
<div class="bar"><i></i></div></div>
<script>setTimeout(function(){location.replace("{url}");},5000);</script>
</body></html>`

// renderShieldPage 渲染 5 秒盾页面：
//   - {url} 替换为当前请求地址（已做 JS 转义）；
//   - {wait} 替换为等待秒数；
//   - 自定义页面若未包含 <script>，自动追加跳转脚本，避免用户误删跳转逻辑导致死循环。
func renderShieldPage(tpl, target string, wait int) string {
	if strings.TrimSpace(tpl) == "" {
		tpl = defaultShieldPage
	}
	escaped := htmlEscapeJS(target)
	page := strings.ReplaceAll(tpl, "{url}", escaped)
	page = strings.ReplaceAll(page, "{wait}", strconv.Itoa(wait))
	if !strings.Contains(page, "<script") {
		page += `<script>setTimeout(function(){location.replace("` + escaped + `");},` + strconv.Itoa(wait*1000) + `);</script>`
	}
	return page
}

// serveShield 返回 5 秒盾等待页，并附带验证 Cookie。
func (h *Handler) serveShield(w http.ResponseWriter, r *http.Request, p serveParams) {
	ttl := time.Duration(p.st.FiveSecondTTLSec) * time.Second
	h.shield.pass(w, r, p.domainName, ttl)
	target := r.URL.RequestURI()
	if target == "" {
		target = "/"
	}
	tpl := p.st.ShieldPage
	if strings.TrimSpace(tpl) == "" {
		tpl = h.configs.ShieldPage()
	}
	page := renderShieldPage(tpl, target, shieldWaitSec)
	h.stats.Errors.Add(1)
	h.recordLog(p.domainName, p.ctx, http.StatusServiceUnavailable, "SHIELD", int64(len(page)), "shield")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(shieldWaitSec))
	w.Header().Set("X-Cdn-Guard", "challenge")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		n, _ := w.Write([]byte(page))
		h.stats.BytesSent.Add(int64(n))
	}
}

// htmlEscapeJS 把字符串安全嵌入 <script> 中的字符串字面量。
// 必须同时转义单引号与双引号：自定义盾页面既可能写成
// location.replace("{url}") 也可能写成 location.replace('{url}')。
func htmlEscapeJS(s string) string {
	return strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		`'`, `\'`,
		"\n", `\n`,
		"\r", `\r`,
		"<", `\u003c`,
		">", `\u003e`,
		"&", `\u0026`,
		"\u2028", `\u2028`,
		"\u2029", `\u2029`,
	).Replace(s)
}

// redirectAllowed 校验源站返回的跳转是否安全。
func (h *Handler) redirectAllowed(r *http.Request, domain, location string, maxHops int) bool {
	loc := strings.TrimSpace(location)
	if loc == "" {
		return false
	}
	lower := strings.ToLower(loc)
	for _, bad := range []string{"javascript:", "data:", "vbscript:", "file:"} {
		if strings.HasPrefix(lower, bad) {
			return false
		}
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	if u.Host != "" && !sameHost(u.Host, domain) {
		return false
	}
	if maxHops <= 0 {
		maxHops = 5
	}
	return redirectHops(r) < maxHops
}

// guardRedirect 是 302 跳转防护的下发内容。
//
// 规则：
//   - 跳转目标必须与站点同域（或相对路径），禁止跳到外部站点；
//   - 单次请求可跟随的跳转次数受 guard_max_hops 限制（以 Cookie 计数）；
//   - 跳转目标为 javascript:/data:/file: 等危险协议时直接拦截。
func (h *Handler) guardRedirect(w http.ResponseWriter, r *http.Request, domain string, status int, location string, p serveParams) bool {
	loc := strings.TrimSpace(location)
	if loc == "" {
		return false
	}
	lower := strings.ToLower(loc)
	for _, bad := range []string{"javascript:", "data:", "vbscript:", "file:"} {
		if strings.HasPrefix(lower, bad) {
			h.serveBlocked(w, r, p, "redirect_blocked")
			return true
		}
	}
	u, err := url.Parse(loc)
	if err != nil {
		h.serveBlocked(w, r, p, "redirect_blocked")
		return true
	}
	// 只允许相对路径或同域跳转。
	if u.Host != "" && !sameHost(u.Host, domain) {
		h.serveBlocked(w, r, p, "redirect_blocked")
		return true
	}
	maxHops := p.st.GuardMaxHops
	if maxHops <= 0 {
		maxHops = 5
	}
	hops := redirectHops(r)
	if hops >= maxHops {
		h.serveBlocked(w, r, p, "redirect_loop")
		return true
	}
	bumpHops(w, r, maxHops)
	w.Header().Set("X-Cdn-Guard", "redirect")
	w.Header().Set("Location", loc)
	w.WriteHeader(status)
	return true
}

// bumpHops 累加单客户端的跳转次数（上限 maxHops）。
// 规则跳转与源站 3xx 都要调用，保证 guard_max_hops 对两条链路都生效。
func bumpHops(w http.ResponseWriter, r *http.Request, maxHops int) {
	if maxHops <= 0 {
		maxHops = 5
	}
	hops := redirectHops(r)
	if hops >= maxHops {
		hops = maxHops
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "cdn_hops",
		Value:    strconv.Itoa(hops + 1),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   120,
	})
}

func redirectHops(r *http.Request) int {
	c, err := r.Cookie("cdn_hops")
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(c.Value)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// sameHost 比较跳转目标与站点域名，允许端口差异。
func sameHost(target, host string) bool {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if th, _, err := net.SplitHostPort(target); err == nil {
		target = th
	}
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	if target == host {
		return true
	}
	// 通配符站点：*.example.com 允许其子域。
	if strings.HasPrefix(host, "*.") {
		suffix := host[1:]
		return strings.HasSuffix(target, suffix)
	}
	return false
}

// serveBlocked 返回被跳转防护拦截的页面。
func (h *Handler) serveBlocked(w http.ResponseWriter, r *http.Request, p serveParams, reason string) {
	h.stats.Errors.Add(1)
	h.recordLog(p.domainName, p.ctx, http.StatusForbidden, "BLOCK", 0, reason)
	h.writeSimple(w, r, p.st, p.ctx, http.StatusForbidden, blockPage, "BLOCK", map[string]string{
		"X-Cdn-Guard": reason,
	})
}
