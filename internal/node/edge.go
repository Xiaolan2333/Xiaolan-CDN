package node

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// requestContext 是规则匹配的上下文。
type requestContext struct {
	Host     string
	Path     string
	URL      string
	Method   string
	IP       string
	Referer  string
	UA       string
	Geo      string
	ASN      string
	Scheme   string // http / https
	Protocol string // HTTP/1.1、HTTP/2.0、HTTP/3.0
	Headers  http.Header
	// LogEnabled 表示该站点是否开启访问日志；关闭时不入队，避免无谓上报。
	LogEnabled bool
}

func newRequestContext(r *http.Request) *requestContext {
	return &requestContext{
		Host: hostOnly(r.Host), Path: r.URL.Path, URL: r.URL.RequestURI(),
		Method: r.Method, IP: clientIP(r), Referer: r.Header.Get("Referer"),
		UA: r.Header.Get("User-Agent"), Geo: r.Header.Get("X-Client-Geo"),
		ASN: r.Header.Get("X-Client-ASN"), Headers: r.Header,
		Scheme: requestScheme(r), Protocol: requestProtocol(r),
	}
}

// requestScheme 返回客户端到节点的协议（优先看 TLS 与反代头）。
func requestScheme(r *http.Request) string {
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return "https"
	}
	return "http"
}

// requestProtocol 返回实际使用的 HTTP 版本（HTTP/2、HTTP/3 连接在 Go 中各有标记）。
func requestProtocol(r *http.Request) string {
	switch r.ProtoMajor {
	case 3:
		return "HTTP/3.0"
	case 2:
		return "HTTP/2.0"
	}
	if r.Proto != "" {
		return r.Proto
	}
	return "HTTP/1.1"
}

func (c *requestContext) fieldValue(cond model.Condition) string {
	switch cond.Field {
	case "host":
		return c.Host
	case "path":
		return c.Path
	case "url":
		return c.URL
	case "method":
		return c.Method
	case "ip":
		return c.IP
	case "referer":
		return c.Referer
	case "ua":
		return c.UA
	case "geo":
		return c.Geo
	case "asn":
		return c.ASN
	case "header":
		return c.Headers.Get(cond.Name)
	}
	return ""
}

func matchCondition(cond model.Condition, c *requestContext) bool {
	v := c.fieldValue(cond)
	switch cond.Op {
	case "eq":
		return v == cond.Value
	case "prefix":
		return strings.HasPrefix(v, cond.Value)
	case "suffix":
		return strings.HasSuffix(v, cond.Value)
	case "contains":
		return strings.Contains(v, cond.Value)
	case "in":
		for _, item := range strings.Split(cond.Value, ",") {
			if v == strings.TrimSpace(item) {
				return true
			}
		}
		return false
	case "regex":
		re, err := compileCached(cond.Value)
		return err == nil && re.MatchString(v)
	}
	return false
}

func matchConditions(conds []model.Condition, c *requestContext) bool {
	if len(conds) == 0 {
		return true
	}
	for _, cond := range conds {
		if !matchCondition(cond, c) {
			return false
		}
	}
	return true
}

// ruleOutcome 汇总命中的规则动作。
type ruleOutcome struct {
	cacheTTL       *int
	browserTTL     *int
	statusTTL      *int
	respHeaders    map[string]string
	reqHeaders     map[string]string
	redirectURL    string
	redirectStatus int
	rewritePath    string
	deny           bool
	observe        bool
	rateLimit      *model.Action
	customStatus   int
	customBody     string
	actionLabel    string
}

func newRuleOutcome() ruleOutcome {
	return ruleOutcome{respHeaders: map[string]string{}, reqHeaders: map[string]string{}, redirectStatus: 302}
}

func evalRules(rules []model.CdnRule, c *requestContext, category string) ruleOutcome {
	out := newRuleOutcome()
	for _, rule := range rules {
		if !rule.Enabled || rule.Category != category || !matchConditions(rule.Conditions, c) {
			continue
		}
		for _, act := range rule.Actions {
			switch act.Type {
			case "cache_ttl":
				v, _ := strconv.Atoi(act.Value)
				out.cacheTTL = &v
			case "browser_ttl":
				v, _ := strconv.Atoi(act.Value)
				out.browserTTL = &v
			case "status_ttl":
				v, _ := strconv.Atoi(act.Value)
				out.statusTTL = &v
			case "add_resp_header", "set_resp_header":
				out.respHeaders[act.Key] = act.Value
			case "add_req_header", "set_req_header":
				out.reqHeaders[act.Key] = act.Value
			case "redirect":
				out.redirectURL = act.Value
				if act.Status == 301 || act.Status == 302 || act.Status == 307 || act.Status == 308 {
					out.redirectStatus = act.Status
				}
			case "rewrite":
				out.rewritePath = act.Value
			case "deny":
				out.deny = true
				out.actionLabel = "block"
			case "observe":
				out.observe = true
				out.actionLabel = "observe"
			case "rate_limit":
				cp := act
				out.rateLimit = &cp
				out.actionLabel = "rate_limit"
			case "custom_response":
				out.customStatus = act.Status
				out.customBody = act.Value
				if out.customStatus == 0 {
					out.customStatus = 200
				}
				out.actionLabel = "custom_response"
			}
		}
		if out.deny || out.redirectURL != "" || out.customStatus > 0 {
			break
		}
	}
	return out
}

// rateBucket 是固定窗口计数器。
type rateBucket struct {
	count       int
	resetAt     time.Time
	bannedUntil time.Time
}

type rateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*rateBucket
	lastSweep time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string]*rateBucket{}, lastSweep: time.Now()}
}

// allow 判断给定 key 在窗口内是否允许访问。
func (rl *rateLimiter) allow(key string, windowSec, threshold, banSec int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	rl.sweepLocked(now)
	b, ok := rl.buckets[key]
	if !ok {
		b = &rateBucket{resetAt: now.Add(time.Duration(windowSec) * time.Second)}
		rl.buckets[key] = b
	}
	if now.Before(b.bannedUntil) {
		return false
	}
	if !now.Before(b.resetAt) {
		b.count = 0
		b.resetAt = now.Add(time.Duration(windowSec) * time.Second)
	}
	b.count++
	if threshold > 0 && b.count > threshold {
		b.bannedUntil = now.Add(time.Duration(banSec) * time.Second)
		return false
	}
	return true
}

// sweepLocked 定期删除已经不再生效的桶，避免按 IP/URL 无限增长的 map 撑爆内存。
func (rl *rateLimiter) sweepLocked(now time.Time) {
	if now.Sub(rl.lastSweep) < time.Minute {
		return
	}
	rl.lastSweep = now
	for key, b := range rl.buckets {
		if now.After(b.bannedUntil) && now.After(b.resetAt) {
			delete(rl.buckets, key)
		}
	}
}

const blockPage = `<!doctype html><html><head><meta charset="utf-8"><title>Access Denied</title></head><body><h1>403 Access Denied</h1><p>Request blocked by edge security policy.</p></body></html>`

const quotaPage = `<!doctype html><html><head><meta charset="utf-8"><title>流量不足</title></head><body><h1>流量不足</h1><p>该站点本月流量已用尽，请联系站点管理员。</p></body></html>`
