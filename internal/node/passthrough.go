package node

import (
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// passthroughMethods 是允许直通源站的非缓存方法。
var passthroughMethods = map[string]bool{
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodOptions: true,
}

// methodAllowed 判断数据面是否接受该方法：GET/HEAD 走缓存链路，
// 写方法与预检（POST/PUT/PATCH/DELETE/OPTIONS）直通源站，其余方法拒绝。
func methodAllowed(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || passthroughMethods[method]
}

// countingReadCloser 统计响应体字节数（用于访问日志与统计）。
type countingReadCloser struct {
	rc io.ReadCloser
	n  int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReadCloser) Close() error { return c.rc.Close() }

// servePassthrough 把 POST/PUT/PATCH/DELETE/OPTIONS 请求直通源站。
//
// 与 GET 链路共用分路径回源与 Host/SNI 规则（resolveOriginTarget /
// originSNIFor），但：
//   - 不查、不写缓存；
//   - 方法、请求体、请求头原样透传（ReverseProxy 流式转发）；
//   - FlushInterval=-1 每次写入立即刷出，SSE / 流式响应可用；
//   - 3xx 原样透传（Transport 不跟随重定向），符合写请求语义；
//   - 不经过 L2 节点：写请求不参与 L2 缓存/签名链路，直连源站。
func (h *Handler) servePassthrough(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig, p serveParams) {
	originBase, hostRewrite, uri := resolveOriginTarget(domain, r, p)
	target, err := url.Parse(normalizeOriginBase(originBase) + uri)
	if err != nil {
		h.stats.Errors.Add(1)
		w.Header().Set("X-Cdn-Error", "origin_error")
		http.Error(w, "源站地址无效", http.StatusBadGateway)
		return
	}
	var (
		status  int
		counter *countingReadCloser
	)
	proxy := &httputil.ReverseProxy{
		Transport:     h.originClient(originSNIFor(r, originBase, hostRewrite), p).Transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = target.Path
			req.URL.RawPath = target.RawPath
			req.URL.RawQuery = target.RawQuery
			if hostRewrite != "" {
				req.Host = hostRewrite
			} else {
				req.Host = r.Host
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
		},
		ModifyResponse: func(resp *http.Response) error {
			status = resp.StatusCode
			for k, v := range p.respHeaders {
				resp.Header.Set(k, v)
			}
			resp.Header.Set("X-Cdn-Cache", "BYPASS")
			resp.Header.Set("X-Cdn-Node", h.nodeID)
			counter = &countingReadCloser{rc: resp.Body}
			resp.Body = counter
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			status = http.StatusBadGateway
			h.stats.Errors.Add(1)
			if h.log != nil {
				h.log.Printf("直通回源失败 %s %s: %v", r.Method, r.URL.RequestURI(), err)
			}
			w.Header().Set("X-Cdn-Error", "origin_error")
			http.Error(w, "回源失败", http.StatusBadGateway)
		},
	}
	h.stats.Misses.Add(1)
	proxy.ServeHTTP(w, r)

	written := int64(0)
	if counter != nil {
		written = counter.n
	}
	if written > 0 {
		h.stats.BytesSent.Add(written)
		if p.ctx != nil {
			h.usage.Add(p.domainID, written)
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	h.recordLog(domain.Name, p.ctx, status, "BYPASS", written, "-")
}
