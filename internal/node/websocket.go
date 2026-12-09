package node

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// serveWebSocket 使用 ReverseProxy 透传 WebSocket 升级连接（Go 原生支持 101 劫持）。
//
// transport 由 wsTransport 按站点构建：只协商 HTTP/1.1（h2 上无法完成
// Upgrade）、TLS SNI 跟随 Host 重写、忽略证书跟随站点设置——与普通
// HTTPS 回源的 TLS 语义完全一致（strict SNI 源站 WSS 同样可用）。
// 注意：WS 反代只回主源站，不匹配分路径回源规则（路径改写对 WS 无意义）。
func (h *Handler) serveWebSocket(w http.ResponseWriter, r *http.Request, domain *model.DomainConfig, p serveParams) {
	target, err := url.Parse(strings.TrimRight(domain.Origin, "/") + r.URL.RequestURI())
	if err != nil {
		http.Error(w, "源站地址无效", http.StatusBadGateway)
		return
	}
	// TLS SNI：与普通回源一致——配置了 Host 重写时用重写域名，
	// 否则跟随客户端访问域名（与回源 Host 头保持一致）。
	sni := ""
	if strings.EqualFold(target.Scheme, "https") {
		if p.st.HostRewrite != "" {
			sni = sniHost(p.st.HostRewrite)
		} else {
			sni = hostOnly(r.Host)
		}
	}
	proxy := &httputil.ReverseProxy{
		Transport: h.wsTransport(sni, p.st.OriginInsecure),
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = target.Path
			req.URL.RawQuery = target.RawQuery
			if p.st.HostRewrite != "" {
				req.Host = p.st.HostRewrite
			}
			// 未配置重写时：ReverseProxy 克隆的原始请求已带客户端访问的
			// Host，保持不变（与普通回源语义一致）。
			// 与普通请求保持一致：补上 X-Forwarded-*，便于源站识别真实来源。
			req.Header.Set("X-Forwarded-Host", r.Host)
			proto := "http"
			if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
				proto = "https"
			}
			req.Header.Set("X-Forwarded-Proto", proto)
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				if prior := req.Header.Get("X-Forwarded-For"); prior != "" {
					req.Header.Set("X-Forwarded-For", prior+", "+host)
				} else {
					req.Header.Set("X-Forwarded-For", host)
				}
			}
			for k, v := range p.reqHeaders {
				req.Header.Set(k, v)
			}
		},
		// 站点/规则配置的响应头同样作用于 WS 握手响应。
		ModifyResponse: func(resp *http.Response) error {
			for k, v := range p.respHeaders {
				resp.Header.Set(k, v)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			h.stats.Errors.Add(1)
			if h.log != nil {
				h.log.Printf("WebSocket 回源失败 %s: %v", r.URL.RequestURI(), err)
			}
			w.Header().Set("X-Cdn-Error", "origin_error")
			http.Error(w, "回源失败", http.StatusBadGateway)
		},
	}
	// ReverseProxy 对 101 响应走 hijack 分支，不会经过 ModifyResponse，
	// 因此这里必须在调用前把响应头写到 w 上（不会被清空）。
	for k, v := range p.respHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("X-Cdn-Node", h.nodeID)
	w.Header().Set("X-Cdn-Cache", "BYPASS")
	h.stats.Misses.Add(1)
	h.recordLog(p.domainName, p.ctx, http.StatusSwitchingProtocols, "BYPASS", 0, "-")
	proxy.ServeHTTP(w, r)
}
