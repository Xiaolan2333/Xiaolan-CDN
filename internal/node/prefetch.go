package node

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// handlePrefetch 处理主控下发的预热任务。
func (a *AdminHandler) handlePrefetch(w http.ResponseWriter, r *http.Request) {
	if !a.checkToken(w, r) {
		return
	}
	var req struct {
		Domain string   `json:"domain"`
		Paths  []string `json:"paths"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeNodeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	idx := a.configs.index()
	if idx == nil {
		writeNodeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "config not ready"})
		return
	}
	domain := idx.lookup(strings.ToLower(strings.TrimSpace(req.Domain)))
	if domain == nil {
		writeNodeJSON(w, http.StatusOK, map[string]any{"status": "skipped", "domain": req.Domain})
		return
	}
	// 预热与正常回源保持同一套语义：分路径回源规则、路径重写、Host 重写、
	// TLS SNI 跟随 Host 重写、「HTTPS 回源忽略证书」都必须生效——
	// 否则预热出来的内容与真实回源不一致，strict SNI 的 HTTPS 源站
	// 在预热时也会握手失败。
	st := domain.Settings
	makeClient := func(sni string) *http.Client {
		tlsCfg := &tls.Config{InsecureSkipVerify: st.OriginInsecure}
		if sni != "" {
			tlsCfg.ServerName = sni
		}
		return &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSHandshakeTimeout: 10 * time.Second,
				TLSClientConfig:     tlsCfg,
			},
		}
	}
	domainKey := strconv.FormatInt(domain.ID, 10)
	maxBytes := a.cache.MaxObjectBytes()
	if maxBytes <= 0 {
		maxBytes = a.cfg.MaxObjectMB << 20
	}
	okCount := 0
	for _, p := range req.Paths {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		uri := p
		if st.OriginParams == "ignore" {
			uri = parsedPath(p)
		}
		originBase := domain.Origin
		hostRewrite := st.HostRewrite
		var matched *model.OriginRoute
		for i := range domain.OriginRoutes {
			route := &domain.OriginRoutes[i]
			if !route.Enabled || !originRouteMatches(route.PathPattern, p) {
				continue
			}
			matched = route
			break
		}
		if matched != nil {
			if matched.Origin != "" {
				originBase = matched.Origin
			}
			if matched.HostRewrite != "" {
				hostRewrite = matched.HostRewrite
			}
			if matched.PathRewrite != "" {
				uri = strings.ReplaceAll(matched.PathRewrite, "{path}", p)
				if !strings.HasPrefix(uri, "/") {
					uri = "/" + uri
				}
			}
		}
		sni := ""
		if strings.HasPrefix(strings.ToLower(originBase), "https://") {
			if hostRewrite != "" {
				sni = sniHost(hostRewrite)
			} else {
				// 与正常回源一致：SNI 跟随站点访问域名。
				sni = hostOnly(domain.Name)
			}
		}
		req, err := http.NewRequest(http.MethodGet, normalizeOriginBase(originBase)+uri, nil)
		if err != nil {
			continue
		}
		if hostRewrite != "" {
			req.Host = hostRewrite
		} else {
			// 与正常回源一致：回源 Host 使用站点访问域名。
			req.Host = domain.Name
		}
		client := makeClient(sni)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		resp.Body.Close()
		if err != nil || int64(len(body)) > maxBytes || !cacheableStatus(resp.StatusCode) {
			continue
		}
		ttl := ruleTTL(domain, parsedPath(p), parsedQuery(p))
		if ttl <= 0 {
			continue
		}
		meta := Meta{
			URL: p, Status: resp.StatusCode, Headers: pickHeaders(resp.Header),
			StoredAt: time.Now(), ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
			ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"),
			Size: int64(len(body)),
		}
		if err := a.cache.Put(domainKey, cacheKeyFor(st, p), meta, bytes.NewReader(body), maxBytes); err == nil {
			okCount++
		}
	}
	log.Printf("预热完成: %s, %d/%d 个路径", req.Domain, okCount, len(req.Paths))
	writeNodeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "domain": req.Domain, "cached": okCount, "total": len(req.Paths),
	})
}
