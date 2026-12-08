package node

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestBuildOriginRequestHTTPSHost 校验 HTTPS 回源时的 Host 处理。
//
// 关键回归：站点自身未启用 HTTPS 时，源站写成 https:// 也必须能正常回源。
// 未配置 host_rewrite 时，HTTPS 回源的 Host 应取源站地址，
// 否则 SNI 与 Host 不一致会导致源站证书校验失败或被源站拒绝。
func TestBuildOriginRequestHTTPSHost(t *testing.T) {
	h := &Handler{nodeID: "n1", logs: NewLogCollector(8)}

	clientReq := httptest.NewRequest(http.MethodGet, "http://cdn.example.com/path?a=1", nil)
	clientReq.RemoteAddr = "203.0.113.5:1234"
	p := serveParams{st: model.DefaultDomainSettings(), domainName: "cdn.example.com", domainID: 1}
	// 站点未启用 HTTPS（默认 force_https=false），源站是 HTTPS。
	req, err := h.buildOriginRequest(context.Background(), clientReq,
		"https://origin.internal:8443/path?a=1", "", false, "", "", p)
	if err != nil {
		t.Fatalf("构造回源请求失败: %v", err)
	}
	if req.URL.Scheme != "https" {
		t.Fatalf("回源 scheme 应为 https，实际 %q", req.URL.Scheme)
	}
	if req.Host != "origin.internal:8443" {
		t.Fatalf("HTTPS 回源 Host 应为源站地址，实际 %q", req.Host)
	}
}

// TestBuildOriginRequestHTTPSWithHostRewrite 校验显式 host_rewrite 优先。
func TestBuildOriginRequestHTTPSWithHostRewrite(t *testing.T) {
	h := &Handler{nodeID: "n1", logs: NewLogCollector(8)}
	clientReq := httptest.NewRequest(http.MethodGet, "http://cdn.example.com/a", nil)
	clientReq.RemoteAddr = "203.0.113.5:1234"
	p := serveParams{st: model.DefaultDomainSettings(), domainName: "cdn.example.com", domainID: 1}
	req, err := h.buildOriginRequest(context.Background(), clientReq,
		"https://10.0.0.9/a", "api.example.com", false, "", "", p)
	if err != nil {
		t.Fatalf("构造回源请求失败: %v", err)
	}
	if req.Host != "api.example.com" {
		t.Fatalf("显式 host_rewrite 应优先，实际 %q", req.Host)
	}
}

// TestBuildOriginRequestHTTPHost 校验 HTTP 回源的 Host 取源站地址。
//
// Go 的 http.NewRequest 会把 req.Host 设为 URL 的 host，客户端的 Host
// 头不会进入 r.Header，因此回源 Host 天然就是源站地址。这里锁定该行为，
// 避免有人误改成写入客户端 Host 而破坏虚拟主机。
func TestBuildOriginRequestHTTPHost(t *testing.T) {
	h := &Handler{nodeID: "n1", logs: NewLogCollector(8)}
	clientReq := httptest.NewRequest(http.MethodGet, "http://cdn.example.com/a", nil)
	clientReq.RemoteAddr = "203.0.113.5:1234"
	p := serveParams{st: model.DefaultDomainSettings(), domainName: "cdn.example.com", domainID: 1}
	req, err := h.buildOriginRequest(context.Background(), clientReq,
		"http://127.0.0.1:8080/a", "", false, "", "", p)
	if err != nil {
		t.Fatalf("构造回源请求失败: %v", err)
	}
	if req.Host != "127.0.0.1:8080" {
		t.Fatalf("HTTP 回源 Host 应为源站地址，实际 %q", req.Host)
	}
	// 客户端原始 Host 应通过 X-Forwarded-Host 保留，供源站使用。
	if got := req.Header.Get("X-Forwarded-Host"); got != "cdn.example.com" {
		t.Fatalf("X-Forwarded-Host 应保留客户端 Host，实际 %q", got)
	}
	if !strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "http") {
		t.Fatalf("X-Forwarded-Proto 错误: %q", req.Header.Get("X-Forwarded-Proto"))
	}
}
