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
// 未配置 host_rewrite 时，回源 Host 使用客户端访问的域名（浏览器直连
// 源站的语义），TLS SNI 同步跟随访问域名（见 fetchOrigin）。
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
	if req.Host != "cdn.example.com" {
		t.Fatalf("未配置 Host 重写时回源 Host 应为访问域名，实际 %q", req.Host)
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

// TestBuildOriginRequestHTTPHost 校验 HTTP 回源的 Host 取访问域名。
//
// 未配置 host_rewrite 时，回源 Host 使用客户端访问的域名；需要按源站
// 地址发送 Host 时配置 Host 重写。客户端原始 Host 同时通过
// X-Forwarded-Host 保留，供源站使用。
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
	if req.Host != "cdn.example.com" {
		t.Fatalf("未配置 Host 重写时回源 Host 应为访问域名，实际 %q", req.Host)
	}
	// 客户端原始 Host 应通过 X-Forwarded-Host 保留，供源站使用。
	if got := req.Header.Get("X-Forwarded-Host"); got != "cdn.example.com" {
		t.Fatalf("X-Forwarded-Host 应保留客户端 Host，实际 %q", got)
	}
	if !strings.EqualFold(req.Header.Get("X-Forwarded-Proto"), "http") {
		t.Fatalf("X-Forwarded-Proto 错误: %q", req.Header.Get("X-Forwarded-Proto"))
	}
}
