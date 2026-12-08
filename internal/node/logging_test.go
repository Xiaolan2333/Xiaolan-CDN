package node

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestRecordLogCompleteFields 校验访问日志包含要求的全部字段：
// 时间、域名、协议、方法、URL、状态码、访问者 IP、User-Agent、缓存状态、响应字节。
func TestRecordLogCompleteFields(t *testing.T) {
	h := &Handler{nodeID: "node-test", logs: NewLogCollector(16)}
	req := httptest.NewRequest(http.MethodGet, "https://test-cdn.local/path/a?x=1&y=2", nil)
	req.Header.Set("User-Agent", "probe-UA/2.0")
	req.Header.Set("Referer", "https://example.com/page")
	req.RemoteAddr = "203.0.113.9:4321"
	req.TLS = &tls.ConnectionState{} // 标记为 HTTPS

	ctx := newRequestContext(req)
	ctx.LogEnabled = true
	before := time.Now()
	h.recordLog("test-cdn.local", ctx, http.StatusOK, "HIT", 1234, "-")

	entries := h.logs.Drain(10)
	if len(entries) != 1 {
		t.Fatalf("应记录 1 条日志，实际 %d", len(entries))
	}
	e := entries[0]
	if e.Domain != "test-cdn.local" {
		t.Errorf("域名错误: %q", e.Domain)
	}
	if e.Scheme != "https" {
		t.Errorf("协议错误: %q", e.Scheme)
	}
	if e.Protocol != "HTTP/1.1" {
		t.Errorf("HTTP 版本错误: %q", e.Protocol)
	}
	if e.Method != http.MethodGet {
		t.Errorf("方法错误: %q", e.Method)
	}
	if e.URL != "https://test-cdn.local/path/a?x=1&y=2" {
		t.Errorf("完整 URL 错误: %q", e.URL)
	}
	if e.Path != "/path/a" {
		t.Errorf("路径错误: %q", e.Path)
	}
	if e.Status != http.StatusOK || e.Cache != "HIT" || e.Bytes != 1234 {
		t.Errorf("状态/缓存/字节错误: %d %q %d", e.Status, e.Cache, e.Bytes)
	}
	if e.IP != "203.0.113.9" {
		t.Errorf("访问者 IP 错误: %q", e.IP)
	}
	if e.UA != "probe-UA/2.0" {
		t.Errorf("User-Agent 错误: %q", e.UA)
	}
	if e.Timestamp.Before(before) || e.Timestamp.After(time.Now().Add(time.Second)) {
		t.Errorf("时间戳异常: %v", e.Timestamp)
	}
}

// TestRecordLogDisabled 校验关闭访问日志后不再入队。
func TestRecordLogDisabled(t *testing.T) {
	h := &Handler{nodeID: "node-test", logs: NewLogCollector(4)}
	req := httptest.NewRequest(http.MethodGet, "http://test-cdn.local/", nil)
	ctx := newRequestContext(req)
	ctx.LogEnabled = false
	h.recordLog("test-cdn.local", ctx, http.StatusOK, "MISS", 10, "-")
	if got := h.logs.Drain(4); len(got) != 0 {
		t.Fatalf("关闭日志后不应记录，实际 %d 条", len(got))
	}
}

// TestRequestProtocolHTTP2 校验 HTTP/2 请求的协议版本识别。
func TestRequestProtocolHTTP2(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://test-cdn.local/", nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	if got := requestProtocol(req); got != "HTTP/2.0" {
		t.Fatalf("HTTP/2 识别错误: %q", got)
	}
	if got := requestScheme(req); got != "https" {
		t.Fatalf("HTTPS scheme 识别错误: %q", got)
	}
}
