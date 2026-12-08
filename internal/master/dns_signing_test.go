package master

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestHuaweiSigningAgainstIndependentVerifier 用一个独立实现的验签器
// 逐字节校验客户端产出的 Authorization，确保规范请求拼装没有偏差。
//
// 验签器按《HUAWEI-DNS-API-AK-SK.md》§2.2 的规则独立实现，
// 不复用客户端内部的拼接函数，避免「自证自明」。
func TestHuaweiSigningAgainstIndependentVerifier(t *testing.T) {
	const (
		ak = "AKIDEXAMPLE"
		sk = "secretkeyexample"
	)
	var (
		mu       sync.Mutex
		verified int
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 独立重建规范请求。
		date := r.Header.Get("X-Sdk-Date")
		if date == "" {
			t.Errorf("缺少 X-Sdk-Date")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Host != r.Header.Get("Host") && r.Header.Get("Host") != "" {
			t.Errorf("Host 头与实际 Host 不一致: header=%q actual=%q", r.Header.Get("Host"), r.Host)
		}

		// ② 规范 URI：非根路径补尾 /。
		uri := r.URL.EscapedPath()
		if uri != "/" && !strings.HasSuffix(uri, "/") {
			uri += "/"
		}
		// ③ 规范查询串：已由客户端排序编码，这里直接取 RawQuery。
		query := r.URL.RawQuery
		// ④ 规范头，注意尾随空行。
		headers := "content-type:" + r.Header.Get("Content-Type") + "\n" +
			"host:" + r.Host + "\n" +
			"x-sdk-date:" + date + "\n"
		canonical := r.Method + "\n" + uri + "\n" + query + "\n" +
			headers + "\n" + "content-type;host;x-sdk-date" + "\n" +
			sha256Hex(nil)
		want := huaweiAuthorization(ak, sk, canonical, date)

		got := r.Header.Get("Authorization")
		if got != want {
			t.Errorf("签名不匹配\n got: %s\nwant: %s\ncanonical:\n%s", got, want, canonical)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"APIGW.0301","message":"signature mismatch"}`))
			return
		}
		mu.Lock()
		verified++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"zones":[],"links":{"next":""}}`))
	}))
	defer server.Close()

	c := newHuaweiDNSClient(creds(ak, sk))
	c.baseURL = server.URL
	if _, err := c.ListZones(context.Background()); err != nil {
		t.Fatalf("独立验签器拒绝了请求: %v", err)
	}
	// 再验证一次带路径参数 + 查询串的请求（最容易漏补尾斜杠的场景）。
	c2 := newHuaweiDNSClient(creds(ak, sk))
	c2.baseURL = server.URL
	if err := c2.do(context.Background(), http.MethodGet,
		"/v2.1/zones/zone-id/recordsets/rs-id", map[string][]string{"limit": {"10"}}, nil, nil); err != nil {
		// 该 mock 只处理 /v2/zones，这里只关心是否因签名被拒。
		if strings.Contains(err.Error(), "signature") || strings.Contains(err.Error(), "APIGW") {
			t.Fatalf("带路径参数的请求签名被拒: %v", err)
		}
	}
	mu.Lock()
	got := verified
	mu.Unlock()
	if got == 0 {
		t.Fatal("验签器未成功校验任何请求")
	}
}
