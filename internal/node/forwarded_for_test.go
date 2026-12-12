package node

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestBuildOriginRequestSetsVisitorIPInXForwardedFor(t *testing.T) {
	cases := []struct {
		name     string
		remote   string
		incoming string
		want     string
	}{
		{
			name:     "直连客户端忽略伪造 XFF",
			remote:   "203.0.113.9:1234",
			incoming: "1.2.3.4",
			want:     "203.0.113.9",
		},
		{
			name:     "可信代理后取真实访问者 IP",
			remote:   "127.0.0.1:1234",
			incoming: "198.51.100.7, 10.0.0.1",
			want:     "198.51.100.7",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{}
			clientReq := httptest.NewRequest(http.MethodGet, "http://cdn.example.com/a", nil)
			clientReq.RemoteAddr = tc.remote
			clientReq.Header.Set("X-Forwarded-For", tc.incoming)
			p := serveParams{
				st: model.DefaultDomainSettings(),
				// 站点自定义请求头不能覆盖真实的访问者 IP。
				reqHeaders: map[string]string{"X-Forwarded-For": "spoofed.example"},
			}
			req, err := h.buildOriginRequest(context.Background(), clientReq,
				"http://127.0.0.1:8080/a", "", false, "", "", p)
			if err != nil {
				t.Fatalf("构造回源请求失败: %v", err)
			}
			if got := req.Header.Get("X-Forwarded-For"); got != tc.want {
				t.Fatalf("X-Forwarded-For = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPassthroughSetsVisitorIPInXForwardedFor(t *testing.T) {
	gotXFF := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF <- r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(origin.Close)

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(filepath.Join(tmp, "cache"), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{Version: 1, ShieldKey: "test-shield-key", Domains: []model.DomainConfig{{
		ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
		Settings: model.DefaultDomainSettings(),
	}}})
	h := NewHandler(config.Node{DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5},
		"test-node", cache, configs, &Stats{}, logger)

	req := httptest.NewRequest(http.MethodPost, "http://static.test/upload", strings.NewReader("payload"))
	req.RemoteAddr = "203.0.113.7:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("直通回源状态码 = %d, want %d; body=%s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	select {
	case got := <-gotXFF:
		if got != "203.0.113.7" {
			t.Fatalf("X-Forwarded-For = %q, want %q", got, "203.0.113.7")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("源站未收到回源请求")
	}
}
