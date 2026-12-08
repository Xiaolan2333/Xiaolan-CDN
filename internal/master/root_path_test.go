package master

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRootPathDoesNotRedirectToPanel 校验根路径不会自动跳转到面板路径。
//
// 面板路径是可配置的「安全入口」，若根路径 302 到 /admin/overview.html，
// 任何一次对站点根路径的探测都能直接拿到真实入口，等于关闭了该防护。
func TestRootPathDoesNotRedirectToPanel(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	s.settings.Store(MasterSettings{AdminPath: "/secret-panel"})

	handler := s.Handler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code < 400 {
		t.Fatalf("根路径不应成功或跳转，实际状态 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("根路径不应返回 Location 头，实际 %q", loc)
	}
	if strings.Contains(rec.Body.String(), "secret-panel") {
		t.Fatal("根路径响应体不应包含面板路径")
	}
}

// TestPanelPathStillServes 校验面板路径本身仍可正常访问（补斜杠后跳转）。
func TestPanelPathStillServes(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	s.settings.Store(MasterSettings{AdminPath: "/secret-panel"})
	handler := s.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/secret-panel", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("面板根路径应 302 补斜杠，实际 %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/secret-panel/" {
		t.Fatalf("补斜杠跳转地址错误: %q", loc)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/secret-panel/overview.html", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("面板页面应可访问，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "概览") {
		t.Fatal("面板页面内容异常")
	}
}
