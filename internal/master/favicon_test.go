package master

import (
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSniffFavicon 校验图标格式识别与拒绝。
func TestSniffFavicon(t *testing.T) {
	icoData := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20, 0x20}
	if ct, ok := sniffFavicon(icoData); !ok || ct != "image/x-icon" {
		t.Fatalf("ICO 识别失败: %q %v", ct, ok)
	}
	pngData := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}
	if ct, ok := sniffFavicon(pngData); !ok || ct != "image/png" {
		t.Fatalf("PNG 识别失败: %q %v", ct, ok)
	}
	// SVG / GIF / 文本都必须被拒绝，避免上传任意文件冒充图标。
	for _, bad := range [][]byte{
		[]byte("<svg></svg>"),
		[]byte("GIF89a"),
		[]byte("hello"),
		{},
	} {
		if _, ok := sniffFavicon(bad); ok {
			t.Fatalf("不应接受未知格式: %q", bad)
		}
	}
}

// TestDecodeBase64Lenient 校验 Base64 与 dataURL 兼容解码。
func TestDecodeBase64Lenient(t *testing.T) {
	raw := []byte{0x00, 0x00, 0x01, 0x00, 0xFF}
	std := base64.StdEncoding.EncodeToString(raw)
	dataURL := "data:image/x-icon;base64," + std

	for _, in := range []string{std, dataURL, " " + std + "\n"} {
		got, err := decodeBase64Lenient(in)
		if err != nil {
			t.Fatalf("解码 %q 失败: %v", in, err)
		}
		if string(got) != string(raw) {
			t.Fatalf("解码结果不一致: %v", got)
		}
	}
	// URL-safe 变体也要支持。
	urlSafe := base64.RawURLEncoding.EncodeToString(raw)
	if got, err := decodeBase64Lenient(urlSafe); err != nil || string(got) != string(raw) {
		t.Fatalf("URL-safe 解码失败: %v %v", got, err)
	}
	if _, err := decodeBase64Lenient(""); err == nil {
		t.Fatal("空内容应报错")
	}
	if _, err := decodeBase64Lenient("不是 base64"); err == nil {
		t.Fatal("非法内容应报错")
	}
}

// TestServeFaviconDefault 校验未自定义时回落到内嵌图标，且带正确响应头。
func TestServeFaviconDefault(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	s.settings.Store(MasterSettings{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	s.serveFavicon(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("默认图标应返回 200，实际 %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/x-icon" {
		t.Fatalf("Content-Type 错误: %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("缺少 nosniff 头")
	}
	body := rec.Body.Bytes()
	if len(body) < 4 || body[0] != 0x00 || body[1] != 0x00 || body[2] != 0x01 || body[3] != 0x00 {
		t.Fatalf("内嵌图标不是有效的 ICO（长度 %d）", len(body))
	}
}

// TestApplyBrandingFaviconVersion 校验 favicon 版本占位符替换。
func TestApplyBrandingFaviconVersion(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	s.settings.Store(MasterSettings{FaviconCustom: true, FaviconVersion: "abc123"})
	page := `<link rel="icon" href="/admin/favicon.ico?v=<!--FAVICON_VERSION-->">`
	got := s.applyBranding(page)
	if !strings.Contains(got, "v=abc123") {
		t.Fatalf("favicon 版本未注入: %s", got)
	}
	if strings.Contains(got, "FAVICON_VERSION") {
		t.Fatalf("占位符未被替换: %s", got)
	}

	// 未自定义时版本为 default，仅注入安全字符。
	s.settings.Store(MasterSettings{})
	if got := s.applyBranding(page); !strings.Contains(got, "v=default") {
		t.Fatalf("默认图标版本错误: %s", got)
	}
}
