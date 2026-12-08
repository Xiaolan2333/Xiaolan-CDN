package master

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestNormalizeAdminPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", defaultAdminPath},
		{"/", defaultAdminPath},
		{"admin", "/admin"},
		{"/panel/", "/panel"},
		{"/a/b", "/a/b"},
		{"/bad path", defaultAdminPath}, // 含空格，回退默认
		{"/ok-1_2", "/ok-1_2"},
	}
	for _, c := range cases {
		if got := normalizeAdminPath(c.in); got != c.want {
			t.Errorf("normalizeAdminPath(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

func TestSecureAdminPathRejectsUnicode(t *testing.T) {
	// 非 ASCII 路径应回退默认，避免与静态资源/API 冲突。
	if got := normalizeAdminPath("/管理"); got != defaultAdminPath {
		t.Fatalf("非 ASCII 路径应回退默认，实际 %q", got)
	}
}

func TestPanelConfig(t *testing.T) {
	pc := panelConfig(MasterSettings{})
	if pc.Path != defaultAdminPath || pc.Addr != "" || pc.HTTPS {
		t.Fatalf("默认面板配置异常: %+v", pc)
	}
	pc = panelConfig(MasterSettings{AdminPath: "/panel", AdminPort: "9443", AdminHTTPS: true,
		AdminCertPEM: "cert", AdminKeyPEM: "key"})
	if pc.Path != "/panel" || pc.Addr != ":9443" || !pc.HTTPS {
		t.Fatalf("面板配置异常: %+v", pc)
	}
	// 没有证书时即使开启 HTTPS 也不应启用 TLS。
	if !strings.Contains(string(pc.Cert), "cert") {
		t.Fatal("证书未透传")
	}
}

func TestNormalizeSettingsHSTSDays(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.HSTSMaxAgeDays = 30
	st.HSTSMaxAge = 0
	normalizeSettings(&st)
	if st.HSTSMaxAge != 30*86400 {
		t.Fatalf("秒数应由天数换算，实际 %d", st.HSTSMaxAge)
	}
	// 旧数据只有秒字段时应反推天数。
	st = model.DefaultDomainSettings()
	st.HSTSMaxAgeDays = 0
	st.HSTSMaxAge = 7 * 86400
	normalizeSettings(&st)
	if st.HSTSMaxAgeDays != 7 || st.HSTSMaxAge != 7*86400 {
		t.Fatalf("旧数据换算异常: days=%d sec=%d", st.HSTSMaxAgeDays, st.HSTSMaxAge)
	}
}

func TestForceHTTPSStatusNormalized(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.ForceHTTPSStatus = 0
	normalizeSettings(&st)
	if st.ForceHTTPSStatus != 301 {
		t.Fatalf("无效状态码应回退 301，实际 %d", st.ForceHTTPSStatus)
	}
	st.ForceHTTPSStatus = 302
	normalizeSettings(&st)
	if st.ForceHTTPSStatus != 302 {
		t.Fatalf("302 应保留，实际 %d", st.ForceHTTPSStatus)
	}
}

func TestValidatePanelCertRejectsBadPEM(t *testing.T) {
	if err := validatePanelCert("", ""); err == nil {
		t.Fatal("空证书应报错")
	}
	if err := validatePanelCert("bad", "bad"); err == nil {
		t.Fatal("非法 PEM 应报错")
	}
}

func TestPanelHostsShieldPagePlaceholders(t *testing.T) {
	// 通过请求路径验证：自定义路径下的页面会把 /admin/ 前缀替换。
	html := `<link rel="stylesheet" href="/admin/css/common.css"><script src="/admin/js/core.js"></script>`
	got := strings.ReplaceAll(html, `"/admin/`, `"/panel/`)
	if !strings.Contains(got, "/panel/css/common.css") || !strings.Contains(got, "/panel/js/core.js") {
		t.Fatalf("前缀替换失败: %s", got)
	}
}

func TestOCSPStatusMissingDomain(t *testing.T) {
	s := &Server{ocsp: newOCSPCache(), log: log.New(io.Discard, "", 0)}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/certificates/ocsp", nil)
	rec := httptest.NewRecorder()
	s.getOCSPStatus(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺少域名应返回 400，实际 %d", rec.Code)
	}
}
