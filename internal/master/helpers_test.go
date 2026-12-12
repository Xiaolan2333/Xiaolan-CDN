package master

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestEpaySignIgnoresSignAndEmpty(t *testing.T) {
	params := map[string]string{
		"pid": "1001", "money": "9.90", "name": "套餐",
		"out_trade_no": "CDN1", "sign_type": "MD5", "sign": "ignored",
		"empty": "",
	}
	got := epaySign(params, "secret")
	if got == "" || len(got) != 32 {
		t.Fatalf("签名长度异常: %q", got)
	}
	// 同样参数顺序打乱后必须得到相同签名。
	shuffled := map[string]string{
		"name": "套餐", "out_trade_no": "CDN1", "pid": "1001",
		"money": "9.90", "empty": "", "sign_type": "MD5", "sign": "other",
	}
	if epaySign(shuffled, "secret") != got {
		t.Fatal("签名应对参数顺序不敏感")
	}
	if epaySign(params, "another") == got {
		t.Fatal("不同 key 应产生不同签名")
	}
}

func TestMaskDNSSecret(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"abc", "***"},
		{"123456", "******"},
		{"abcdefghij", "abc***hij"},
	}
	for _, c := range cases {
		if got := maskDNSSecret(c.in); got != c.want {
			t.Errorf("maskDNSSecret(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

func TestParseCustomCertificateRejectsInvalid(t *testing.T) {
	if _, err := parseCustomCertificate("", "", "a.test"); err == nil {
		t.Fatal("空证书应报错")
	}
	if _, err := parseCustomCertificate("not-a-cert", "not-a-key", "a.test"); err == nil {
		t.Fatal("非法证书应报错")
	}
}

func TestParseIDRejectsInvalid(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/domains/abc", nil)
	req.SetPathValue("id", "abc")
	if _, err := parseID(req, "id"); err == nil {
		t.Fatal("非法 ID 应返回错误")
	}
	req.SetPathValue("id", "0")
	if _, err := parseID(req, "id"); err == nil {
		t.Fatal("非正数 ID 应返回错误")
	}
	req.SetPathValue("id", "12")
	if id, err := parseID(req, "id"); err != nil || id != 12 {
		t.Fatalf("合法 ID 解析失败: %d %v", id, err)
	}
}

func TestDefaultDomainSettingsJSON(t *testing.T) {
	st := model.DefaultDomainSettings()
	if st.CacheKeyQuery != "all" || st.CacheKeyCase != "sensitive" {
		t.Fatalf("默认缓存 Key 配置异常: %+v", st)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var back model.DomainSettings
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.StatusTTL != 0 {
		t.Fatalf("默认状态码 TTL 异常: %d", back.StatusTTL)
	}
	if back.FiveSecondTTLSec != 600 {
		t.Fatalf("默认盾验证有效期异常: %d", back.FiveSecondTTLSec)
	}
	if back.Passthrough {
		t.Fatal("透传模式默认应关闭")
	}
}

func TestNewServerDoesNotPanicWithoutSettings(t *testing.T) {
	s := &Server{log: log.New(io.Discard, "", 0)}
	got := s.setting()
	if got.HeartbeatTimeoutSec != 15 || got.PurgeIntervalSec != 5 {
		t.Fatalf("缺省设置异常: %+v", got)
	}
}
