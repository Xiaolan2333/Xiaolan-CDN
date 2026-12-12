package master

import (
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestValidateOriginRouteInput 校验分路径回源规则的输入。
// 历史缺陷：主源站创建时校验了 http(s):// 前缀，分路径回源没有校验——
// 不带协议的回源地址会在节点侧拼 URL 时失败，命中该规则的所有路径都 502，
// 表现为"除了 / 其它都不正常"。
func TestValidateOriginRouteInput(t *testing.T) {
	cases := []struct {
		name    string
		route   model.OriginRoute
		wantErr string
	}{
		{"合法 HTTPS 源站", model.OriginRoute{PathPattern: "/api", Origin: "https://api.example.com"}, ""},
		{"合法 HTTP 源站", model.OriginRoute{PathPattern: "/api", Origin: "http://127.0.0.1:9000"}, ""},
		{"留空回退默认源站", model.OriginRoute{PathPattern: "/api", Origin: ""}, ""},
		{"缺协议", model.OriginRoute{PathPattern: "/api", Origin: "api.example.com"}, "http"},
		{"回源地址带路径", model.OriginRoute{PathPattern: "/api", Origin: "https://api.example.com/base"}, "scheme://host"},
		{"路径匹配为空", model.OriginRoute{PathPattern: "  ", Origin: "http://x.com"}, "路径匹配"},
		{"Host 带协议", model.OriginRoute{PathPattern: "/api", HostRewrite: "https://x.com"}, "回源 Host"},
		{"Host 带路径", model.OriginRoute{PathPattern: "/api", HostRewrite: "x.com/api"}, "回源 Host"},
		{"合法 Host", model.OriginRoute{PathPattern: "/api", HostRewrite: "api.example.com:8443"}, ""},
	}
	for _, c := range cases {
		err := validateOriginRouteInput(&c.route)
		if c.wantErr == "" {
			if err != nil {
				t.Errorf("%s: 不应报错: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: 期望错误包含 %q, 实际 %v", c.name, c.wantErr, err)
		}
	}
	// 校验会规整空白。
	r := model.OriginRoute{PathPattern: "  /api  ", Origin: " http://x.com ", HostRewrite: " x.com "}
	if err := validateOriginRouteInput(&r); err != nil {
		t.Fatalf("合法输入不应报错: %v", err)
	}
	if r.PathPattern != "/api" || r.Origin != "http://x.com" || r.HostRewrite != "x.com" {
		t.Fatalf("输入应被规整: %q %q %q", r.PathPattern, r.Origin, r.HostRewrite)
	}
}
