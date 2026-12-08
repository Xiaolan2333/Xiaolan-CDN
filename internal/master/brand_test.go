package master

import (
	"io"
	"log"
	"strings"
	"testing"
)

// TestApplyBranding 校验品牌占位符替换、默认值与 HTML 转义。
func TestApplyBranding(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	s := &Server{log: logger}
	page := `<div class="brand"><a href="/admin/overview.html"><!--BRAND_TEXT--></a> <!--BRAND_BADGE--></div>`

	// 未配置时使用默认值（模拟数据库中尚无对应记录）。
	s.settings.Store(MasterSettings{brandBadgeUnset: true})
	got := s.applyBranding(page)
	if !strings.Contains(got, "Xiaolan-CDN") {
		t.Fatalf("默认品牌文字缺失: %s", got)
	}
	if !strings.Contains(got, `<span class="badge">V0.2.0</span>`) {
		t.Fatalf("默认徽标缺失: %s", got)
	}
	if strings.Contains(got, "BRAND_TEXT") || strings.Contains(got, "BRAND_BADGE") {
		t.Fatalf("占位符未被替换: %s", got)
	}

	// 自定义值生效，且 HTML 特殊字符被转义，不能注入脚本。
	s.settings.Store(MasterSettings{BrandText: `我的 <b>CDN</b>`, BrandBadge: `EDGE & "prod"`})
	got = s.applyBranding(page)
	if !strings.Contains(got, "我的 &lt;b&gt;CDN&lt;/b&gt;") {
		t.Fatalf("品牌文字未转义: %s", got)
	}
	if strings.Contains(got, "<b>CDN</b>") {
		t.Fatal("品牌文字中的 HTML 不应原样输出")
	}
	if !strings.Contains(got, "EDGE &amp; &#34;prod&#34;") {
		t.Fatalf("徽标未转义: %s", got)
	}

	// 徽标显式清空表示不显示；品牌文字留空应回落默认值，避免左上角空白。
	s.settings.Store(MasterSettings{BrandText: "Edge Panel", BrandBadge: "", brandBadgeUnset: false})
	got = s.applyBranding(page)
	if strings.Contains(got, "badge") {
		t.Fatalf("留空徽标时不应输出 badge 元素: %s", got)
	}
	if !strings.Contains(got, "Edge Panel") {
		t.Fatalf("自定义品牌文字缺失: %s", got)
	}

	// 品牌文字留空时必须回落默认值，不能出现空白标题。
	s.settings.Store(MasterSettings{BrandText: "   ", BrandBadge: "X"})
	got = s.applyBranding(page)
	if !strings.Contains(got, "Xiaolan-CDN") {
		t.Fatalf("空品牌文字应回落默认值: %s", got)
	}
}

// TestSanitizeBrand 校验品牌字样的清理规则。
func TestSanitizeBrand(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"  CDN   控制台  ", 40, "CDN 控制台"},
		{"a\tb\nc", 40, "a b c"},
		{"x\x00y\x07z", 40, "xyz"},
		{strings.Repeat("长", 50), 10, strings.Repeat("长", 10)},
		{"", 40, ""},
	}
	for _, c := range cases {
		if got := sanitizeBrand(c.in, c.max); got != c.want {
			t.Errorf("sanitizeBrand(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}
