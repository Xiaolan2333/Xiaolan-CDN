package master

import (
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestApplyDefaultHostRewrite 校验默认回源 Host 重写只填充未单独设置的站点：
// 站点自己的 host_rewrite 优先；默认值为空时不改动任何站点。
func TestApplyDefaultHostRewrite(t *testing.T) {
	snap := &model.Snapshot{Domains: []model.DomainConfig{
		{ID: 1, Name: "a.test", Settings: model.DomainSettings{HostRewrite: "own.example.com"}},
		{ID: 2, Name: "b.test", Settings: model.DomainSettings{}},
		{ID: 3, Name: "c.test", Settings: model.DomainSettings{HostRewrite: "  "}},
	}}
	applyDefaultHostRewrite(snap, " www.default.example.com ")
	if got := snap.Domains[0].Settings.HostRewrite; got != "own.example.com" {
		t.Fatalf("站点自己的 Host 重写必须优先: %q", got)
	}
	for _, i := range []int{1, 2} {
		if got := snap.Domains[i].Settings.HostRewrite; got != "www.default.example.com" {
			t.Fatalf("未设置时应填充默认值（域名 #%d）: %q", snap.Domains[i].ID, got)
		}
	}

	// 默认值为空（或纯空白）时不启用。
	snap2 := &model.Snapshot{Domains: []model.DomainConfig{{ID: 4, Name: "d.test"}}}
	applyDefaultHostRewrite(snap2, "   ")
	if snap2.Domains[0].Settings.HostRewrite != "" {
		t.Fatal("未配置默认值时应保持为空")
	}

	// nil 快照不应 panic。
	applyDefaultHostRewrite(nil, "x.example.com")
}
