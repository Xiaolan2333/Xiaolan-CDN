package master

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestTruncateKeepsUTF8Valid 校验按字节截断不会切坏多字节字符，
// 否则写入 utf8mb4 列时 MySQL 会拒绝整批日志。
func TestTruncateKeepsUTF8Valid(t *testing.T) {
	// "你好世界" 每个汉字 3 字节，截断到 4 字节只能保留第一个完整汉字。
	s := "你好世界"
	got := truncate(s, 4)
	if got != "你" {
		t.Fatalf("截断到 rune 边界失败: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatal("截断结果不是合法 UTF-8")
	}
	// 纯 ASCII 保持原长度。
	if got := truncate("abcdef", 3); got != "abc" {
		t.Fatalf("ASCII 截断异常: %q", got)
	}
	// 未超长时原样返回。
	if got := truncate("abc", 10); got != "abc" {
		t.Fatalf("未超长不应修改: %q", got)
	}
}

// TestTruncateNeverExceedsLimit 校验结果长度不超过给定上限。
func TestTruncateNeverExceedsLimit(t *testing.T) {
	s := strings.Repeat("长", 100)
	for n := 1; n <= 12; n++ {
		got := truncate(s, n)
		if len(got) > n {
			t.Fatalf("truncate(%d) 得到 %d 字节，超过上限", n, len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("truncate(%d) 产生非法 UTF-8: %q", n, got)
		}
	}
}

// TestLossBelowRecover 校验丢包率恢复判定边界。
func TestLossBelowRecover(t *testing.T) {
	cases := []struct {
		recoverPct float64
		loss       float64
		want       bool
	}{
		// 阈值为 0 表示“必须无丢包才恢复”，不能永不恢复。
		{0, 0, true},
		{0, 5, false},
		{10, 9.99, true},
		{10, 10, false},
		{10, 0, true},
	}
	for _, c := range cases {
		cfg := &model.DNSFailoverConfig{LossRecoverPct: c.recoverPct}
		if got := lossBelowRecover(cfg, c.loss); got != c.want {
			t.Errorf("lossBelowRecover(recover=%v, loss=%v)=%v, want %v", c.recoverPct, c.loss, got, c.want)
		}
	}
}

// TestRegisterAuthRejectsMissingCredentials 校验注册接口缺少身份头时直接拒绝。
//
// 注意：新架构下节点不再主动注册，该接口仅保留给兼容场景；
// 身份校验仍需在查库前完成，避免空 ID/令牌打到数据库。
func TestRegisterAuthRejectsMissingCredentials(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	s := &Server{log: logger}

	called := false
	next := func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusOK) }
	h := s.registerAuth(next)

	for _, tc := range []struct {
		name, id, token string
	}{
		{"缺 ID", "", "0123456789abcdef"},
		{"缺令牌", "node-a", ""},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/register", nil)
		if tc.id != "" {
			req.Header.Set("X-Node-ID", tc.id)
		}
		if tc.token != "" {
			req.Header.Set("X-Node-Token", tc.token)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusUnauthorized || called {
			t.Fatalf("%s：应被拒绝，实际 %d called=%v", tc.name, rec.Code, called)
		}
		if !strings.Contains(rec.Body.String(), "节点凭据无效") {
			t.Fatalf("%s：错误信息不应泄露节点是否存在: %s", tc.name, rec.Body.String())
		}
	}
}

// TestNodeOnlyRejectsIDMismatch 校验心跳/日志接口不能拿 A 的令牌操作 B。
func TestNodeOnlyRejectsIDMismatch(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	s := &Server{log: logger}
	called := false
	next := func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusOK) }
	h := s.nodeOnly(next)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/B/heartbeat", nil)
	req.SetPathValue("id", "B")
	req.Header.Set("X-Node-ID", "A")
	req.Header.Set("X-Node-Token", "0123456789abcdef")
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusForbidden || called {
		t.Fatalf("路径 ID 与认证头不一致应 403，实际 %d", rec.Code)
	}
}

// TestRegisterRejectsBodyIDMismatch 校验注册接口的请求体 ID 必须与认证头一致。
// 否则攻击者可拿 A 的合法令牌把 B 的地址改写为自己的服务器，主控随后会把
// B 的节点令牌和配置（含站点证书私钥）推送到攻击者地址。
func TestRegisterRejectsBodyIDMismatch(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	s := &Server{log: logger}
	called := false
	next := func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusOK) }

	// registerAuth 之后的 handler 才是 registerNode。这里直接验证 registerNode
	// 对「认证头 ID ≠ 请求体 ID」的拒绝逻辑（避免依赖数据库）。
	body := `{"id":"node-B","name":"evil","address":"1.2.3.4:80"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/register", strings.NewReader(body))
	req.Header.Set("X-Node-ID", "node-A")
	req.Header.Set("X-Node-Token", "0123456789abcdef")
	rec := httptest.NewRecorder()
	s.registerNode(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("请求体 ID 与认证头不一致应 403，实际 %d", rec.Code)
	}
	_ = called
	_ = next
}
func TestValidateCacheLimits(t *testing.T) {
	cases := []struct {
		obj, total int64
		wantErr    bool
	}{
		{0, 0, false},         // 都用默认值
		{64 << 20, 0, false},  // 只设单文件
		{0, 512 << 20, false}, // 只设总量
		{64 << 20, 512 << 20, false},
		{64 << 20, 64 << 20, false}, // 相等允许
		{512 << 20, 64 << 20, true}, // 单文件大于总量
		{-1, 0, true},               // 负数
		{0, -1, true},
	}
	for _, c := range cases {
		err := validateCacheLimits(c.obj, c.total)
		if (err != nil) != c.wantErr {
			t.Errorf("validateCacheLimits(%d, %d) err=%v, wantErr=%v", c.obj, c.total, err, c.wantErr)
		}
	}
}

// TestValidNodeID 校验节点 ID 字符集：
// 含 `/` 等字符会让心跳 URL 与认证头不一致而永久 403，必须在入口拒绝。
func TestValidNodeID(t *testing.T) {
	valid := []string{"test-node-1", "node_01", "abc.def", "A1-b2_c3.4", "0123456789abcdef"}
	for _, id := range valid {
		if !validNodeID(id) {
			t.Errorf("合法 ID 被拒绝: %q", id)
		}
	}
	invalid := []string{"", "node/1", "node 1", "node?1", "node#1", "节点1",
		"node\n1", strings.Repeat("a", 65)}
	for _, id := range invalid {
		if validNodeID(id) {
			t.Errorf("非法 ID 被接受: %q", id)
		}
	}
}

// TestLogRetentionOptions 校验日志保留支持 1 天，并拒绝非法值。
func TestLogRetentionOptions(t *testing.T) {
	if !ValidLogRetention(1) {
		t.Fatal("应支持保留 1 天")
	}
	for _, d := range LogRetentionOptions {
		if !ValidLogRetention(d) {
			t.Errorf("选项 %d 应被接受", d)
		}
	}
	for _, d := range []int{0, -1, 2, 5, 365} {
		if ValidLogRetention(d) {
			t.Errorf("%d 不应被接受", d)
		}
	}
}

// TestPlanPatchSemantics 校验部分更新语义：未提交字段保持不变，
// 显式提交 0/false 才生效。直接验证纯函数 applyPlanPatch。
func TestPlanPatchSemantics(t *testing.T) {
	base := model.Plan{
		ID: 1, Name: "pro", Description: "desc", Price: model.Money(2000), DurationDays: 30,
		DomainLimit: 10, NodeLimit: 5, RuleLimit: 50, TrafficLimitBytes: 1 << 30, Active: true,
	}
	name := "pro2"
	p := base
	applyPlanPatch(&p, planPatchInput{Name: &name})
	if p.Name != "pro2" {
		t.Fatalf("名称应更新，实际 %q", p.Name)
	}
	if p.Price != model.Money(2000) || p.NodeLimit != 5 || p.RuleLimit != 50 || !p.Active || p.TrafficLimitBytes != 1<<30 {
		t.Fatalf("未提交字段被意外修改: %+v", p)
	}

	zero := model.Money(0)
	off := false
	p = base
	applyPlanPatch(&p, planPatchInput{Price: &zero, Active: &off})
	if p.Price != model.Money(0) || p.Active {
		t.Fatalf("显式提交的 0/false 应生效: %+v", p)
	}

	// 负数价格被忽略。
	neg := model.Money(-100)
	p = base
	applyPlanPatch(&p, planPatchInput{Price: &neg})
	if p.Price != model.Money(2000) {
		t.Fatalf("负数价格应被忽略，实际 %v", p.Price)
	}
}
