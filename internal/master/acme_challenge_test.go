package master

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// fakeNode 模拟一个边缘节点：可配置它是否认识某个挑战 token。
type fakeNode struct {
	server *httptest.Server
	token  string // 认识的 token
	resp   string // 对应的应答内容

	mu       sync.Mutex
	requests int
	// boundDomain 为 true 时返回 418（模拟站点未绑定）
	unbound bool
}

func newFakeNode(t *testing.T) *fakeNode {
	t.Helper()
	f := &fakeNode{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests++
		f.mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			http.NotFound(w, r)
			return
		}
		if f.unbound {
			// 与真实节点一致：未绑定域名返回 418 且无响应体。
			w.WriteHeader(http.StatusTeapot)
			return
		}
		gotToken := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		if gotToken != f.token {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, f.resp)
	}))
	t.Cleanup(f.server.Close)
	return f
}

// TestSaveChallengeUsesDatabaseClock 锁定挑战过期时间由数据库时钟派生。
//
// 历史 bug：过期时间用 Go 本地时间写入（DSN loc=Local 按主控 OS 时区序列化），
// 读取却用 MySQL 的 NOW(3) 过滤。主控与 MySQL 时钟相差超过 30 分钟且方向为
// MySQL 快时，挑战一写入就已过期，永远进不了配置快照，节点上永远 404。
// 现在写入与读取统一用数据库自身时钟（DATE_ADD(NOW(3))）。
func TestSaveChallengeUsesDatabaseClock(t *testing.T) {
	src := mustReadSource(t, "feature_store.go")
	i := strings.Index(src, "func (s *Store) SaveChallenge")
	if i < 0 {
		t.Fatal("未找到 SaveChallenge")
	}
	seg := src[i : i+900]
	if !strings.Contains(seg, "DATE_ADD(NOW(3)") {
		t.Fatal("SaveChallenge 的过期时间必须用数据库时钟（DATE_ADD(NOW(3))）派生")
	}
	if strings.Contains(seg, "time.Now().Add(") {
		t.Fatal("SaveChallenge 不得再用 Go 本地时间写过期时间（时钟/时区错位会导致立即过期）")
	}
}

// TestChallengeSnapshotCarriesRelativeTTL 快照下发的挑战必须带相对时长
// ttl_seconds：节点用它自己的时钟本地起算截止时间，
// 跨机器绝对时间不再参与有效期判定。
func TestChallengeSnapshotCarriesRelativeTTL(t *testing.T) {
	raw, err := json.Marshal(model.Snapshot{
		ACMEChallenges: []model.ACMEChallenge{{Token: "t", Response: "r", TTLSeconds: 120}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ttl_seconds":120`) {
		t.Fatalf("快照应携带相对时长 ttl_seconds: %s", raw)
	}
}

// TestNodePort80Base 校验从节点登记地址提取 80 端口基址：
// 管理面/数据面登记端口不是 CA 校验入口，探测必须显式用 80。
func TestNodePort80Base(t *testing.T) {
	cases := []struct{ in, want string }{
		{"1.2.3.4:8000", "http://1.2.3.4:80"},
		{"1.2.3.4", "http://1.2.3.4:80"},
		{"http://1.2.3.4:8000", "http://1.2.3.4:80"},
		{"example.com", "http://example.com:80"},
		{"[::1]:8080", "http://[::1]:80"},
		{"", ""},
	}
	for _, c := range cases {
		if got := nodePort80Base(c.in); got != c.want {
			t.Errorf("nodePort80Base(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

// TestWaitChallengeReachableSucceeds 校验挑战能在节点上访问时立即通过。
func TestWaitChallengeReachableSucceeds(t *testing.T) {
	f := newFakeNode(t)
	f.token = "tok-1"
	f.resp = "tok-1.answer"

	client := &http.Client{Timeout: 5 * time.Second}
	res := probeChallenge(context.Background(), client,
		f.server.URL, "a.example.com", "tok-1", "tok-1.answer")
	if !res.ok {
		t.Fatalf("挑战可达时应通过: %v", res.err)
	}
}

// TestWaitChallengeReachableMismatch 校验内容不符会被识别。
func TestWaitChallengeReachableMismatch(t *testing.T) {
	f := newFakeNode(t)
	f.token = "tok-1"
	f.resp = "wrong-answer"

	client := &http.Client{Timeout: 5 * time.Second}
	res := probeChallenge(context.Background(), client,
		f.server.URL, "a.example.com", "tok-1", "expected-answer")
	if res.ok || res.err == nil {
		t.Fatal("内容不符时不应通过")
	}
	if !strings.Contains(res.err.Error(), "内容不符") {
		t.Fatalf("错误信息应指明内容不符: %v", res.err)
	}
}

// TestChallengePublic404Blocks 探测目标已改为 CA 真正访问的公网挑战地址
// （域名 80 端口 + 域名 Host 头），因此 404 是决定性的：必须阻断并说明。
func TestChallengePublic404Blocks(t *testing.T) {
	f := newFakeNode(t) // token 为空：任何 token 都返回 404
	srv := &Server{client: &http.Client{Timeout: 5 * time.Second}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "answer",
		[]challengeTarget{{addr: f.server.URL, name: "公网挑战地址", isPublic: true}}, nil, 0)
	if err == nil {
		t.Fatal("公网挑战地址 404 时必须阻断，否则 CA 校验必然失败")
	}
	if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "公网挑战地址") {
		t.Fatalf("错误信息应指明公网挑战地址 404: %v", err)
	}
}

// TestChallengeDNSMismatchDiagnosis 公网地址 404 但某个节点 80 端口已能
// 应答挑战时，应提示「域名很可能没有解析到该节点」。
func TestChallengeDNSMismatchDiagnosis(t *testing.T) {
	dead := newFakeNode(t) // 公网地址指向的服务器上没有挑战 → 404
	ready := newFakeNode(t)
	ready.token = "tok-1"
	ready.resp = "tok-1.answer"

	srv := &Server{client: &http.Client{Timeout: 5 * time.Second}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "tok-1.answer",
		[]challengeTarget{
			{addr: dead.server.URL, name: "公网挑战地址", isPublic: true},
			{addr: ready.server.URL, name: "node-kr"},
		}, nil, 0)
	if err == nil {
		t.Fatal("公网地址 404 时应阻断")
	}
	if !strings.Contains(err.Error(), "没有解析到该节点") || !strings.Contains(err.Error(), "node-kr") {
		t.Fatalf("应给出 DNS 指向诊断: %v", err)
	}
}

// TestChallengePushFailureReported 挑战从未成功推送到任何节点时，
// 必须直接报告推送链路错误（这才是 404 的根因），而不是只说 404。
func TestChallengePushFailureReported(t *testing.T) {
	f := newFakeNode(t) // 任何 token 都 404

	srv := &Server{client: &http.Client{Timeout: 5 * time.Second}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "answer",
		[]challengeTarget{{addr: f.server.URL, name: "公网挑战地址", isPublic: true}},
		func() (int, []string) {
			return 0, []string{"节点 TencentCloud-KR（http://43.0.0.1:8000）: EOF"}
		}, 0)
	if err == nil {
		t.Fatal("推送全部失败时应阻断")
	}
	if !strings.Contains(err.Error(), "推送到节点管理面") || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("应报告推送链路失败原因: %v", err)
	}
}

// TestChallengePushSuccessKeepsDiagnosis 推送成功过（节点确认收到快照）
// 之后仍 404，说明是域名解析/80 端口的问题，应保留原有诊断而不是报推送失败。
func TestChallengePushSuccessKeepsDiagnosis(t *testing.T) {
	dead := newFakeNode(t)
	ready := newFakeNode(t)
	ready.token = "tok-1"
	ready.resp = "tok-1.answer"

	srv := &Server{client: &http.Client{Timeout: 5 * time.Second}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "tok-1.answer",
		[]challengeTarget{
			{addr: dead.server.URL, name: "公网挑战地址", isPublic: true},
			{addr: ready.server.URL, name: "node-kr"},
		},
		func() (int, []string) { return 1, nil }, 0)
	if err == nil {
		t.Fatal("推送成功但公网 404 时仍应阻断")
	}
	if strings.Contains(err.Error(), "推送到节点管理面") {
		t.Fatalf("推送已成功过，不应报推送失败: %v", err)
	}
	if !strings.Contains(err.Error(), "没有解析到该节点") {
		t.Fatalf("应保留 DNS 指向诊断: %v", err)
	}
}

// TestChallengePublicUnreachableFallsBack 主控连不上公网挑战地址时不能
// 据此阻断（可能是主控自身网络/DNS 问题），节点已就绪则放行给 CA。
func TestChallengePublicUnreachableFallsBack(t *testing.T) {
	ready := newFakeNode(t)
	ready.token = "tok-1"
	ready.resp = "tok-1.answer"

	srv := &Server{client: &http.Client{Timeout: 500 * time.Millisecond}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "tok-1.answer",
		[]challengeTarget{
			// 必然连不上的地址。
			{addr: "http://127.0.0.1:1", name: "公网挑战地址", isPublic: true},
			{addr: ready.server.URL, name: "node-kr"},
		}, nil, 0)
	if err != nil {
		t.Fatalf("公网地址不可达且节点已就绪时应放行: %v", err)
	}
}

// TestChallengeAllUnreachablePasses 主控连不上任何目标时放行：
// 网络层失败无法代表 CA 的公网校验结果。
func TestChallengeAllUnreachablePasses(t *testing.T) {
	srv := &Server{client: &http.Client{Timeout: 500 * time.Millisecond}}
	err := srv.checkChallengeTargetsWithTimeout(context.Background(),
		"a.example.com", "tok-1", "answer",
		[]challengeTarget{
			{addr: "http://127.0.0.1:1", name: "公网挑战地址", isPublic: true},
			{addr: "http://127.0.0.1:1", name: "node-kr"},
		}, nil, 0)
	if err != nil {
		t.Fatalf("全部不可达时应放行交由 CA 校验: %v", err)
	}
}

// TestWaitChallengeReachableUnbound 校验节点未绑定域名时给出明确提示。
func TestWaitChallengeReachableUnbound(t *testing.T) {
	f := newFakeNode(t)
	f.unbound = true

	client := &http.Client{Timeout: 5 * time.Second}
	res := probeChallenge(context.Background(), client,
		f.server.URL, "a.example.com", "tok-1", "answer")
	if res.ok || res.err == nil {
		t.Fatal("418 时不应通过")
	}
	// 418 是「域名未绑定」，提示必须能让用户直接定位。
	if !strings.Contains(res.err.Error(), "418") && !strings.Contains(res.err.Error(), "未绑定") {
		t.Fatalf("错误信息应指明未绑定: %v", res.err)
	}
}

// TestWaitChallengeReachableHostHeader 校验探测请求带的是目标域名，
// 否则节点的虚拟主机路由会把请求当成未知站点。
func TestWaitChallengeReachableHostHeader(t *testing.T) {
	var gotHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, "answer")
	}))
	defer server.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	_ = probeChallenge(context.Background(), client, server.URL,
		"target.example.com", "tok", "answer")
	if gotHost != "target.example.com" {
		t.Fatalf("探测请求必须带目标域名作为 Host，实际 %q", gotHost)
	}
}

// TestWaitChallengeReachableNoNodes 校验没有节点时提前失败并给出原因。
func TestWaitChallengeReachableNoNodes(t *testing.T) {
	srv := &Server{client: &http.Client{Timeout: time.Second}}
	err := srv.checkChallengeTargets(context.Background(), "a.example.com", "tok", "answer", nil)
	if err == nil || !strings.Contains(err.Error(), "边缘节点") {
		t.Fatalf("没有节点时应提示添加节点: %v", err)
	}
}

// TestChallengeProbeDistinguishesNoRoute 校验「连不上」与「连上但内容错」
// 被区分对待：前者不能阻断签发（主控可能与节点不在同一网络），
// 后者必须阻断（说明配置确实没下发）。
func TestChallengeProbeDistinguishesNoRoute(t *testing.T) {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	// 用一个必然连不上的地址。
	res := probeChallenge(context.Background(), client,
		"http://127.0.0.1:1", "a.example.com", "tok", "want")
	if res.ok {
		t.Fatal("连不上不应判定为可达")
	}
	if !res.unreachable {
		t.Fatal("连接失败必须标记为 unreachable，否则 NAT 场景会被误阻断")
	}
	if res.err == nil {
		t.Fatal("应记录错误原因")
	}
}
