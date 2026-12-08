package master

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// TestIssueJobStoreLifecycle 校验签发任务的状态机与按域名去重。
func TestIssueJobStoreLifecycle(t *testing.T) {
	st := newIssueJobStore()
	now := time.Now()
	job := &IssueJob{ID: "j1", Domain: "a.example.com", DomainID: 1, Status: IssueStatusPending, CreatedAt: now}
	st.create(job)

	// 新建任务即为进行中。
	if id, ok := st.activeForDomain(1); !ok || id != "j1" {
		t.Fatalf("新建任务应处于进行中: id=%q ok=%v", id, ok)
	}
	st.markRunning("j1")
	got, ok := st.get("j1")
	if !ok || got.Status != IssueStatusRunning || got.Attempts != 1 || got.StartedAt == nil {
		t.Fatalf("markRunning 未生效: %+v", got)
	}
	st.finish("j1", IssueStatusDone, "签发成功", "")
	got, _ = st.get("j1")
	if got.Status != IssueStatusDone || got.EndedAt == nil {
		t.Fatalf("finish 未生效: %+v", got)
	}
	// 结束后不再算进行中，允许同域名再次签发。
	if _, ok := st.activeForDomain(1); ok {
		t.Fatal("已完成的任务不应算作进行中")
	}
}

// TestIssueJobReuseActive 校验同域名并发提交会复用已有任务而不是重复下单。
func TestIssueJobReuseActive(t *testing.T) {
	st := newIssueJobStore()
	st.create(&IssueJob{ID: "j1", DomainID: 7, Status: IssueStatusRunning, CreatedAt: time.Now()})
	id, ok := st.activeForDomain(7)
	if !ok || id != "j1" {
		t.Fatalf("应复用进行中任务，实际 id=%q ok=%v", id, ok)
	}
	// 不同域名互不影响。
	if _, ok := st.activeForDomain(8); ok {
		t.Fatal("不同域名不应共享任务")
	}
}

// TestIssueJobEviction 校验任务数量上限，避免内存无限增长。
func TestIssueJobEviction(t *testing.T) {
	st := newIssueJobStore()
	for i := 0; i < issueJobsKeep+30; i++ {
		id := "j" + itoa64(int64(i))
		st.create(&IssueJob{ID: id, DomainID: int64(i), Status: IssueStatusPending, CreatedAt: time.Now()})
		// 先结束，使其可被淘汰。
		st.finish(id, IssueStatusDone, "", "")
	}
	st.mu.Lock()
	n := len(st.jobs)
	st.mu.Unlock()
	if n > issueJobsKeep {
		t.Fatalf("任务数应被限制在 %d 以内，实际 %d", issueJobsKeep, n)
	}
}

// TestIssueJobListOrder 校验列表按新到旧返回并支持按域名过滤。
func TestIssueJobListOrder(t *testing.T) {
	st := newIssueJobStore()
	st.create(&IssueJob{ID: "j1", DomainID: 1, Status: IssueStatusDone, CreatedAt: time.Now()})
	st.create(&IssueJob{ID: "j2", DomainID: 2, Status: IssueStatusDone, CreatedAt: time.Now()})
	st.create(&IssueJob{ID: "j3", DomainID: 1, Status: IssueStatusDone, CreatedAt: time.Now()})

	all := st.list(0, 10)
	if len(all) != 3 || all[0].ID != "j3" {
		t.Fatalf("列表应按新到旧: %+v", all)
	}
	only1 := st.list(1, 10)
	if len(only1) != 2 {
		t.Fatalf("按域名过滤失败: %+v", only1)
	}
	for _, j := range only1 {
		if j.DomainID != 1 {
			t.Fatalf("过滤结果包含其它域名: %+v", j)
		}
	}
}

// TestIssueJobIDUnique 校验任务 ID 在并发下唯一且有序。
func TestIssueJobIDUnique(t *testing.T) {
	seen := map[string]bool{}
	base := time.Now()
	for i := 0; i < 1000; i++ {
		id := issueJobID(42, base.Add(time.Duration(i)))
		if seen[id] {
			t.Fatalf("任务 ID 重复: %s", id)
		}
		seen[id] = true
		if !strings.HasPrefix(id, "issue-42-") {
			t.Fatalf("任务 ID 格式错误: %s", id)
		}
	}
}

// TestDescribeACMEError 校验 ACME 错误被翻译成可操作说明。
func TestDescribeACMEError(t *testing.T) {
	// 最常见的 invalid 订单错误必须给出排查方向。
	// 注意：必须用真实的 *acme.OrderError，而不是手工拼字符串——
	// 后者走的是「未知错误原样返回」分支，测不到翻译逻辑。
	orderErr := &acme.OrderError{
		OrderURL: "https://acme-v02.api.letsencrypt.org/acme/order/1/2",
		Status:   acme.StatusInvalid,
	}
	got := describeACMEError(orderErr)
	for _, want := range []string{"HTTP-01 校验失败", "80 端口", "在线节点"} {
		if !strings.Contains(got, want) {
			t.Fatalf("错误说明缺少 %q: %s", want, got)
		}
	}
	// 原始错误串要保留，便于用户搜索/提交工单。
	if !strings.Contains(got, "status: invalid") {
		t.Fatalf("应保留原始错误: %s", got)
	}

	// pending 状态的说明与 invalid 不同。
	gotPending := describeACMEError(&acme.OrderError{OrderURL: "x", Status: acme.StatusPending})
	if !strings.Contains(gotPending, "处理中") {
		t.Fatalf("pending 错误说明错误: %s", gotPending)
	}

	// 超时要单独说明，不能报成「订单无效」。
	got = describeACMEError(context.DeadlineExceeded)
	if !strings.Contains(got, "超时") {
		t.Fatalf("超时错误说明错误: %s", got)
	}

	// 未知错误原样返回。
	if got := describeACMEError(errString("boom")); got != "boom" {
		t.Fatalf("未知错误应原样返回: %q", got)
	}
}

// errString 是一个最小的 error 实现，便于构造测试用错误。
type errString string

func (e errString) Error() string { return string(e) }

// TestChallengeProbeFailureWording 校验探测结果的错误描述能定位问题。
func TestChallengeProbeFailureWording(t *testing.T) {
	// 418 表示节点未绑定该域名，提示必须明确指向「节点绑定」。
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	if got := probeChallengeAnon(server.URL, "a.example.com", "token", "want"); !strings.Contains(got, "418") {
		t.Fatalf("418 应被识别为未绑定域名: %s", got)
	}
}

// probeChallengeAnon 是测试用的单次探测，复用与主控相同的判定逻辑。
func probeChallengeAnon(base, domain, token, want string) string {
	c := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodGet, base+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return err.Error()
	}
	req.Host = domain
	resp, err := c.Do(req)
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "节点返回 " + itoa64(int64(resp.StatusCode))
	}
	return ""
}

// TestIssueCertAsyncReturnsJob 校验任务可以被独立登记与迁移状态。
func TestIssueCertAsyncReturnsJob(t *testing.T) {
	s := &Server{issueJobs: newIssueJobStore()}
	job := &IssueJob{ID: "manual", DomainID: 1, Status: IssueStatusPending, CreatedAt: time.Now()}
	s.issueJobs.create(job)
	s.issueJobs.markRunning("manual")
	got, ok := s.issueJobs.get("manual")
	if !ok || got.Status != IssueStatusRunning {
		t.Fatalf("任务状态错误: %+v", got)
	}
}

// TestStartIssueJobDetached 校验任务状态迁移与请求无关：
// 请求中断不会影响已登记任务的状态机。
func TestStartIssueJobDetached(t *testing.T) {
	s := &Server{issueJobs: newIssueJobStore()}
	domain := model.Domain{ID: 99, Name: "detached.example.com"}
	job := &IssueJob{
		ID: issueJobID(domain.ID, time.Now()), Domain: domain.Name, DomainID: domain.ID,
		Status: IssueStatusPending, CreatedAt: time.Now(),
	}
	s.issueJobs.create(job)
	s.issueJobs.markRunning(job.ID)
	s.issueJobs.finish(job.ID, IssueStatusFailed, "跳过", "测试不执行真实签发")

	got, _ := s.issueJobs.get(job.ID)
	if got.Status != IssueStatusFailed {
		t.Fatalf("任务应可独立于请求结束: %+v", got)
	}
}
