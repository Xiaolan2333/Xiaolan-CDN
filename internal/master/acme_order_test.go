package master

import (
	"os"
	"strings"
	"testing"
)

// mustReadSource 读取本包内的源文件，用于静态行为锁定测试。
func mustReadSource(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(raw)
}

// TestIssueCertificateBumpsVersionForChallenge 是一个静态回归测试，
// 用来锁定「保存挑战后必须递增配置版本」这一关键行为。
//
// 历史 bug：SaveChallenge 只写数据库、不递增 config_version，
// 于是主控轮询节点时认为配置没变化，不推送新快照，
// 节点上始终没有这次 ACME 的 token。CA 来校验时拿到 404，
// Let's Encrypt 直接把订单标记为 invalid，ZeroSSL 则一直 pending。
//
// 由于 issueCertificate 依赖真实 ACME 服务，无法在单测里端到端跑通，
// 这里检查源码：保存挑战与递增版本必须由同一个事务方法完成。
func TestIssueCertificateBumpsVersionForChallenge(t *testing.T) {
	src := mustReadSource(t, "acme.go")
	save := strings.Index(src, "SaveChallengeAndBumpConfigVersion(")
	if save < 0 {
		t.Fatal("未找到事务化 SaveChallengeAndBumpConfigVersion 调用")
	}
	accept := strings.Index(src[save:], "client.Accept(")
	if accept < 0 {
		t.Fatal("必须在 Accept 之前完成挑战下发与版本递增")
	}
	storeSrc := mustReadSource(t, "feature_store.go")
	method := strings.Index(storeSrc, "func (s *Store) SaveChallengeAndBumpConfigVersion(")
	if method < 0 {
		t.Fatal("未找到 SaveChallengeAndBumpConfigVersion")
	}
	tail := storeSrc[method:]
	if !strings.Contains(tail, "BeginTx(") || !strings.Contains(tail, "bumpConfigVersion(") ||
		!strings.Contains(tail, "tx.Commit()") {
		t.Fatal("挑战保存与配置版本递增必须在同一事务中提交")
	}
}

// TestChallengeProbeBeforeAccept 锁定「先探测可达性再提交 CA」的顺序。
func TestChallengeProbeBeforeAccept(t *testing.T) {
	src := mustReadSource(t, "acme.go")
	probe := strings.Index(src, "s.waitChallengeReachable(")
	if probe < 0 {
		t.Fatal("未找到 waitChallengeReachable 调用")
	}
	accept := strings.Index(src, "client.Accept(")
	if accept < 0 {
		t.Fatal("未找到 Accept 调用")
	}
	if probe > accept {
		t.Fatal("必须先在节点侧确认挑战可达，再提交给 CA 校验")
	}
}

// TestIssueJobUsesBackgroundContext 锁定后台任务不继承请求上下文。
//
// 如果签发用 r.Context()，用户关闭页面就会取消签发，
// 与「发起后可在后台自动执行」的要求直接冲突。
func TestIssueJobUsesBackgroundContext(t *testing.T) {
	src := mustReadSource(t, "acme_jobs.go")
	if !strings.Contains(src, "context.Background()") {
		t.Fatal("后台签发任务必须使用 context.Background() 派生，不能继承 HTTP 请求上下文")
	}
}

// TestWaitOrderHasTimeout 锁定订单等待的超时上限。
//
// acme 库的 WaitOrder 是无限循环：CA 一直返回 pending 时会一直挂着，
// 表现在前端就是「一直等待」。必须用带超时的 context 包一层。
func TestWaitOrderHasTimeout(t *testing.T) {
	src := mustReadSource(t, "acme.go")
	if !strings.Contains(src, "orderCtx") {
		t.Fatal("WaitOrder 必须使用带超时的 context，避免无限等待")
	}
	if !strings.Contains(src, "WaitOrder(orderCtx") {
		t.Fatal("WaitOrder 应使用带超时的 orderCtx")
	}
}

// TestRenewUsesBackgroundJob 锁定续期走后台任务而不是同步阻塞。
func TestRenewUsesBackgroundJob(t *testing.T) {
	src := mustReadSource(t, "acme.go")
	i := strings.Index(src, "func (s *Server) renewCertificates")
	if i < 0 {
		t.Fatal("未找到 renewCertificates")
	}
	tail := src[i:]
	if !strings.Contains(tail, "s.startIssueJob(") {
		t.Fatal("续期应通过后台任务执行，避免阻塞续期周期")
	}
	if strings.Contains(tail, "s.issueCertificate(") {
		t.Fatal("续期不应同步调用 issueCertificate")
	}
	// 自定义证书不能自动续期，否则会覆盖用户上传的证书。
	if !strings.Contains(tail, "CertIssuerCustom") {
		t.Fatal("续期必须排除自定义证书")
	}
}

// TestIssueCertAsyncDefault 锁定签发接口默认异步返回。
func TestIssueCertAsyncDefault(t *testing.T) {
	src := mustReadSource(t, "feature_http.go")
	i := strings.Index(src, "func (s *Server) issueCert")
	if i < 0 {
		t.Fatal("未找到 issueCert")
	}
	tail := src[i:]
	if !strings.Contains(tail, "s.startIssueJob(") {
		t.Fatal("签发接口应启动后台任务")
	}
	if !strings.Contains(tail, "StatusAccepted") {
		t.Fatal("异步签发应返回 202 Accepted")
	}
}

// TestIssueCertAdoptsOwnerlessDomain 锁定「管理员为无归属站点签发时自动归属」。
//
// 未归属（owner_id=0）的站点没有所属用户的 CA 凭据；移除全局默认 CA 后，
// 若不自动归属到执行签发的管理员，这类旧站点将永远无法签发。
// 归属只允许 owner_id=0 + 管理员 + 真实用户 ID（>0），且必须发生在
// 发起签发任务之前。
func TestIssueCertAdoptsOwnerlessDomain(t *testing.T) {
	src := mustReadSource(t, "feature_http.go")
	i := strings.Index(src, "func (s *Server) issueCert")
	if i < 0 {
		t.Fatal("未找到 issueCert")
	}
	tail := src[i:]
	adopt := strings.Index(tail, "AdoptDomain(")
	job := strings.Index(tail, "s.startIssueJob(")
	if adopt < 0 {
		t.Fatal("管理员签发无归属站点时应调用 AdoptDomain 自动归属")
	}
	if job < 0 || adopt > job {
		t.Fatal("AdoptDomain 必须发生在 startIssueJob 之前，否则签发仍读到旧的归属")
	}
	// 只对无归属站点生效，防止把已归属给其它用户的站点据为己有。
	if !strings.Contains(tail, "domain.OwnerID == 0 && u.IsAdmin() && u.ID > 0") {
		t.Fatal("自动归属必须限定「owner_id=0 且管理员且真实用户 ID」")
	}
}

// TestBuiltinAdminCanSaveOwnCA 锁定内置管理员（admin_token，ID=0）
// 可以保存「我的 CA 凭据」：其凭据只用于未归属（owner_id=0）的站点。
func TestBuiltinAdminCanSaveOwnCA(t *testing.T) {
	src := mustReadSource(t, "feature_http.go")
	i := strings.Index(src, "func (s *Server) putMyACME")
	if i < 0 {
		t.Fatal("未找到 putMyACME")
	}
	tail := src[i : i+600]
	if strings.Contains(tail, "u.IsAdmin() && u.ID == 0") {
		t.Fatal("内置管理员（ID=0）不应再被禁止保存自己的 CA 凭据")
	}
}
