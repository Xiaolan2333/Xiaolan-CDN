package master

import (
	"context"
	"sync"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// ACME 签发是长任务：CA 的 HTTP-01 校验与最终签发通常需要 10~60 秒，
// Let's Encrypt 在负载高时可能更久。把签发放在 HTTP 处理函数里同步执行
// 有两个致命问题：
//
//  1. 用户关闭页面/刷新就会断开连接，请求上下文被取消，签发半途而废；
//  2. 浏览器、反向代理、CDN 通常有 30~60 秒的响应超时，超时后前端只看到
//     "一直等待"，而后台其实还在跑，用户会重复点击制造并发订单。
//
// 因此签发改为后台任务：接口立即返回 job id，前端轮询任务状态。
// 任务使用独立于请求的 context，前端断开不影响执行。

// 签发任务状态。
const (
	IssueStatusPending = "pending"
	IssueStatusRunning = "running"
	IssueStatusDone    = "done"
	IssueStatusFailed  = "failed"
)

// IssueJob 是一次后台签发任务。
type IssueJob struct {
	ID        string     `json:"id"`
	Domain    string     `json:"domain"`
	DomainID  int64      `json:"domain_id"`
	Provider  string     `json:"provider"`
	Status    string     `json:"status"`
	Message   string     `json:"message,omitempty"`
	Error     string     `json:"error,omitempty"`
	KeyType   string     `json:"key_type,omitempty"`
	Replaced  bool       `json:"replaced"`
	Attempts  int        `json:"attempts"`
	CreatedAt time.Time  `json:"created_at"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// issueJobStore 保存最近的签发任务（仅内存，重启后丢弃）。
//
// 重启丢弃是可接受的：任务本身也会中断，前端下次打开时看不到旧任务，
// 但可以重新发起。真正的证书结果保存在数据库里。
type issueJobStore struct {
	mu   sync.Mutex
	jobs map[string]*IssueJob
	// byDomain 记录每个域名当前进行中的任务，避免重复提交产生并发订单。
	byDomain map[int64]string
	order    []string // 插入顺序，用于淘汰
}

const (
	issueJobsKeep = 100 // 最多保留的任务数
	// 单次签发的硬超时。各阶段累计最长：
	// 挑战下发探测 60s + 等待订单 4min + CSR/证书拉取若干分钟，
	// 留足余量但必须小于常见反向代理的 10 分钟限制之外，
	// 因为任务在后台执行，不受 HTTP 连接限制。
	issueJobTimeout = 12 * time.Minute
)

func newIssueJobStore() *issueJobStore {
	return &issueJobStore{
		jobs:     map[string]*IssueJob{},
		byDomain: map[int64]string{},
	}
}

// get 返回任务快照（副本，避免调用方读到并发写入的中间状态）。
func (st *issueJobStore) get(id string) (IssueJob, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	j, ok := st.jobs[id]
	if !ok {
		return IssueJob{}, false
	}
	return *j, true
}

// activeForDomain 返回该域名正在进行的任务 ID。
func (st *issueJobStore) activeForDomain(domainID int64) (string, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	id, ok := st.byDomain[domainID]
	if !ok {
		return "", false
	}
	j, ok := st.jobs[id]
	if !ok {
		return "", false
	}
	// 只有未结束的任务才算「进行中」。
	if j.Status == IssueStatusDone || j.Status == IssueStatusFailed {
		return "", false
	}
	return id, true
}

// create 登记一个新任务。
func (st *issueJobStore) create(job *IssueJob) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.jobs[job.ID] = job
	st.byDomain[job.DomainID] = job.ID
	st.order = append(st.order, job.ID)
	// 超出保留上限时淘汰最旧的任务。
	for len(st.order) > issueJobsKeep {
		old := st.order[0]
		st.order = st.order[1:]
		if j, ok := st.jobs[old]; ok {
			if j.Status != IssueStatusPending && j.Status != IssueStatusRunning {
				delete(st.jobs, old)
			}
		}
	}
}

// update 就地更新任务字段。
func (st *issueJobStore) update(id string, fn func(*IssueJob)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if j, ok := st.jobs[id]; ok {
		fn(j)
	}
}

// markRunning 把任务标记为执行中。
func (st *issueJobStore) markRunning(id string) {
	now := time.Now()
	st.update(id, func(j *IssueJob) {
		j.Status = IssueStatusRunning
		j.StartedAt = &now
		j.Attempts++
	})
}

// finish 结束任务。
func (st *issueJobStore) finish(id, status, message, errText string) {
	now := time.Now()
	st.update(id, func(j *IssueJob) {
		j.Status = status
		j.Message = message
		j.Error = errText
		j.EndedAt = &now
	})
}

// list 返回最近的若干任务（新的在前）。
func (st *issueJobStore) list(domainID int64, limit int) []IssueJob {
	st.mu.Lock()
	defer st.mu.Unlock()
	if limit <= 0 || limit > issueJobsKeep {
		limit = 20
	}
	out := make([]IssueJob, 0, limit)
	for i := len(st.order) - 1; i >= 0 && len(out) < limit; i-- {
		j, ok := st.jobs[st.order[i]]
		if !ok {
			continue
		}
		if domainID > 0 && j.DomainID != domainID {
			continue
		}
		out = append(out, *j)
	}
	return out
}

// issueJobID 生成任务 ID：域名 ID + 纳秒时间戳，天然有序便于排查。
func issueJobID(domainID int64, now time.Time) string {
	return "issue-" + itoa64(domainID) + "-" + itoa64(now.UnixNano())
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// startIssueJob 启动后台签发任务。
//
// 使用 context.Background() 派生，与触发它的 HTTP 请求解耦：
// 用户关闭页面、刷新、网络中断都不会取消签发。
func (s *Server) startIssueJob(domain model.Domain, replacedCustom bool) IssueJob {
	now := time.Now()
	job := &IssueJob{
		ID:        issueJobID(domain.ID, now),
		Domain:    domain.Name,
		DomainID:  domain.ID,
		Status:    IssueStatusPending,
		Replaced:  replacedCustom,
		CreatedAt: now,
	}
	s.issueJobs.create(job)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), issueJobTimeout)
		defer cancel()
		s.issueJobs.markRunning(job.ID)
		s.log.Printf("[acme] 开始签发 %s（任务 %s）", domain.Name, job.ID)
		if err := s.issueCertificate(ctx, domain); err != nil {
			s.log.Printf("[acme] 签发 %s 失败（任务 %s）: %v", domain.Name, job.ID, err)
			s.issueJobs.finish(job.ID, IssueStatusFailed, "签发失败", err.Error())
			return
		}
		// 读取生效配置，回传本次使用的私钥算法，便于前端展示。
		keyType := ""
		if cfg, cfgErr := s.store.GetACMEConfig(context.Background(), domain.OwnerID); cfgErr == nil {
			keyType = NormalizeCertKeyType(cfg.KeyType)
		}
		s.issueJobs.update(job.ID, func(j *IssueJob) { j.KeyType = keyType })
		s.issueJobs.finish(job.ID, IssueStatusDone, "签发成功", "")
		s.log.Printf("[acme] 签发 %s 成功（任务 %s）", domain.Name, job.ID)
	}()
	return *job
}
