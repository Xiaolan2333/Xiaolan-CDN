package node

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// 本文件实现「主控 → 节点」单向控制面协议。
//
// 架构约束：节点不发起任何发往主控的请求。所有信息交换都由主控主动
// 调用节点管理面的以下接口完成：
//
//	GET  /_admin/state     主控轮询：返回节点健康、统计增量、待上报日志与用量
//	POST /_admin/config    主控推送配置快照（含 ACME 挑战应答）
//	POST /_admin/limits    主控推送缓存容量限制
//	POST /_admin/purge     主控推送缓存刷新任务
//	POST /_admin/prefetch  主控推送缓存预热任务
//
// 因此节点只需要知道自己的 ID 与令牌（用于校验主控请求），
// 不再需要知道主控地址，也不需要主动注册。

// stateResponse 是主控轮询节点状态时返回的报文。
type stateResponse struct {
	NodeID  string `json:"node_id"`
	Version string `json:"version"`
	// ConfigVersion 是当前已生效的配置版本，主控据此判断是否需要推送新快照。
	ConfigVersion int64 `json:"config_version"`
	// Stats 是自上次轮询以来的增量指标。
	Stats model.NodeStats `json:"stats"`
	// Logs 是缓冲区中的访问日志（主控取走后入库）。
	Logs []model.AccessLogEntry `json:"logs"`
	// Usage 是自上次轮询以来的域名用量增量。
	Usage map[int64]model.DomainUsage `json:"usage"`
	// StartedAt / UptimeSec 便于运维判断节点是否刚重启。
	StartedAt time.Time `json:"started_at"`
	UptimeSec int64     `json:"uptime_sec"`
}

// 节点启动时间，用于 state 接口展示运行时长。
var nodeStartedAt atomic.Int64

// markNodeStarted 记录节点启动时间（在 main 启动流程里调用一次）。
func markNodeStarted() { nodeStartedAt.Store(time.Now().Unix()) }

// MarkNodeStarted 导出版本：供 cmd/node 在启动时记录运行起点。
func MarkNodeStarted() { markNodeStarted() }

// nodeVersion 是节点上报的软件版本字符串。
const nodeVersion = "go-1.0"

// handleState 处理主控轮询：一次性返回统计增量、待入库日志与域名用量。
//
// 采用「取走即清空」语义：主控拿到数据后才认为上报成功，
// 若主控请求失败，数据仍留在节点缓冲区，下一轮继续提供。
func (a *AdminHandler) handleState(w http.ResponseWriter, r *http.Request) {
	if !a.checkToken(w, r) {
		return
	}
	stats := a.stats.Drain(a.cache)
	usage := map[int64]model.DomainUsage{}
	if a.usage != nil {
		usage = a.usage.Drain()
	}
	logs := []model.AccessLogEntry{}
	if a.logs != nil {
		logs = a.logs.Drain(500)
	}
	version := int64(0)
	if snap := a.configs.Snapshot(); snap != nil {
		version = snap.Version
	}
	started := nodeStartedAt.Load()
	resp := stateResponse{
		NodeID: a.nodeID, Version: nodeVersion, ConfigVersion: version,
		Stats: stats, Logs: logs, Usage: usage,
		UptimeSec: time.Now().Unix() - started,
	}
	if started > 0 {
		resp.StartedAt = time.Unix(started, 0)
	}
	writeNodeJSON(w, http.StatusOK, resp)
}

// handleConfigPush 接收主控推送的配置快照。
//
// 节点本地会落盘快照，主控不可达时仍可按上次配置服务；
// 版本号未变化时直接返回 304，避免重复落盘。
//
// ACME 挑战的有效期在这里由节点本地起算：快照里的 ttl_seconds 是主控侧的
// 剩余秒数（相对时长），节点用自己的时钟换算成截止时间后再落盘。
// 跨机器绝对时间（主控 OS 时钟、MySQL 时钟、节点时钟）不再参与判定——
// 历史 bug 正是出在三套时钟/时区不一致导致挑战"未出生先过期"。
func (a *AdminHandler) handleConfigPush(w http.ResponseWriter, r *http.Request) {
	if !a.checkToken(w, r) {
		return
	}
	var snap model.Snapshot
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	if err := dec.Decode(&snap); err != nil {
		writeNodeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if snap.Version <= 0 {
		snap.Version = time.Now().UnixNano()
	}
	// 版本相同则跳过，避免无谓的磁盘写入。
	if cur := a.configs.Snapshot(); cur != nil && cur.Version == snap.Version {
		writeNodeJSON(w, http.StatusNotModified, map[string]any{"version": snap.Version})
		return
	}
	if len(snap.ACMEChallenges) > 0 {
		localizeChallengeDeadlines(a.configs.Snapshot(), &snap)
	}
	a.configs.store(&snap)
	a.log.Printf("收到主控推送的配置版本 %d（%d 个域名，%d 个 ACME 挑战）",
		snap.Version, len(snap.Domains), len(snap.ACMEChallenges))
	writeNodeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": snap.Version})
}

// localizeChallengeDeadlines 把快照里的挑战截止时间换算成本地时钟：
// deadline = 节点当前时间 + ttl_seconds。
//
// first-seen-wins：同一 token 在现有快照（含重启后从磁盘恢复的快照）里
// 已有更早的截止时间时保留更早值，避免周期性重推把挑战无限续命。
// ttl_seconds<=0 表示旧版主控没带相对时长，保留报文里的绝对时间（旧行为）。
func localizeChallengeDeadlines(current *model.Snapshot, snap *model.Snapshot) {
	deadlines := map[string]time.Time{}
	if current != nil {
		for _, c := range current.ACMEChallenges {
			deadlines[c.Token] = c.ExpiresAt
		}
	}
	now := time.Now()
	for i := range snap.ACMEChallenges {
		c := &snap.ACMEChallenges[i]
		if c.TTLSeconds <= 0 {
			continue
		}
		deadline := now.Add(time.Duration(c.TTLSeconds) * time.Second)
		if old, ok := deadlines[c.Token]; ok && old.Before(deadline) {
			deadline = old
		}
		c.ExpiresAt = deadline
		deadlines[c.Token] = deadline
	}
}

// handleLimitsPush 接收主控推送的缓存限制。
// 0 表示回落到节点本地默认值，因此必须无条件应用，不能用 >0 做守卫。
func (a *AdminHandler) handleLimitsPush(w http.ResponseWriter, r *http.Request) {
	if !a.checkToken(w, r) {
		return
	}
	var limits model.NodeCacheLimits
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&limits); err != nil {
		writeNodeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	a.cache.SetLimits(limits.MaxObjectBytes, limits.MaxTotalBytes)
	a.cache.Cleanup()
	writeNodeJSON(w, http.StatusOK, map[string]any{
		"max_object_bytes": a.cache.MaxObjectBytes(),
		"max_total_bytes":  a.cache.MaxTotalBytes(),
	})
}

// handleACMEChallenge 由数据面直接应答 ACME HTTP-01 校验，不再回源主控。
//
// 挑战应答随配置快照下发（Snapshot.ACMEChallenges），节点在本地匹配 token。
func (a *AdminHandler) challengeResponse(token string) (string, bool) {
	snap := a.configs.Snapshot()
	if snap == nil {
		return "", false
	}
	for _, c := range snap.ACMEChallenges {
		if c.Token == token && time.Now().Before(c.ExpiresAt) {
			return c.Response, true
		}
	}
	return "", false
}

// serveChallenge 在数据面应答 /.well-known/acme-challenge/{token}。
// 找不到对应挑战时返回 404（不泄漏任何信息）。
func (h *Handler) serveChallenge(w http.ResponseWriter, r *http.Request, token string) bool {
	snap := h.configs.Snapshot()
	if snap == nil {
		return false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	for _, c := range snap.ACMEChallenges {
		if c.Token == token && time.Now().Before(c.ExpiresAt) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, c.Response)
			return true
		}
	}
	return false
}

// nodeAdminURL 是主控侧拼接节点管理面地址的辅助（仅用于错误信息）。
func nodeAdminURL(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	return strings.TrimRight(addr, "/")
}

var _ = fmt.Sprintf // 保留 fmt 导入以便后续扩展错误信息
