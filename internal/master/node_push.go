package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// 本文件实现「主控 → 节点」单向控制面。
//
// 架构约束：节点不发起任何发往主控的请求。主控周期性调用每个节点的
// 管理面接口，完成在线探测、指标采集、日志回收与配置下发：
//
//	GET  /_admin/state     拉取健康状态、统计增量、日志与用量
//	POST /_admin/config    推送配置快照（含 ACME 挑战应答）
//	POST /_admin/limits    推送缓存容量限制
//	POST /_admin/purge     推送刷新任务（见 purge.go）
//	POST /_admin/prefetch  推送预热任务（见 prefetch.go）
//
// 轮询成功即视为节点在线，失败标记离线，无需节点主动心跳。
// 网络要求：主控必须能入站访问节点管理面端口；详见 docs/node-control-plane.md。

// nodeState 是节点 /_admin/state 的响应体。
type nodeState struct {
	NodeID        string                      `json:"node_id"`
	Version       string                      `json:"version"`
	ConfigVersion int64                       `json:"config_version"`
	Stats         model.NodeStats             `json:"stats"`
	Logs          []model.AccessLogEntry      `json:"logs"`
	Usage         map[int64]model.DomainUsage `json:"usage"`
	UptimeSec     int64                       `json:"uptime_sec"`
}

// pollInterval 是主控轮询节点的间隔。节点侧不需要任何定时器。
const pollInterval = 5 * time.Second

// offlineAfterFailures 是判定节点离线前允许的连续轮询失败次数。
//
// 远端 MySQL 偶发 `unexpected EOF`、瞬时网络抖动都会让单次轮询失败；
// 若一次失败就标记离线，面板状态会疯狂闪烁，也会让刷新/预热误判节点不可用。
// 连续 3 次（约 15 秒）失败才判定离线，与旧版心跳超时语义接近。
const offlineAfterFailures = 3

// pollFailureTracker 记录每个节点的连续轮询失败次数（仅内存，重启清零）。
type pollFailureTracker struct {
	mu     sync.Mutex
	counts map[string]int
}

func newPollFailureTracker() *pollFailureTracker {
	return &pollFailureTracker{counts: map[string]int{}}
}

// fail 记录一次失败并返回累计失败次数。
func (t *pollFailureTracker) fail(id string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts[id]++
	return t.counts[id]
}

// reset 在轮询成功后清零失败计数。
func (t *pollFailureTracker) reset(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.counts, id)
}

// pollNodesOnce 轮询全部节点：采集状态并推送有变化的配置。
func (s *Server) pollNodesOnce(ctx context.Context) {
	nodes, err := s.store.ListNodes(ctx, false)
	if err != nil {
		s.log.Printf("轮询节点失败（查询列表）: %v", err)
		return
	}
	if len(nodes) == 0 {
		return
	}
	// 配置快照对所有节点相同，每轮只构建一次。
	// 构建失败（远端 MySQL 瞬时抖动）时复用上次成功的快照：
	// 否则节点会连续多轮收不到配置，表现为"改了设置要很久才生效"。
	snap, snapErr := s.currentSnapshot(ctx)
	for _, n := range nodes {
		if ctx.Err() != nil {
			return
		}
		s.pollNode(ctx, n, snap, snapErr)
	}
}

// currentSnapshot 返回可用于推送的配置快照。
//
// 优先实时构建；失败时回落到缓存的上一次成功快照，
// 并返回 nil error（缓存快照仍是有效配置，可以直接推送）。
// 只有从未成功构建过快照时才把错误交给调用方。
func (s *Server) currentSnapshot(ctx context.Context) (*model.Snapshot, error) {
	snap, err := s.buildSnapshot(ctx)
	if err == nil {
		s.lastSnap.Store(snap)
		return snap, nil
	}
	if cached := s.lastSnap.Load(); cached != nil {
		s.log.Printf("构建配置快照失败，复用上次缓存快照（版本 %d）: %v",
			cached.(*model.Snapshot).Version, err)
		return cached.(*model.Snapshot), nil
	}
	return nil, err
}

// pollNode 轮询单个节点并处理其状态与配置。
func (s *Server) pollNode(ctx context.Context, n model.Node, snap *model.Snapshot, snapErr error) {
	addr := pushAddr(n)
	if addr == "" || n.Token == "" {
		if n.Status != "offline" {
			s.log.Printf("节点 %s 缺少管理面地址或令牌，无法轮询", n.ID)
		}
		return
	}
	state, err := s.fetchNodeState(ctx, addr, n.Token)
	if err != nil {
		failures := s.pollFailures.fail(n.ID)
		// 连续失败达到阈值才判定离线，避免 MySQL/网络瞬时抖动导致状态闪烁。
		if failures < offlineAfterFailures {
			if failures == 1 {
				s.log.Printf("节点 %s 轮询失败（第 1 次，暂不判定离线）: %v", n.ID, err)
			}
			return
		}
		if n.Status != "offline" {
			s.log.Printf("节点 %s 离线（连续 %d 次轮询 %s 失败）: %v", n.ID, failures, addr, err)
		}
		if err := s.store.MarkNodeOffline(ctx, n.ID); err != nil {
			s.log.Printf("标记节点 %s 离线失败: %v", n.ID, err)
		}
		return
	}
	s.pollFailures.reset(n.ID)

	// 在线：把采集到的增量写入数据库（与旧版心跳上报语义一致）。
	// 写入失败不应影响后续配置推送——MySQL 抖动时仍要让节点拿到最新配置。
	// 注意：SaveNodeReport 在节点「离线→在线」时会递增配置版本，
	// 此时本轮快照已经构建完毕，版本已过期，必须重新构建后再推送，
	// 否则节点的 online 状态永远传不到其它节点（L2 选路会一直判它离线）。
	if err := s.store.SaveNodeReport(ctx, n.ID, state.Version, state.ConfigVersion, state.Stats); err != nil {
		s.log.Printf("保存节点 %s 指标失败: %v", n.ID, err)
	}
	if err := s.store.SaveUsage(ctx, state.Usage); err != nil {
		s.log.Printf("保存域名用量失败: %v", err)
	}
	if len(state.Logs) > 0 {
		for i := range state.Logs {
			if state.Logs[i].NodeID == "" {
				state.Logs[i].NodeID = n.ID
			}
		}
		if err := s.store.InsertLogs(ctx, state.Logs); err != nil {
			s.log.Printf("写入节点 %s 访问日志失败: %v", n.ID, err)
		}
	}

	// 缓存限制：必须独立于配置快照的成功与否，每次轮询都推送。
	// 之前把它放在 `if snapErr != nil { return }` 之后，导致数据库抖动时
	// 管理员修改的缓存上限要等到下一次配置同步才生效（面板显示不同步）。
	limits := model.NodeCacheLimits{
		MaxObjectBytes: n.MaxObjectBytes,
		MaxTotalBytes:  n.MaxTotalBytes,
	}
	if err := s.pushNodeLimits(ctx, addr, n.Token, limits); err != nil {
		s.log.Printf("推送节点 %s 缓存限制失败: %v", n.ID, err)
	}

	// 配置推送：快照生成失败（通常是 MySQL 瞬时抖动）时跳过本轮，
	// 下一轮会自动重试，不影响节点继续用旧配置服务。
	if snapErr != nil {
		s.log.Printf("生成配置快照失败，本轮仅推送缓存限制；域名设置、回源规则、证书等配置未下发，下一轮将自动重试: %v", snapErr)
		return
	}
	if snap == nil {
		return
	}
	// 节点上报的版本若低于快照版本，说明配置有变更需要推送。
	if state.ConfigVersion != snap.Version {
		if err := s.pushNodeConfig(ctx, addr, n.Token, snap); err != nil {
			s.log.Printf("推送节点 %s 配置失败: %v", n.ID, err)
		}
		return
	}
	// 本轮 SaveNodeReport 可能因「节点刚上线」递增了版本：
	// 此时快照已过期，重新构建一次并推送，否则节点状态变更无法同步。
	if fresh, freshErr := s.currentSnapshot(ctx); freshErr == nil && fresh != nil && fresh.Version != snap.Version {
		if err := s.pushNodeConfig(ctx, addr, n.Token, fresh); err != nil {
			s.log.Printf("推送节点 %s 配置失败: %v", n.ID, err)
		}
	}
}

// fetchNodeState 调用节点管理面拉取状态。
func (s *Server) fetchNodeState(ctx context.Context, addr, token string) (nodeState, error) {
	var out nodeState
	err := s.nodeJSON(ctx, http.MethodGet, addr, "/_admin/state", token, nil, &out)
	return out, err
}

// pushNodeConfig 把配置快照推送到节点。
func (s *Server) pushNodeConfig(ctx context.Context, addr, token string, snap *model.Snapshot) error {
	return s.nodeJSON(ctx, http.MethodPost, addr, "/_admin/config", token, snap, nil)
}

// pushNodeLimits 把缓存限制推送到节点。
func (s *Server) pushNodeLimits(ctx context.Context, addr, token string, limits model.NodeCacheLimits) error {
	return s.nodeJSON(ctx, http.MethodPost, addr, "/_admin/limits", token, limits, nil)
}

// nodeJSON 向节点管理面发起一次带令牌的请求。
func (s *Server) nodeJSON(ctx context.Context, method, addr, path, token string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method,
		normalizeNodeAddr(addr)+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Node-Token", token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("节点返回 %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return err
		}
	}
	return nil
}

// normalizeNodeAddr 把节点地址规范化为带 scheme 的基址。
func normalizeNodeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	return strings.TrimRight(addr, "/")
}
