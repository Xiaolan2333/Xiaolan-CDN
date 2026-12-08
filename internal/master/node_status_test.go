package master

import (
	"os"
	"strings"
	"testing"
)

// TestHeartbeatSetsOnlineAfterCommit 锁定「在线状态必须在事务提交后独立更新」。
//
// 历史 bug：`UPDATE cdn_nodes SET status='online'` 放在事务开头，
// 后续 `INSERT INTO stats_node_requests` 失败（远端 MySQL 抖动、
// 表锁超时）会让整个事务回滚，status 又变回 offline。
// 表现极具迷惑性：last_heartbeat 与 config_version 都在更新，
// 但 status 永远是 offline —— 于是 L2 选路一直把可用节点判成离线。
func TestHeartbeatSetsOnlineAfterCommit(t *testing.T) {
	src := mustReadSource(t, "store.go")
	i := strings.Index(src, "func (s *Store) UpdateHeartbeat")
	if i < 0 {
		t.Fatal("未找到 UpdateHeartbeat")
	}
	tail := src[i:]
	if j := strings.Index(tail, "\nfunc "); j > 0 {
		tail = tail[:j]
	}
	commit := strings.Index(tail, "tx.Commit()")
	if commit < 0 {
		t.Fatal("UpdateHeartbeat 应包含 tx.Commit()")
	}
	// 提交之后必须还有一次独立的 status='online' 更新。
	after := tail[commit:]
	if !strings.Contains(after, "status='online'") {
		t.Fatal("提交后必须用独立语句再确认一次 status='online'，" +
			"否则事务回滚会让节点永远显示离线")
	}
}

// TestSnapshotUsesListNodeRefs 锁定快照的节点状态来源。
func TestSnapshotUsesListNodeRefs(t *testing.T) {
	src := mustReadSource(t, "store.go")
	i := strings.Index(src, "func (s *Store) Snapshot")
	if i < 0 {
		t.Fatal("未找到 Snapshot")
	}
	tail := src[i:]
	if !strings.Contains(tail, "ListNodeRefs") {
		t.Fatal("Snapshot 应通过 ListNodeRefs 读取节点状态")
	}
}

// TestNodeRefHasStatus 校验 NodeRef 确实携带状态字段，
// 否则节点侧无法判断 L2 是否可用。
func TestNodeRefHasStatus(t *testing.T) {
	src := mustReadSource(t, "../model/model.go")
	i := strings.Index(src, "type NodeRef struct")
	if i < 0 {
		t.Fatal("未找到 NodeRef")
	}
	tail := src[i:]
	if j := strings.Index(tail, "}\n"); j > 0 {
		tail = tail[:j]
	}
	if !strings.Contains(tail, `json:"status"`) {
		t.Fatal("NodeRef 必须包含 status 字段")
	}
}

// TestL2HeaderNotDuplicated 锁定 X-Cdn-L2 只在一个地方设置。
//
// 历史 bug：fetchAndServe 先 Set 一次，serveBypass 里的 setL2Header
// 又 Set 一次，抓包能看到响应里有两个 X-Cdn-L2 头。
func TestL2HeaderNotDuplicated(t *testing.T) {
	raw, err := os.ReadFile("../node/handler.go")
	if err != nil {
		t.Fatalf("读取 handler.go 失败: %v", err)
	}
	src := string(raw)
	// 统计 w.Header().Set("X-Cdn-L2" 的出现次数：应该只有 1 处（setL2Header 内）。
	if got := strings.Count(src, `w.Header().Set("X-Cdn-L2"`); got != 1 {
		t.Fatalf("X-Cdn-L2 响应头应只在 setL2Header 中设置一次，实际 %d 处", got)
	}
}

// TestCacheHitRecomputesL2Header 锁定缓存命中时会按当前配置重新标注 L2。
//
// 历史 bug：缓存元数据里存了写入时的 X-Cdn-L2，命中时原样返回。
// L2 配置改掉之后，监控会长期看到过期的 "used"。
func TestCacheHitRecomputesL2Header(t *testing.T) {
	raw, err := os.ReadFile("../node/handler.go")
	if err != nil {
		t.Fatalf("读取 handler.go 失败: %v", err)
	}
	src := string(raw)
	i := strings.Index(src, "func (h *Handler) serveEntry")
	if i < 0 {
		t.Fatal("未找到 serveEntry")
	}
	tail := src[i:]
	if j := strings.Index(tail, "\nfunc "); j > 0 {
		tail = tail[:j]
	}
	if !strings.Contains(tail, `hdr.Del("X-Cdn-L2")`) {
		t.Fatal("缓存命中时必须按当前 L2 配置重新标注 X-Cdn-L2，" +
			"否则配置变更后监控会一直显示过期状态")
	}
}
