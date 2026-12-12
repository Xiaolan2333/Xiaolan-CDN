package node

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// Stats 保存节点的累计计数器（原子操作）。
type Stats struct {
	Requests    atomic.Int64
	Hits        atomic.Int64
	Misses      atomic.Int64
	Revalidated atomic.Int64
	BytesSent   atomic.Int64
	OriginBytes atomic.Int64
	Errors      atomic.Int64
}

// Snapshot 返回当前累计计数（用于管理面 /stats 查看）。
func (s *Stats) Snapshot(cache *Cache) model.NodeStats {
	entries, bytesUsed := cache.Stats()
	return model.NodeStats{
		Requests: s.Requests.Load(), Hits: s.Hits.Load(), Misses: s.Misses.Load(),
		Revalidated: s.Revalidated.Load(), BytesSent: s.BytesSent.Load(),
		OriginBytes: s.OriginBytes.Load(), Errors: s.Errors.Load(),
		CacheEntries: entries, CacheBytes: bytesUsed,
	}
}

// Drain 读取并清零计数器，返回自上次上报以来的增量。
// 主控按时间段求和，必须上报增量而不是累计值，否则同一节点
// 每次心跳都会把历史总量再累加一遍。
func (s *Stats) Drain(cache *Cache) model.NodeStats {
	entries, bytesUsed := cache.Stats()
	return model.NodeStats{
		Requests: s.Requests.Swap(0), Hits: s.Hits.Swap(0), Misses: s.Misses.Swap(0),
		Revalidated: s.Revalidated.Swap(0), BytesSent: s.BytesSent.Swap(0),
		OriginBytes: s.OriginBytes.Swap(0), Errors: s.Errors.Swap(0),
		CacheEntries: entries, CacheBytes: bytesUsed,
	}
}

// Restore 把未成功上报的增量补回计数器。
func (s *Stats) Restore(d model.NodeStats) {
	s.Requests.Add(d.Requests)
	s.Hits.Add(d.Hits)
	s.Misses.Add(d.Misses)
	s.Revalidated.Add(d.Revalidated)
	s.BytesSent.Add(d.BytesSent)
	s.OriginBytes.Add(d.OriginBytes)
	s.Errors.Add(d.Errors)
}

// ConfigClient 保存节点当前生效的配置快照。
//
// 架构约束：节点不发起任何发往主控的请求，配置由主控推送到节点管理面，
// 再通过 store 写入这里。快照会落盘到本地（<data_dir>/config.json），
// 节点重启后即使主控暂时不可达也能按上次配置继续服务。
type ConfigClient struct {
	nodeID    string
	token     string
	current   atomic.Pointer[snapshotIndex]
	log       *log.Logger
	cachePath string
}

// NewConfigClient 创建配置客户端。nodeID 与 token 仅用于日志与标识，
// 节点不会用它们发起出站请求。
func NewConfigClient(nodeID, token string, logger *log.Logger) *ConfigClient {
	return &ConfigClient{
		nodeID: nodeID,
		token:  token,
		log:    logger,
	}
}

// SetCachePath 设置本地配置快照路径（通常为 <data_dir>/config.json）。
func (c *ConfigClient) SetCachePath(path string) { c.cachePath = path }

// LoadCached 从本地加载上次下发的快照；文件不存在或损坏时返回 false。
// 这让节点在重启后、主控暂时不可达时仍能按原配置对外服务。
func (c *ConfigClient) LoadCached() bool {
	if c.cachePath == "" {
		return false
	}
	raw, err := os.ReadFile(c.cachePath)
	if err != nil {
		return false
	}
	var snap model.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		c.log.Printf("本地配置快照损坏，忽略: %v", err)
		return false
	}
	if len(snap.Domains) == 0 {
		return false
	}
	c.store(&snap)
	c.log.Printf("已加载本地配置快照（版本 %d，%d 个域名），主控不可达时仍可服务", snap.Version, len(snap.Domains))
	return true
}

// persist 把快照写入本地文件（先写临时文件再原子替换）。
func (c *ConfigClient) persist(snap *model.Snapshot) {
	if c.cachePath == "" {
		return
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.cachePath), 0o755); err != nil {
		c.log.Printf("创建配置目录失败: %v", err)
		return
	}
	tmp := c.cachePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		c.log.Printf("写入本地配置失败: %v", err)
		return
	}
	if err := os.Rename(tmp, c.cachePath); err != nil {
		c.log.Printf("替换本地配置失败: %v", err)
		_ = os.Remove(tmp)
	}
}

// Snapshot 返回当前生效的配置快照，可能为 nil。
func (c *ConfigClient) Snapshot() *model.Snapshot {
	if idx := c.current.Load(); idx != nil {
		return idx.snap
	}
	return nil
}

// ShieldPage 返回主控下发的全局默认 5 秒盾页面。
func (c *ConfigClient) ShieldPage() string {
	if idx := c.current.Load(); idx != nil {
		return idx.snap.ShieldPage
	}
	return ""
}

// ShieldKey 返回主控下发的集群共享 5 秒盾签名密钥。
func (c *ConfigClient) ShieldKey() string {
	if idx := c.current.Load(); idx != nil {
		return idx.snap.ShieldKey
	}
	return ""
}

// index 返回当前快照索引（含精确域名表与节点表），可能为 nil。
func (c *ConfigClient) index() *snapshotIndex { return c.current.Load() }

// store 先把配置快照原子落盘，再替换内存索引。
// 这样进程在落盘与内存切换之间崩溃时，重启最多回到旧版本；
// 不会出现内存已经切到新版本、磁盘却仍旧版本导致的静默回滚。
func (c *ConfigClient) store(snap *model.Snapshot) {
	c.persist(snap)
	c.current.Store(buildSnapshotIndex(snap))
}

// validateNodeIDChars 校验配置里的节点 ID 字符集。
// 节点 ID 会出现在主控侧的管理与日志中，只接受安全的 ASCII 字符集。
func validateNodeIDChars(id string) error {
	if len(id) > 64 {
		return fmt.Errorf("节点 ID 过长（最多 64 字符）")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return fmt.Errorf("节点 ID 只能包含字母、数字、点、下划线与连字符: %q", id)
		}
	}
	return nil
}

// LoadOrCreateNodeID 返回节点 ID。
//
// 优先使用配置中显式指定的 ID（必须与主控「节点控制 → 添加节点」里创建的 ID 一致，
// 这是纯令牌注册的前提）；未指定时读取数据目录下持久化的 node.id，
// 仍不存在则随机生成并落盘，保证重启后 ID 不变。
func LoadOrCreateNodeID(dataDir, configured string) (string, error) {
	if id := strings.TrimSpace(configured); id != "" {
		if err := validateNodeIDChars(id); err != nil {
			return "", err
		}
		// 同时写入 node.id，保证后续即使配置漏写也能沿用同一个 ID。
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			return "", err
		}
		path := filepath.Join(dataDir, "node.id")
		if raw, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(raw)) != id {
			if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
				return "", err
			}
		}
		return id, nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dataDir, "node.id")
	if raw, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(raw))
		if id != "" {
			return id, nil
		}
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

// Agent 负责节点本地的周期维护任务（缓存清理、离线快照加载）。
//
// 架构约束：节点不主动连接主控。注册/心跳/配置下发/日志上报全部改为
// 主控轮询节点管理面完成，因此这里不再有任何网络请求。
type Agent struct {
	cfg     config.Node
	nodeID  string
	configs *ConfigClient
	cache   *Cache
	stats   *Stats
	logs    *LogCollector
	usage   *UsageTracker
	log     *log.Logger
}

// NewAgent 创建后台代理。
func NewAgent(cfg config.Node, nodeID string, configs *ConfigClient, cache *Cache, stats *Stats,
	logs *LogCollector, usage *UsageTracker, logger *log.Logger) *Agent {
	return &Agent{cfg: cfg, nodeID: nodeID, configs: configs, cache: cache, stats: stats,
		logs: logs, usage: usage, log: logger}
}

// limitsPath 是节点缓存限制的本地持久化文件，路径由 config 目录决定。
func (a *Agent) limitsPath() string {
	return filepath.Join(a.cfg.DataDir, "limits.json")
}

// LoadLimits 读取本地保存的缓存限制（由主控上次推送时落盘）。
func (a *Agent) LoadLimits() model.NodeCacheLimits {
	var limits model.NodeCacheLimits
	raw, err := os.ReadFile(a.limitsPath())
	if err != nil {
		return limits
	}
	_ = json.Unmarshal(raw, &limits)
	return limits
}

// Start 应用本地快照与缓存限制，让节点在没有任何主控连接时也能对外服务。
//
// 节点启动不再需要向主控注册：只要本地存在上次下发的配置快照即可工作；
// 首次部署时快照为空，节点会以空配置启动，等待主控首次推送。
func (a *Agent) Start(ctx context.Context) error {
	// 先应用上次保存的缓存限制，保证离线启动时容量策略一致。
	// 0 表示回落到本地默认值，因此无条件应用，不能跳过。
	limits := a.LoadLimits()
	a.cache.SetLimits(limits.MaxObjectBytes, limits.MaxTotalBytes)
	a.cache.Cleanup()
	if a.configs.LoadCached() {
		a.log.Printf("已加载本地配置快照，等待主控推送新配置")
	} else {
		a.log.Printf("本地暂无配置快照，节点将在主控首次推送配置后开始服务")
	}
	a.log.Printf("节点 %s 已就绪（数据面 %s，管理面 %s）",
		a.nodeID, a.cfg.AdvertiseAddr, a.cfg.AdminListenAddr)
	return nil
}

// Run 启动本地维护循环（缓存清理），阻塞直到 ctx 取消。
func (a *Agent) Run(ctx context.Context) {
	cleanTicker := time.NewTicker(time.Minute)
	defer cleanTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cleanTicker.C:
			a.cache.Cleanup()
		}
	}
}
