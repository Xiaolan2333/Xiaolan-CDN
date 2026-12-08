package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Meta 是缓存对象的元数据，与 body 文件一起存放。
type Meta struct {
	URL          string              `json:"url"`
	Status       int                 `json:"status"`
	Headers      map[string][]string `json:"headers"`
	StoredAt     time.Time           `json:"stored_at"`
	ExpiresAt    time.Time           `json:"expires_at"`
	ETag         string              `json:"etag"`
	LastModified string              `json:"last_modified"`
	Size         int64               `json:"size"`
}

// Entry 是命中缓存后返回的对象。
type Entry struct {
	Meta     Meta
	BodyPath string
}

// Cache 是节点本地磁盘缓存。
type Cache struct {
	root         string
	defaultMaxMB int64        // 本地默认总容量（MB）
	localObject  atomic.Int64 // 本地配置的单文件上限（字节），0 表示不限制
	maxBytes     atomic.Int64 // 当前生效的总容量上限（字节）
	maxObject    atomic.Int64 // 当前生效的单文件上限（字节），0 表示不限制
	log          *log.Logger
	mu           sync.RWMutex // 目录级操作：清理/淘汰持写锁
	locks        [64]sync.Mutex
	inflight     sync.Map // 正在写入的 "domainID/key"，清理时跳过
	idx          sync.Map // "domainID/key" -> Meta，避免命中时读盘解析 meta.json
	entries      atomic.Int64
	bytes        atomic.Int64
}

// markWriting / unmarkWriting 标记某个对象正在写入，避免清理把它连目录删掉。
func (c *Cache) markWriting(ok string)   { c.inflight.Store(ok, struct{}{}) }
func (c *Cache) unmarkWriting(ok string) { c.inflight.Delete(ok) }

// writing 判断对象是否正在写入。
func (c *Cache) writing(ok string) bool {
	_, ok2 := c.inflight.Load(ok)
	return ok2
}

// anyWriting 判断以 prefix 开头的对象是否有正在写入的。
func (c *Cache) anyWriting(prefix string) bool {
	found := false
	c.inflight.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			found = true
			return false
		}
		return true
	})
	return found
}

// SetLimits 应用主控下发的缓存限制（字节）。
//
// 传 0 表示“回落到本地配置值”：总容量回落到 NewCache 的默认值，
// 单文件上限回落到 SetLocalObjectLimit 设置的本地上限。
// 这与文档「主控留 0 时使用节点本地配置」一致；如果 0 被当成“不修改”，
// 管理员把节点上限改回 0 后将永远停留在上一次下发的小限额。
// 上限调小后调用 Cleanup 可立即释放超额空间。
func (c *Cache) SetLimits(maxObjectBytes, maxTotalBytes int64) {
	if maxTotalBytes > 0 {
		c.maxBytes.Store(maxTotalBytes)
	} else {
		c.maxBytes.Store(c.defaultMaxMB << 20)
	}
	if maxObjectBytes > 0 {
		c.maxObject.Store(maxObjectBytes)
	} else {
		c.maxObject.Store(c.localObject.Load())
	}
}

// SetLocalObjectLimit 记录本地配置的单文件上限（字节），
// 主控未指定（传 0）时作为回落的默认值。
func (c *Cache) SetLocalObjectLimit(maxObjectBytes int64) {
	c.localObject.Store(maxObjectBytes)
	c.maxObject.Store(maxObjectBytes)
}

// MaxObjectBytes 返回当前生效的单文件缓存上限（字节）。0 表示不限制。
func (c *Cache) MaxObjectBytes() int64 { return c.maxObject.Load() }

// MaxTotalBytes 返回当前生效的缓存总上限（字节）。
func (c *Cache) MaxTotalBytes() int64 { return c.maxBytes.Load() }

func objectKey(domainID, key string) string { return domainID + "/" + key }

// lockKey 返回按对象 key 分片的互斥锁，避免全局锁串行化所有写盘。
func (c *Cache) lockKey(domainID, key string) func() {
	h := uint32(2166136261)
	for i := 0; i < len(domainID); i++ {
		h = (h ^ uint32(domainID[i])) * 16777619
	}
	h = (h ^ uint32('/')) * 16777619
	for i := 0; i < len(key); i++ {
		h = (h ^ uint32(key[i])) * 16777619
	}
	m := &c.locks[h%uint32(len(c.locks))]
	m.Lock()
	return m.Unlock
}

// NewCache 创建缓存并统计已有对象。
func NewCache(root string, maxBytes int64, logger *log.Logger) (*Cache, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	c := &Cache{root: root, defaultMaxMB: maxBytes >> 20, log: logger}
	c.maxBytes.Store(maxBytes)
	c.recount()
	return c, nil
}

func (c *Cache) domainDir(domainID string) string {
	return filepath.Join(c.root, domainID)
}

func cacheKey(uri string) string {
	sum := sha256.Sum256([]byte(uri))
	return hex.EncodeToString(sum[:])
}

func (c *Cache) objectDir(domainID, key string) string {
	return filepath.Join(c.domainDir(domainID), key[:2], key)
}

// Get 读取缓存对象；是否过期由调用方根据 Meta.ExpiresAt 判断。
// 元数据在内存索引中，只有索引缺失（进程重启后）才回退读盘。
func (c *Cache) Get(domainID, key string) (*Entry, bool) {
	unlock := c.lockKey(domainID, key)
	defer unlock()

	dir := c.objectDir(domainID, key)
	bodyPath := filepath.Join(dir, "body")
	meta, ok := c.metaOf(domainID, key, dir)
	if !ok {
		return nil, false
	}
	st, err := os.Stat(bodyPath)
	if err != nil || st.IsDir() || st.Size() != meta.Size {
		// 尺寸不符说明对象已损坏（或写入被中断），删除以便下次回源重建。
		// 与 Put 共享 key 锁，不会误删正在写入的新对象。
		c.forgetObject(domainID, key, &meta)
		_ = os.RemoveAll(dir)
		return nil, false
	}
	return &Entry{Meta: meta, BodyPath: bodyPath}, true
}

// metaOf 返回对象元数据，优先内存索引，缺失时读盘并回填。
func (c *Cache) metaOf(domainID, key, dir string) (Meta, bool) {
	if v, ok := c.idx.Load(objectKey(domainID, key)); ok {
		return v.(Meta), true
	}
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return Meta{}, false
	}
	var meta Meta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Meta{}, false
	}
	c.idx.Store(objectKey(domainID, key), meta)
	return meta, true
}

// forgetObject 从索引与计数中移除单个对象。
func (c *Cache) forgetObject(domainID, key string, meta *Meta) {
	if v, ok := c.idx.Load(objectKey(domainID, key)); ok {
		m := v.(Meta)
		c.entries.Add(-1)
		c.bytes.Add(-m.Size)
		c.idx.Delete(objectKey(domainID, key))
		return
	}
	if meta != nil {
		c.entries.Add(-1)
		c.bytes.Add(-meta.Size)
	}
}

// Put 将源站响应写入缓存（先写临时文件再原子替换）。
// 同 key 写入串行、不同 key 可并行；总容量不足时按修改时间从旧到新淘汰，
// 直到能容纳新对象为止。
func (c *Cache) Put(domainID, key string, meta Meta, body io.Reader, maxObjectBytes int64) error {
	dir := c.objectDir(domainID, key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// 同一对象只允许一个写入者，避免并发替换与计数错乱；不同对象可并行落盘。
	unlock := c.lockKey(domainID, key)
	defer unlock()
	// 标记“正在写入”，让清理/按域名刷新跳过该目录，避免 rename 目标被删。
	okey := objectKey(domainID, key)
	c.markWriting(okey)
	defer c.unmarkWriting(okey)

	// 允许替换自身旧副本：计算需要额外占用的空间时先扣掉旧对象。
	var oldSize int64
	var hadOld bool
	if oldRaw, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		var old Meta
		if json.Unmarshal(oldRaw, &old) == nil {
			oldSize, hadOld = old.Size, true
		}
	}

	// 先完整写入临时文件，量出真实大小；流式边写边淘汰无法预知长度，
	// 只有落盘后才能准确判断需要腾出多少空间。
	tmpBody, err := os.CreateTemp(dir, "body-*.tmp")
	if err != nil {
		return err
	}
	tmpBodyName := tmpBody.Name()
	defer os.Remove(tmpBodyName)

	limited := body
	if maxObjectBytes > 0 {
		limited = io.LimitReader(body, maxObjectBytes+1)
	}
	size, err := io.Copy(tmpBody, limited)
	if err != nil {
		tmpBody.Close()
		return err
	}
	if maxObjectBytes > 0 && size > maxObjectBytes {
		tmpBody.Close()
		return fmt.Errorf("对象超过 %d MB，不予缓存", maxObjectBytes/(1<<20))
	}
	if err := tmpBody.Sync(); err != nil {
		tmpBody.Close()
		return err
	}
	if err := tmpBody.Close(); err != nil {
		return err
	}

	// 按真实大小腾空间：新对象会额外占用 size（替换时扣除旧副本）。
	// 连空缓存都放不下时直接放弃，避免写入后立刻被淘汰的抖动。
	need := size
	if hadOld {
		need -= oldSize
	}
	if need > 0 && !c.makeRoom(need, objectKey(domainID, key)) {
		return fmt.Errorf("对象 %d 字节超过缓存总容量上限，不予缓存", size)
	}

	bodyPath := filepath.Join(dir, "body")
	if err := replaceFile(tmpBodyName, bodyPath); err != nil {
		return err
	}

	meta.Size = size
	meta.StoredAt = time.Now()
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmpMeta, err := os.CreateTemp(dir, "meta-*.tmp")
	if err != nil {
		return err
	}
	tmpMetaName := tmpMeta.Name()
	defer os.Remove(tmpMetaName)
	if _, err := tmpMeta.Write(raw); err != nil {
		tmpMeta.Close()
		return err
	}
	if err := tmpMeta.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmpMetaName, filepath.Join(dir, "meta.json")); err != nil {
		return err
	}
	// 只有全部写入成功后才调整统计，避免失败时计数与实际文件不一致。
	if hadOld {
		c.entries.Add(-1)
		c.bytes.Add(-oldSize)
	}
	c.entries.Add(1)
	c.bytes.Add(size)
	c.idx.Store(objectKey(domainID, key), meta)

	// 实际占用仍可能超限（并发写入叠加），补一次淘汰。
	if max := c.maxBytes.Load(); max > 0 && c.bytes.Load() > max {
		c.makeRoom(0, objectKey(domainID, key))
	}
	return nil
}

// replaceFile 使用 os.Rename 原子替换；Go 在 Windows 上使用
// MoveFileEx(MOVEFILE_REPLACE_EXISTING)，可以覆盖已存在文件。
func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}

// putMeta 仅重写对象元数据（用于续期或测试中模拟过期）。
func (c *Cache) putMeta(domainID, key string, meta Meta) error {
	unlock := c.lockKey(domainID, key)
	defer unlock()
	c.mu.RLock()
	defer c.mu.RUnlock()
	dir := c.objectDir(domainID, key)
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "meta-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFile(name, filepath.Join(dir, "meta.json")); err != nil {
		return err
	}
	c.idx.Store(objectKey(domainID, key), meta)
	return nil
}

// Touch 在源站返回 304 后仅更新过期时间，正文保持不变。
func (c *Cache) Touch(domainID, key string, expiresAt time.Time) error {
	unlock := c.lockKey(domainID, key)
	defer unlock()
	c.mu.RLock()
	defer c.mu.RUnlock()
	dir := c.objectDir(domainID, key)

	var meta Meta
	if v, ok := c.idx.Load(objectKey(domainID, key)); ok {
		meta = v.(Meta)
	} else {
		raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return err
		}
	}
	meta.ExpiresAt = expiresAt
	meta.StoredAt = time.Now()
	newRaw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "meta-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(newRaw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmpName, filepath.Join(dir, "meta.json")); err != nil {
		return err
	}
	c.idx.Store(objectKey(domainID, key), meta)
	return nil
}

// Delete 删除单个缓存对象。
func (c *Cache) Delete(domainID, key string) {
	unlock := c.lockKey(domainID, key)
	defer unlock()
	c.removeDir(c.objectDir(domainID, key))
}

// PurgeDomain 清空整个域名的缓存。
// 只删除索引中已完成的条目：正在写入的对象由写入方收尾，
// 避免 RemoveAll 撞上 rename 导致写入失败或 Windows 删除失败。
func (c *Cache) PurgeDomain(domainID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	remaining := 0
	prefix := domainID + "/"
	c.idx.Range(func(k, v any) bool {
		ks, ok := k.(string)
		if !ok || !strings.HasPrefix(ks, prefix) {
			return true
		}
		if c.writing(ks) {
			remaining++
			return true
		}
		meta := v.(Meta)
		// 注意：删除的是对象目录本身（<root>/<domain>/<hash2>/<hash>），
		// 不能用 filepath.Dir(objectDir)，那会删掉整个 hash 分片目录，
		// 连带把同分片下其它对象与正在写入的临时文件一起删掉。
		_ = os.RemoveAll(c.objectDir(domainID, strings.TrimPrefix(ks, prefix)))
		c.idx.Delete(ks)
		c.entries.Add(-1)
		c.bytes.Add(-meta.Size)
		removed++
		return true
	})
	// 目录里可能还有写入方收尾后留下的空壳；只有确认该域名没有在写的对象时才整体删除。
	// 除了索引中的条目，还要看 inflight：新对象在写入完成前尚未进入索引。
	if removed > 0 && remaining == 0 && !c.anyWriting(prefix) {
		_ = os.RemoveAll(c.domainDir(domainID))
	}
	if removed > 0 {
		c.log.Printf("清空域名 %s 缓存，删除 %d 个对象", domainID, removed)
	}
	return nil
}

// PurgePath 按请求路径（含前缀）清理缓存。path 为空表示清空整个域名。
func (c *Cache) PurgePath(domainID, path string) error {
	if path == "" {
		return c.PurgeDomain(domainID)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	root := c.domainDir(domainID)
	// 规范化：去掉查询串与尾部斜杠。/ 只能精确匹配根路径，不能当作“所有路径”前缀，
	// 否则刷新首页会把整个域名缓存清空。
	// 用户常直接粘贴带参数的完整 URL，不剥离查询串会导致永远匹配不到对象。
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimRight(path, "/")
	if path == "" {
		path = "/"
	}
	prefix := path + "/"
	if path == "/" {
		prefix = "\x00" // 不可能匹配任何路径，保证只命中根路径本身
	}
	removed := 0
	// 优先用内存索引定位，避免每次刷新都全盘遍历 meta.json。
	c.idx.Range(func(k, v any) bool {
		ok := k.(string)
		if !strings.HasPrefix(ok, domainID+"/") {
			return true
		}
		// 正在写入的对象由写入方负责，这里跳过避免删掉半成品目录。
		if c.writing(ok) {
			return true
		}
		meta := v.(Meta)
		reqPath := meta.URL
		if i := strings.IndexByte(reqPath, '?'); i >= 0 {
			reqPath = reqPath[:i]
		}
		if reqPath == path || strings.HasPrefix(reqPath, prefix) {
			// 删除对象目录本身，而不是它所在的 hash 分片目录：
			// 后者会把同分片下的其它对象一起删掉。
			_ = os.RemoveAll(c.objectDir(domainID, ok[len(domainID)+1:]))
			c.idx.Delete(ok)
			c.entries.Add(-1)
			c.bytes.Add(-meta.Size)
			removed++
		}
		return true
	})
	if removed == 0 {
		// 索引为空（例如刚启动且尚未访问）时回退到磁盘扫描。
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != "meta.json" {
				return nil
			}
			raw, readErr := os.ReadFile(p)
			if readErr != nil {
				return nil
			}
			var meta Meta
			if json.Unmarshal(raw, &meta) != nil {
				return nil
			}
			reqPath := meta.URL
			if i := strings.IndexByte(reqPath, '?'); i >= 0 {
				reqPath = reqPath[:i]
			}
			if reqPath == path || strings.HasPrefix(reqPath, prefix) {
				// p 是对象的 meta.json 路径，其父目录就是对象目录本身
				// （<root>/<domain>/<hash2>/<hash>），可以安全整体删除。
				if rmErr := os.RemoveAll(filepath.Dir(p)); rmErr == nil {
					removed++
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if removed > 0 {
		c.log.Printf("清理域名 %s 路径 %s，删除 %d 个对象", domainID, path, removed)
	}
	return nil
}

// forgetDomain 从内存索引中移除某个域名的全部条目，并同步扣减计数。
func (c *Cache) forgetDomain(domainID string) {
	prefix := domainID + "/"
	c.idx.Range(func(k, v any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, prefix) {
			meta := v.(Meta)
			c.idx.Delete(ks)
			c.entries.Add(-1)
			c.bytes.Add(-meta.Size)
		}
		return true
	})
}

func (c *Cache) removeDir(dir string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if domainID, key := splitObjectDir(c.root, dir); domainID != "" {
		if _, ok := c.idx.Load(objectKey(domainID, key)); ok {
			c.forgetObject(domainID, key, nil)
		} else if raw, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
			var meta Meta
			if json.Unmarshal(raw, &meta) == nil {
				c.entries.Add(-1)
				c.bytes.Add(-meta.Size)
			}
		}
	}
	_ = os.RemoveAll(dir)
}

// splitObjectDir 从 <root>/<domainID>/<hash前2位>/<hash> 反解出域名与 key。
func splitObjectDir(root, dir string) (string, string) {
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return "", ""
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 3 {
		return "", ""
	}
	return parts[0], parts[2]
}

// Stats 返回当前缓存条目数与字节数。
func (c *Cache) Stats() (int64, int64) {
	return c.entries.Load(), c.bytes.Load()
}

// recount 重新扫描磁盘，并顺带填充内存索引（进程重启后的首次读取走这里）。
func (c *Cache) recount() {
	var entries, total int64
	_ = filepath.WalkDir(c.root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "meta.json" {
			return nil
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return nil
		}
		var meta Meta
		if json.Unmarshal(raw, &meta) != nil {
			return nil
		}
		entries++
		total += meta.Size
		if domainID, key := splitObjectDir(c.root, filepath.Dir(p)); domainID != "" {
			c.idx.Store(objectKey(domainID, key), meta)
		}
		return nil
	})
	c.entries.Store(entries)
	c.bytes.Store(total)
}

// evictItem 是淘汰候选对象。
type evictItem struct {
	dir  string
	size int64
	mod  time.Time
	key  string
}

// evictable 收集可淘汰对象（按修改时间升序，最旧的在前）。
// 调用方必须已持有 c.mu 写锁。正在写入的对象会被跳过。
func (c *Cache) evictable() []evictItem {
	items := make([]evictItem, 0, 64)
	c.idx.Range(func(k, v any) bool {
		meta := v.(Meta)
		ks := k.(string)
		if c.writing(ks) {
			return true
		}
		domainID := strings.SplitN(ks, "/", 2)[0]
		key := strings.TrimPrefix(ks, domainID+"/")
		dir := c.objectDir(domainID, key)
		info, err := os.Stat(filepath.Join(dir, "body"))
		if err != nil {
			return true
		}
		items = append(items, evictItem{dir: dir, size: meta.Size, mod: info.ModTime(), key: ks})
		return true
	})
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	return items
}

// removeEvicted 删除一个对象并同步索引与计数（调用方持有 c.mu 写锁）。
func (c *Cache) removeEvicted(it evictItem) {
	if err := os.RemoveAll(it.dir); err != nil {
		return
	}
	if v, ok := c.idx.Load(it.key); ok {
		meta := v.(Meta)
		c.idx.Delete(it.key)
		c.entries.Add(-1)
		c.bytes.Add(-meta.Size)
	}
}

// Cleanup 在缓存超过上限时按修改时间从旧到新淘汰对象。
func (c *Cache) Cleanup() {
	c.mu.Lock()
	defer c.mu.Unlock()
	maxBytes := c.maxBytes.Load()
	if maxBytes <= 0 {
		return
	}
	total := c.bytes.Load()
	if total <= maxBytes {
		return
	}
	removed := 0
	for _, it := range c.evictable() {
		if total <= maxBytes {
			break
		}
		before := c.bytes.Load()
		c.removeEvicted(it)
		if c.bytes.Load() < before {
			removed++
			total = c.bytes.Load()
		}
	}
	if removed > 0 {
		c.log.Printf("缓存超限，淘汰 %d 个旧对象，当前约 %d 字节", removed, c.bytes.Load())
	}
}

// makeRoom 在写入新对象前腾出空间：总大小加上 incoming 会超过上限时，
// 从最旧的对象开始删除，直到能容纳为止。返回 false 表示即使清空也放不下。
// exclude 指定不能被淘汰的对象（正在被替换的同一个 key）。
// 调用方不得持有 c.mu（本函数会获取写锁）。
func (c *Cache) makeRoom(incoming int64, exclude string) bool {
	maxBytes := c.maxBytes.Load()
	if maxBytes <= 0 {
		return true
	}
	// 单个对象就超过总容量上限：放不下，直接放弃写入，
	// 避免清空整个缓存只为存一个永远超额的对象。
	if incoming > maxBytes {
		return false
	}
	if c.bytes.Load()+incoming <= maxBytes {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bytes.Load()+incoming <= maxBytes {
		return true // 并发写入已经把空间腾出来
	}
	removed := 0
	for _, it := range c.evictable() {
		if c.bytes.Load()+incoming <= maxBytes {
			break
		}
		if it.key == exclude {
			continue
		}
		before := c.bytes.Load()
		c.removeEvicted(it)
		if c.bytes.Load() < before {
			removed++
		}
	}
	if removed > 0 {
		c.log.Printf("为写入 %d 字节腾出空间，淘汰 %d 个旧对象，当前约 %d 字节",
			incoming, removed, c.bytes.Load())
	}
	return c.bytes.Load()+incoming <= maxBytes
}
