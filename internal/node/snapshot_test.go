package node

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func stringsReader(s string) io.Reader { return strings.NewReader(s) }

func TestSnapshotIndexLookup(t *testing.T) {
	snap := &model.Snapshot{
		Domains: []model.DomainConfig{
			{ID: 1, Name: "example.com"},
			{ID: 2, Name: "*.example.com"},
			{ID: 3, Name: "*.*.example.com"},
			{ID: 4, Name: "*.sub.example.com"},
		},
		Nodes: []model.NodeRef{{ID: "n1", Name: "node-1", Address: "127.0.0.1:8080", Status: "online", IsL2: true}},
	}
	idx := buildSnapshotIndex(snap)

	cases := []struct {
		host string
		want int64
	}{
		{"example.com", 1},
		{"www.example.com", 2},
		{"a.b.example.com", 2},   // 通配符按后缀匹配，多级子域同样命中
		{"x.sub.example.com", 4}, // 更具体的通配符优先
		{"other.test", 0},
	}
	for _, c := range cases {
		got := idx.lookup(c.host)
		if got == nil {
			if c.want != 0 {
				t.Errorf("lookup(%q) 未命中，期望域名 %d", c.host, c.want)
			}
			continue
		}
		if got.ID != c.want {
			t.Errorf("lookup(%q)=%d，期望 %d", c.host, got.ID, c.want)
		}
	}

	if n, ok := idx.nodes["n1"]; !ok || !n.IsL2 {
		t.Fatalf("节点索引异常: %+v", n)
	}
}

func TestSnapshotIndexLookupCert(t *testing.T) {
	snap := &model.Snapshot{Domains: []model.DomainConfig{
		{ID: 1, Name: "cert.test", CertPEM: "CERT", KeyPEM: "KEY"},
		{ID: 2, Name: "nocert.test"},
	}}
	idx := buildSnapshotIndex(snap)
	if cert, key, ok := idx.lookupCert("cert.test"); !ok || cert != "CERT" || key != "KEY" {
		t.Fatalf("证书查找异常: %q %q %v", cert, key, ok)
	}
	if _, _, ok := idx.lookupCert("nocert.test"); ok {
		t.Fatal("无证书站点不应返回证书")
	}
	if _, _, ok := idx.lookupCert("missing.test"); ok {
		t.Fatal("未知站点不应返回证书")
	}
}

func TestCacheIndexServesHitsAfterRestart(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	root := t.TempDir()
	cache, err := NewCache(root, 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{URL: "/a.txt", Status: 200, Headers: map[string][]string{}, Size: 5}
	if err := cache.Put("1", cacheKey("/a.txt"), meta, stringsReader("hello"), 1<<20); err != nil {
		t.Fatal(err)
	}

	// 模拟进程重启：新 Cache 只能靠 recount 从磁盘恢复索引。
	restarted, err := NewCache(root, 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := restarted.Get("1", cacheKey("/a.txt"))
	if !ok || entry.Meta.Size != 5 {
		t.Fatalf("重启后应能从磁盘恢复缓存元数据: %+v %v", entry, ok)
	}
	if entries, bytesUsed := restarted.Stats(); entries != 1 || bytesUsed != 5 {
		t.Fatalf("重启后统计异常: entries=%d bytes=%d", entries, bytesUsed)
	}
}

func TestCachePurgePathRemovesIndexEntries(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	put := func(uri string) {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}, Size: 5}
		if err := cache.Put("7", cacheKey(uri), meta, stringsReader("hello"), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	put("/static/a.txt")
	put("/static/b.txt")
	put("/api/c.txt")

	if err := cache.PurgePath("7", "/static"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("7", cacheKey("/static/a.txt")); ok {
		t.Fatal("/static/a.txt 应已被清理")
	}
	if _, ok := cache.Get("7", cacheKey("/static/b.txt")); ok {
		t.Fatal("/static/b.txt 应已被清理")
	}
	if _, ok := cache.Get("7", cacheKey("/api/c.txt")); !ok {
		t.Fatal("/api/c.txt 不应被清理")
	}
	if entries, _ := cache.Stats(); entries != 1 {
		t.Fatalf("清理后条目数应为 1，实际 %d", entries)
	}
	if _, err := os.Stat(filepath.Join(cache.domainDir("7"))); err != nil {
		t.Fatalf("域名目录应保留: %v", err)
	}
}

func TestCacheCleanupEvictsOldest(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 10, logger)
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"/old.txt", "/new.txt"} {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}, Size: 6}
		if err := cache.Put("3", cacheKey(uri), meta, stringsReader("123456"), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	cache.Cleanup()
	entries, total := cache.Stats()
	if total > 10 {
		t.Fatalf("清理后仍超出上限: %d", total)
	}
	if entries != 1 {
		t.Fatalf("应淘汰到只剩 1 个对象，实际 %d", entries)
	}
}

// TestPurgePathKeepsObjectsInSameShard 校验按路径刷新只删除目标对象，
// 不会连带删掉落在同一 hash 分片目录下的其它对象。
// 回归：旧实现用 os.RemoveAll(filepath.Dir(objectDir)) 删除整个分片目录。
func TestPurgePathKeepsObjectsInSameShard(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 8<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	// 找两个落在同一 hash 分片（前两位相同）但路径不同的 key。
	byShard := map[string][]string{}
	for i := 0; i < 5000; i++ {
		uri := "/p/" + strings.Repeat("a", i%7) + strconv.Itoa(i)
		key := cacheKey(uri)
		shard := key[:2]
		if len(byShard[shard]) < 2 {
			byShard[shard] = append(byShard[shard], uri)
			if len(byShard[shard]) == 2 {
				break
			}
		}
	}
	var group []string
	for _, uris := range byShard {
		if len(uris) == 2 {
			group = uris
			break
		}
	}
	if len(group) != 2 {
		t.Fatal("未能构造同分片对象")
	}
	put := func(uri string) {
		meta := Meta{URL: uri, Status: 200, Headers: map[string][]string{}}
		if err := cache.Put("5", cacheKey(uri), meta, stringsReader("hello"), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	for _, uri := range group {
		put(uri)
	}
	// 刷新 group[0] 的完整路径，group[1] 必须保留。
	if err := cache.PurgePath("5", group[0]); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("5", cacheKey(group[0])); ok {
		t.Fatalf("%s 应被清理", group[0])
	}
	if _, ok := cache.Get("5", cacheKey(group[1])); !ok {
		t.Fatalf("同分片对象 %s 不应被连带删除", group[1])
	}
}

// TestPurgeDomainKeepsOtherDomains 校验清空域名缓存不会误删其它域名对象。
func TestPurgeDomainKeepsOtherDomains(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 8<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{URL: "/a", Status: 200, Headers: map[string][]string{}}
	if err := cache.Put("1", cacheKey("/a"), meta, stringsReader("data"), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := cache.Put("2", cacheKey("/a"), meta, stringsReader("data"), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := cache.PurgeDomain("1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("1", cacheKey("/a")); ok {
		t.Fatal("域名 1 的对象应被清空")
	}
	if _, ok := cache.Get("2", cacheKey("/a")); !ok {
		t.Fatal("域名 2 的对象不应被误删")
	}
	if entries, _ := cache.Stats(); entries != 1 {
		t.Fatalf("清理后应剩 1 个对象，实际 %d", entries)
	}
}
