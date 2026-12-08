package node

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestHandlerCacheHitAndRange(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("hello cdn"))
	}))
	defer origin.Close()

	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{
			ID: 1, Name: "static.test", Origin: origin.URL, DefaultTTL: 60,
			Rules: []model.RuleConfig{{Pattern: "/api/*", TTL: 0}},
		}},
	})
	stats := &Stats{}
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5,
		StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, stats, logger)

	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if first.Code != http.StatusOK || first.Body.String() != "hello cdn" {
		t.Fatalf("首次请求异常: %d %q", first.Code, first.Body.String())
	}
	if got := first.Header().Get("X-Cdn-Cache"); got != "MISS" {
		t.Fatalf("首次请求应为 MISS, got %s", got)
	}

	second := httptest.NewRecorder()
	h.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil))
	if got := second.Header().Get("X-Cdn-Cache"); got != "HIT" {
		t.Fatalf("第二次请求应为 HIT, got %s", got)
	}

	rangeReq := httptest.NewRequest(http.MethodGet, "http://static.test/a.txt", nil)
	rangeReq.Header.Set("Range", "bytes=0-3")
	third := httptest.NewRecorder()
	h.ServeHTTP(third, rangeReq)
	if third.Code != http.StatusPartialContent || third.Body.String() != "hell" {
		t.Fatalf("Range 请求异常: %d %q", third.Code, third.Body.String())
	}
	if got := third.Header().Get("Content-Range"); got != "bytes 0-3/9" {
		t.Fatalf("Content-Range 异常: %s", got)
	}

	if stats.Hits.Load() != 2 || stats.Misses.Load() != 1 {
		t.Fatalf("统计异常: hits=%d misses=%d", stats.Hits.Load(), stats.Misses.Load())
	}
}

func newTestHandler(t *testing.T, origin string) (*Handler, *Cache, *Stats) {
	t.Helper()
	tmp := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(tmp+string(os.PathSeparator)+"cache", 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	configs := NewConfigClient("test-node", "test-token-01", logger)
	configs.store(&model.Snapshot{
		Version: 1,
		Domains: []model.DomainConfig{{ID: 1, Name: "static.test", Origin: origin, DefaultTTL: 60}},
	})
	stats := &Stats{}
	h := NewHandler(config.Node{
		DataDir: tmp, MaxObjectMB: 1, OriginTimeoutSec: 5, StaleWhileRevalidateSec: 3600,
	}, "test-node", cache, configs, stats, logger)
	return h, cache, stats
}

func TestSingleflightAvoidsOriginStampede(t *testing.T) {
	var calls atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("singleflight"))
	}))
	defer origin.Close()

	h, _, stats := newTestHandler(t, origin.URL)
	const n = 12
	var wg sync.WaitGroup
	results := make([]*httptest.ResponseRecorder, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://static.test/hot.txt", nil))
			results[i] = rec
		}(i)
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("单飞失效：并发请求触发了 %d 次回源，期望 1 次", got)
	}
	for i, rec := range results {
		if rec.Code != http.StatusOK || rec.Body.String() != "singleflight" {
			t.Fatalf("请求 %d 异常: %d %q", i, rec.Code, rec.Body.String())
		}
	}
	if stats.Misses.Load() != 1 {
		t.Fatalf("MISS 计数应为 1，实际 %d", stats.Misses.Load())
	}
}

func TestCacheRejectsTruncatedBodyAndFailedPut(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	cache, err := NewCache(t.TempDir(), 1<<20, logger)
	if err != nil {
		t.Fatal(err)
	}
	meta := Meta{URL: "/a.txt", Status: 200, Headers: map[string][]string{}, Size: 5}
	if err := cache.Put("1", cacheKey("/a.txt"), meta, strings.NewReader("hello"), 1<<20); err != nil {
		t.Fatal(err)
	}
	entries, bytesUsed := cache.Stats()
	if entries != 1 || bytesUsed != 5 {
		t.Fatalf("写入后统计异常: entries=%d bytes=%d", entries, bytesUsed)
	}
	bodyPath := cache.objectDir("1", cacheKey("/a.txt")) + string(os.PathSeparator) + "body"
	if err := os.Truncate(bodyPath, 3); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("1", cacheKey("/a.txt")); ok {
		t.Fatal("截断的缓存文件仍被判定为命中")
	}

	beforeEntries, beforeBytes := cache.Stats()
	if err := cache.Put("2", cacheKey("/big.txt"), meta, strings.NewReader("toolarge"), 3); err == nil {
		t.Fatal("超过上限的对象应写入失败")
	}
	if entries, bytesUsed = cache.Stats(); entries != beforeEntries || bytesUsed != beforeBytes {
		t.Fatalf("写入失败后统计发生变化: before=%d/%d after=%d/%d", beforeEntries, beforeBytes, entries, bytesUsed)
	}
}

func TestReplaceFileOverwritesDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.tmp")
	dst := filepath.Join(dir, "body")
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(src, dst); err != nil {
		t.Fatalf("覆盖替换失败: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "new" {
		t.Fatalf("替换结果异常: %q, %v", got, err)
	}
}

func TestRuleMatch(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"/static/*", "/static/a/b.js", true},
		{"/static/*", "/static", true},
		{"/static/*", "/statics/a.js", false},
		{"regex:.*\\.png$", "/img/a.png", true},
		{"*.jpg", "/photo/a.jpg", false}, // path.Match 中 * 不跨越 /
		{"/api/*", "/api/v1/user", true},
	}
	for _, c := range cases {
		if got := matchPattern(c.pattern, c.path); got != c.want {
			t.Errorf("matchPattern(%q, %q)=%v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}
