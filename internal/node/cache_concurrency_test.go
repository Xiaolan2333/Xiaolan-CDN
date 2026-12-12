package node

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockingTestReader struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	data    string
	offset  int
}

func (r *blockingTestReader) Read(p []byte) (int, error) {
	r.once.Do(func() {
		close(r.started)
		<-r.release
	})
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

func newConcurrencyTestCache(t *testing.T) *Cache {
	t.Helper()
	cache, err := NewCache(filepath.Join(t.TempDir(), "cache"), 8<<20, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return cache
}

// Purge must wait for an in-flight Put and then remove the completed object.
// Old behavior skipped the in-flight key and could leave a newly written object
// behind after a path purge.
func TestPurgePathWaitsForInFlightPut(t *testing.T) {
	cache := newConcurrencyTestCache(t)
	key := cacheKey("/x")
	reader := &blockingTestReader{started: make(chan struct{}), release: make(chan struct{}), data: "payload"}
	putDone := make(chan error, 1)
	go func() {
		putDone <- cache.Put("1", key, Meta{URL: "/x"}, reader, 1<<20)
	}()
	select {
	case <-reader.started:
	case <-time.After(2 * time.Second):
		t.Fatal("Put did not start")
	}

	purgeDone := make(chan error, 1)
	go func() { purgeDone <- cache.PurgePath("1", "/x") }()
	select {
	case err := <-purgeDone:
		t.Fatalf("PurgePath returned before in-flight Put completed: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	close(reader.release)
	if err := <-putDone; err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if err := <-purgeDone; err != nil {
		t.Fatalf("PurgePath failed: %v", err)
	}
	if entries, bytesUsed := cache.Stats(); entries != 0 || bytesUsed != 0 {
		t.Fatalf("purge should remove the completed object, got entries=%d bytes=%d", entries, bytesUsed)
	}
	if _, ok := cache.Get("1", key); ok {
		t.Fatal("purged object is still readable")
	}
}

// Concurrent replacement of the same key must leave entries/bytes consistent.
func TestCacheStatsConsistentAfterConcurrentPut(t *testing.T) {
	cache := newConcurrencyTestCache(t)
	key := cacheKey("/same")
	const workers = 24
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			body := strings.Repeat("x", 1024+n)
			if err := cache.Put("1", key, Meta{URL: "/same"}, strings.NewReader(body), 1<<20); err != nil {
				t.Errorf("Put failed: %v", err)
			}
		}(i)
	}
	wg.Wait()

	entries, bytesUsed := cache.Stats()
	if entries != 1 {
		t.Fatalf("entries=%d, want 1", entries)
	}
	bodyPath := filepath.Join(cache.objectDir("1", key), "body")
	st, err := os.Stat(bodyPath)
	if err != nil {
		t.Fatalf("cache body missing: %v", err)
	}
	if bytesUsed != st.Size() {
		t.Fatalf("stats bytes=%d, actual body=%d", bytesUsed, st.Size())
	}
	if bytesUsed < 1024+1 || bytesUsed > 1024+workers {
		t.Fatalf("unexpected cached size: %d", bytesUsed)
	}
}

func TestPurgeDomainWaitsForInFlightPut(t *testing.T) {
	cache := newConcurrencyTestCache(t)
	key := cacheKey("/domain-test")
	reader := &blockingTestReader{started: make(chan struct{}), release: make(chan struct{}), data: "payload"}
	putDone := make(chan error, 1)
	go func() {
		putDone <- cache.Put("2", key, Meta{URL: "/domain-test"}, reader, 1<<20)
	}()
	select {
	case <-reader.started:
	case <-time.After(2 * time.Second):
		t.Fatal("Put did not start")
	}
	purgeDone := make(chan error, 1)
	go func() { purgeDone <- cache.PurgeDomain("2") }()
	select {
	case err := <-purgeDone:
		t.Fatalf("PurgeDomain returned before in-flight Put completed: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	close(reader.release)
	if err := <-putDone; err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if err := <-purgeDone; err != nil {
		t.Fatalf("PurgeDomain failed: %v", err)
	}
	if entries, bytesUsed := cache.Stats(); entries != 0 || bytesUsed != 0 {
		t.Fatalf("purge should remove the completed object, got entries=%d bytes=%d", entries, bytesUsed)
	}
}

func TestReplaceFileOverwritesExisting(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(src, dst); err != nil {
		t.Fatalf("replaceFile failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("dst = %q, want new", got)
	}
}
