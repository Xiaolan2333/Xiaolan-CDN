package master

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestPushPurgeAndPrefetchAcceptHTTPSAdminAddress(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var tokens []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		tokens = append(tokens, r.Header.Get("X-Node-Token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	s := &Server{client: ts.Client()}
	if err := s.pushPurge(context.Background(), ts.URL, "tok", "example.com", "/a.txt"); err != nil {
		t.Fatalf("pushPurge with HTTPS admin address failed: %v", err)
	}
	if err := s.pushPrefetch(context.Background(), ts.URL, "tok", "example.com", []string{"/a.txt"}); err != nil {
		t.Fatalf("pushPrefetch with HTTPS admin address failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 2 || paths[0] != "/_admin/purge" || paths[1] != "/_admin/prefetch" {
		t.Fatalf("unexpected admin paths: %v", paths)
	}
	for _, token := range tokens {
		if token != "tok" {
			t.Fatalf("node token not forwarded: %v", tokens)
		}
	}
}

func TestPushBatchCompleteRequiresAllNodes(t *testing.T) {
	if !pushBatchComplete(2, 2, nil) {
		t.Fatal("all nodes succeeded should complete the task")
	}
	if pushBatchComplete(2, 1, []string{"node-2 failed"}) {
		t.Fatal("partial success must not complete the task")
	}
	if pushBatchComplete(0, 0, nil) {
		t.Fatal("zero attempted nodes must not complete the task")
	}
}
