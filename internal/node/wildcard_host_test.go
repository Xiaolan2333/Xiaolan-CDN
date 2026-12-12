package node

import (
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestWildcardLookupRequiresLabelBoundary(t *testing.T) {
	idx := buildSnapshotIndex(&model.Snapshot{Domains: []model.DomainConfig{
		{ID: 1, Name: "*.example.com"},
		{ID: 2, Name: "example.com"},
	}})
	cases := []struct {
		host string
		id   int64
	}{
		{"a.example.com", 1},
		{"a.b.example.com", 1},
		{"example.com", 2},
		{"evil-example.com", 0},
		{"example.com.evil.com", 0},
		{".example.com", 0},
		{"..example.com", 0},
	}
	for _, tc := range cases {
		got := idx.lookup(tc.host)
		var id int64
		if got != nil {
			id = got.ID
		}
		if id != tc.id {
			t.Errorf("lookup(%q)=%d, want %d", tc.host, id, tc.id)
		}
	}
}
