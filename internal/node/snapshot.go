package node

import (
	"sort"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// snapshotIndex 是配置快照的只读索引：精确域名表、通配符站点与节点表。
// 快照本身不可变，索引只在快照被原子替换后重建一次，避免每个请求线性扫描。
type snapshotIndex struct {
	snap      *model.Snapshot
	exact     map[string]*model.DomainConfig
	wildcards []wildcardDomain
	nodes     map[string]model.NodeRef
}

type wildcardDomain struct {
	suffix string // 形如 ".example.com"
	domain *model.DomainConfig
}

func buildSnapshotIndex(snap *model.Snapshot) *snapshotIndex {
	idx := &snapshotIndex{
		snap:  snap,
		exact: make(map[string]*model.DomainConfig, len(snap.Domains)),
		nodes: make(map[string]model.NodeRef, len(snap.Nodes)),
	}
	for i := range snap.Domains {
		d := &snap.Domains[i]
		name := strings.ToLower(d.Name)
		idx.exact[name] = d
		if strings.HasPrefix(name, "*.") {
			idx.wildcards = append(idx.wildcards, wildcardDomain{suffix: name[1:], domain: d})
		}
	}
	// 后缀越长越具体：重叠通配符时优先命中更精确的站点。
	sort.Slice(idx.wildcards, func(i, j int) bool {
		return len(idx.wildcards[i].suffix) > len(idx.wildcards[j].suffix)
	})
	for _, n := range snap.Nodes {
		idx.nodes[n.ID] = n
	}
	return idx
}

// wildcardHostMatch 显式校验通配符匹配边界，避免后缀相似域名误命中。
// suffix 形如 ".example.com"，要求前缀至少包含一个非空 label。
func wildcardHostMatch(host, suffix string) bool {
	if suffix == "" || !strings.HasSuffix(host, suffix) || len(host) <= len(suffix) {
		return false
	}
	prefix := strings.TrimSuffix(host, suffix)
	return prefix != "" && !strings.HasPrefix(prefix, ".") &&
		!strings.HasSuffix(prefix, ".") && !strings.Contains(prefix, "..")
}

// lookup 精确匹配优先，其次匹配通配符站点。
func (idx *snapshotIndex) lookup(host string) *model.DomainConfig {
	if d, ok := idx.exact[host]; ok {
		return d
	}
	for _, w := range idx.wildcards {
		if wildcardHostMatch(host, w.suffix) {
			return w.domain
		}
	}
	return nil
}

// lookupCert 返回指定域名的证书；域名没有证书时返回 false。
func (idx *snapshotIndex) lookupCert(name string) (string, string, bool) {
	d := idx.lookup(strings.ToLower(strings.TrimSuffix(name, ".")))
	if d == nil || d.CertPEM == "" {
		return "", "", false
	}
	return d.CertPEM, d.KeyPEM, true
}
