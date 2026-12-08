package node

import (
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// cacheKeyFor 按域名缓存设置计算对象 Key（预热与数据面保持一致）。
func cacheKeyFor(st model.DomainSettings, uri string) string {
	if p, q := splitURI(uri); q != "" && st.CacheKeyQuery == "ignore" {
		uri = p
	}
	if st.CacheKeyCase == "insensitive" {
		uri = strings.ToLower(uri)
	}
	return cacheKey(uri)
}

// splitURI 把请求 URI 拆成路径与查询串。
func splitURI(uri string) (string, string) {
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[:i], uri[i+1:]
	}
	return uri, ""
}

func parsedPath(uri string) string {
	p, _ := splitURI(uri)
	if p == "" {
		p = "/"
	}
	return p
}

func parsedQuery(uri string) string {
	_, q := splitURI(uri)
	return q
}
