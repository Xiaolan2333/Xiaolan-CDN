package node

import (
	"sync"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// UsageTracker 按域名累计流量，心跳时上报主控。
type UsageTracker struct {
	mu   sync.Mutex
	data map[int64]*model.DomainUsage
}

// NewUsageTracker 创建用量收集器。
func NewUsageTracker() *UsageTracker {
	return &UsageTracker{data: map[int64]*model.DomainUsage{}}
}

// Add 累加一个域名的流量与请求数。
func (u *UsageTracker) Add(domainID int64, bytes int64) {
	if domainID <= 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	entry := u.data[domainID]
	if entry == nil {
		entry = &model.DomainUsage{}
		u.data[domainID] = entry
	}
	entry.Bytes += bytes
	entry.Requests++
}

// Drain 取出并清空当前累计值。
func (u *UsageTracker) Drain() map[int64]model.DomainUsage {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[int64]model.DomainUsage, len(u.data))
	for id, v := range u.data {
		out[id] = *v
	}
	u.data = map[int64]*model.DomainUsage{}
	return out
}

// Merge 把未成功上报的用量补回累计值。
func (u *UsageTracker) Merge(usage map[int64]model.DomainUsage) {
	if len(usage) == 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, v := range usage {
		entry := u.data[id]
		if entry == nil {
			entry = &model.DomainUsage{}
			u.data[id] = entry
		}
		entry.Bytes += v.Bytes
		entry.Requests += v.Requests
	}
}
