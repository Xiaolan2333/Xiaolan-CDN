// Package model 定义主控与节点之间共享的数据结构。
package model

import (
	"strings"
	"time"
)

// Domain 是主控中配置的加速域名。
type Domain struct {
	ID         int64     `json:"id"`
	OwnerID    int64     `json:"owner_id"`
	Name       string    `json:"name"`        // 例如 static.example.com
	Origin     string    `json:"origin"`      // 源站地址，例如 http://127.0.0.1:8081
	DefaultTTL int       `json:"default_ttl"` // 默认缓存时间（秒）
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CacheRule 匹配类型。
const (
	CacheMatchAuto   = ""       // 旧数据：按 pattern 语法自动推断
	CacheMatchAll    = "all"    // 全站
	CacheMatchHome   = "home"   // 首页
	CacheMatchSuffix = "suffix" // 文件扩展名
	CacheMatchPrefix = "prefix" // URL 目录前缀
	CacheMatchExact  = "exact"  // URL 完整路径
	CacheMatchGlob   = "glob"   // URL 通配符
	CacheMatchRegex  = "regex"  // URL 正则匹配
	CacheMatchParam  = "param"  // 参数匹配
)

// ValidCacheMatchType 判断匹配类型是否受支持。
func ValidCacheMatchType(t string) bool {
	switch t {
	case CacheMatchAuto, CacheMatchAll, CacheMatchHome, CacheMatchSuffix,
		CacheMatchPrefix, CacheMatchExact, CacheMatchGlob, CacheMatchRegex, CacheMatchParam:
		return true
	}
	return false
}

// CacheRule 是域名下的路径缓存规则。
type CacheRule struct {
	ID       int64  `json:"id"`
	DomainID int64  `json:"domain_id"`
	Type     string `json:"type"`    // 匹配类型，见 CacheMatch* 常量
	Pattern  string `json:"pattern"` // 数量/扩展名/前缀/路径/通配符/正则/参数条件
	TTL      int    `json:"ttl"`     // 秒，0 表示不缓存
	Priority int    `json:"priority"`
	Enabled  bool   `json:"enabled"`
}

// RuleConfig 是下发到节点的精简规则。
type RuleConfig struct {
	Type     string `json:"type,omitempty"`
	Pattern  string `json:"pattern"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

// RedirectRule 是站点级 URL 重定向规则。
// MatchType 为 domain 时匹配请求 Host，为 url 时匹配 URL 路径。
type RedirectRule struct {
	ID         int64  `json:"id"`
	DomainID   int64  `json:"domain_id"`
	MatchType  string `json:"match_type"`  // domain / url
	MatchValue string `json:"match_value"` // 域名或 URL 路径
	TargetURL  string `json:"target_url"`
	StatusCode int    `json:"status_code"` // 301 / 302
	KeepQuery  bool   `json:"keep_query"`  // 是否保留原请求参数
	Enabled    bool   `json:"enabled"`
}

// DomainConfig 是下发到节点的精简域名配置。
type DomainConfig struct {
	ID            int64          `json:"id"`
	Name          string         `json:"name"`
	Origin        string         `json:"origin"`
	DefaultTTL    int            `json:"default_ttl"`
	Rules         []RuleConfig   `json:"rules"`
	Settings      DomainSettings `json:"settings"`
	CdnRules      []CdnRule      `json:"cdn_rules"`
	OriginRoutes  []OriginRoute  `json:"origin_routes"`
	RedirectRules []RedirectRule `json:"redirect_rules"`
	Paused        bool           `json:"paused"`
	TrafficUsed   int64          `json:"traffic_used"`
	CertPEM       string         `json:"cert_pem"`
	KeyPEM        string         `json:"key_pem"`
	OCSPStaple    string         `json:"ocsp_staple"` // Base64 OCSP 响应，开启装订时下发
}

// DomainUsage 是一次心跳中某域名的用量。
type DomainUsage struct {
	Bytes    int64 `json:"bytes"`
	Requests int64 `json:"requests"`
}

// NodeRef 是下发到节点或返回给前端的精简节点信息，不含通信令牌。
type NodeRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Address     string `json:"address"`
	Region      string `json:"region"`
	Status      string `json:"status"`
	IsL2        bool   `json:"is_l2"`
}

// DisplayLabel 返回面向用户展示的节点名称，优先使用用户显示名称。
func (n NodeRef) DisplayLabel() string {
	if strings.TrimSpace(n.DisplayName) != "" {
		return n.DisplayName
	}
	if strings.TrimSpace(n.Name) != "" {
		return n.Name
	}
	return n.ID
}

// Snapshot 是配置快照，Version 变化时节点才会重新拉取。
type Snapshot struct {
	Version     int64          `json:"version"`
	Domains     []DomainConfig `json:"domains"`
	Nodes       []NodeRef      `json:"nodes"`
	GeneratedAt time.Time      `json:"generated_at"`
	// ShieldPage 是全局默认的 5 秒盾页面，域名未自定义时使用。
	ShieldPage string `json:"shield_page"`
	// ShieldKey 是集群共享的 5 秒盾签名密钥，保证多节点间 Cookie 通用。
	ShieldKey string `json:"shield_key"`
	// ACMEChallenges 是待应答的 HTTP-01 校验，节点在本地直接响应
	// /.well-known/acme-challenge/{token}，不再回源主控。
	ACMEChallenges []ACMEChallenge `json:"acme_challenges,omitempty"`
}

// ACMEChallenge 是一条待应答的 ACME HTTP-01 校验。
type ACMEChallenge struct {
	Token     string    `json:"token"`
	Response  string    `json:"response"`
	ExpiresAt time.Time `json:"expires_at"`
	// TTLSeconds 是剩余有效秒数（相对时长，由主控按数据库时钟算出）。
	// 节点收到快照时用自己的时钟本地起算截止时间，
	// 避免跨机器绝对时间的时钟/时区依赖（主控、MySQL、节点三套时钟）。
	// 0 表示旧版主控没有该字段，节点退回使用报文里的绝对 ExpiresAt。
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// Node 是注册到主控的CDN 节点。
type Node struct {
	ID            string `json:"id"`
	Name          string `json:"name"`          // 管理侧节点名称
	DisplayName   string `json:"display_name"`  // 用户侧显示名称
	IsL2          bool   `json:"is_l2"`         // 是否 L2 节点，仍可作为普通节点使用
	Address       string `json:"address"`       // 数据面地址 host:port
	AdminAddress  string `json:"admin_address"` // 管理面地址 host:port
	Region        string `json:"region"`
	Status        string `json:"status"` // online / offline
	Version       string `json:"version"`
	ConfigVersion int64  `json:"config_version"`
	Token         string `json:"token"`
	// 缓存限制（字节）：0 表示使用节点本地默认值。
	MaxObjectBytes int64     `json:"max_object_bytes"` // 单文件缓存上限
	MaxTotalBytes  int64     `json:"max_total_bytes"`  // 缓存总大小上限
	LastHeartbeat  time.Time `json:"last_heartbeat"`
	RegisteredAt   time.Time `json:"registered_at"`
}

// NodeStats 是节点上报的累计计数器。
type NodeStats struct {
	Requests     int64 `json:"requests"`
	Hits         int64 `json:"hits"`
	Misses       int64 `json:"misses"`
	Revalidated  int64 `json:"revalidated"`
	BytesSent    int64 `json:"bytes_sent"`
	OriginBytes  int64 `json:"origin_bytes"`
	Errors       int64 `json:"errors"`
	CacheEntries int64 `json:"cache_entries"`
	CacheBytes   int64 `json:"cache_bytes"`
}

// HeartbeatRequest 是节点心跳请求。
type HeartbeatRequest struct {
	ID            string                `json:"id"`
	Stats         NodeStats             `json:"stats"`
	Version       string                `json:"version"`
	ConfigVersion int64                 `json:"config_version"`
	Usage         map[int64]DomainUsage `json:"usage,omitempty"`
}

// HeartbeatResponse 是心跳响应；节点据此判断是否需要更新配置。
type HeartbeatResponse struct {
	ConfigVersion int64     `json:"config_version"`
	ServerTime    time.Time `json:"server_time"`
	// Cache 是主控下发的节点缓存限制（单位字节），随心跳返回，节点即时生效。
	Cache NodeCacheLimits `json:"cache"`
}

// NodeCacheLimits 是单个节点的缓存容量限制。
type NodeCacheLimits struct {
	// MaxObjectBytes 单文件缓存上限；0 表示使用节点本地默认值。
	MaxObjectBytes int64 `json:"max_object_bytes"`
	// MaxTotalBytes 缓存总大小上限；0 表示使用节点本地默认值。
	MaxTotalBytes int64 `json:"max_total_bytes"`
}

// PurgeTask 是缓存刷新任务。
type PurgeTask struct {
	ID         int64      `json:"id"`
	Domain     string     `json:"domain"`
	Path       string     `json:"path"` // 空表示整个域名
	Status     string     `json:"status"`
	Attempts   int        `json:"attempts"`
	Error      string     `json:"error"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

// PurgeRequest 是刷新缓存的请求体。
type PurgeRequest struct {
	Domain string `json:"domain"` // 域名或域名 ID
	Path   string `json:"path"`
	All    bool   `json:"all"` // true 时忽略 Path，清空整个域名
}
