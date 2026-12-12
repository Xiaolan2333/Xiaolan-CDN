package model

import "time"

// Condition 是CDN 规则的匹配条件。
type Condition struct {
	Field string `json:"field"` // host/path/url/method/ip/referer/ua/geo/asn/header
	Name  string `json:"name,omitempty"`
	Op    string `json:"op"` // eq/prefix/suffix/contains/regex/in
	Value string `json:"value"`
}

// Action 是CDN 规则命中的动作。
type Action struct {
	Type      string `json:"type"` // cache_ttl/browser_ttl/status_ttl/add_resp_header/set_resp_header/add_req_header/set_req_header/redirect/rewrite/deny/observe/rate_limit/custom_response
	Key       string `json:"key,omitempty"`
	Value     string `json:"value,omitempty"`
	Status    int    `json:"status,omitempty"`
	Window    int    `json:"window,omitempty"`
	Threshold int    `json:"threshold,omitempty"`
	Ban       int    `json:"ban,omitempty"`
}

// CdnRule 是 CDN 规则引擎或安全防护规则。
type CdnRule struct {
	ID         int64       `json:"id"`
	DomainID   int64       `json:"domain_id"`
	Name       string      `json:"name"`
	Category   string      `json:"category"` // rewrite / security
	Priority   int         `json:"priority"`
	Conditions []Condition `json:"conditions"`
	Actions    []Action    `json:"actions"`
	Enabled    bool        `json:"enabled"`
}

// DomainSettings 是域名级加速设置。
type DomainSettings struct {
	BrowserTTL        int               `json:"browser_ttl"`
	StatusTTL         int               `json:"status_ttl"`
	CacheKeyQuery     string            `json:"cache_key_query"` // all / ignore
	CacheKeyCase      string            `json:"cache_key_case"`  // sensitive / insensitive
	CachePrefetchSec  int               `json:"cache_prefetch_sec"`
	Passthrough       bool              `json:"passthrough"`         // 透传模式：所有请求直接流式回源
	StaleEnabled      bool              `json:"stale_enabled"`       // 过时缓存兜底
	StaleWindowSec    int               `json:"stale_window_sec"`    // 陈旧内容可返回的最长秒数
	FiveSecondShield  bool              `json:"five_second_shield"`  // 5 秒盾
	FiveSecondTTLSec  int               `json:"five_second_ttl_sec"` // 验证有效期（秒）
	ShieldPage        string            `json:"shield_page"`         // 5 秒盾页面 HTML，支持 {url} 占位符
	GuardRedirect     bool              `json:"guard_redirect"`      // 302 跳转防护
	GuardMaxHops      int               `json:"guard_max_hops"`      // 已处理跳转次数上限
	ForceHTTPS        bool              `json:"force_https"`
	ForceHTTPSStatus  int               `json:"force_https_status"` // 301 / 302
	HSTS              bool              `json:"hsts"`
	HSTSMaxAgeDays    int               `json:"hsts_max_age_days"` // HSTS 有效期（天）
	HSTSMaxAge        int               `json:"hsts_max_age"`      // 兼容字段：秒，由天数换算
	TLSVersions       string            `json:"tls_versions"`
	Gzip              bool              `json:"gzip"`
	HostRewrite       string            `json:"host_rewrite"`
	FollowRedirect    bool              `json:"follow_redirect"`
	OriginParams      string            `json:"origin_params"` // all / ignore
	CustomErrorPage   string            `json:"custom_error_page"`
	ResponseHeaders   map[string]string `json:"response_headers"`
	RequestHeaders    map[string]string `json:"request_headers"`
	AccessLog         bool              `json:"access_log"`
	Paused            bool              `json:"paused"`
	TrafficLimitBytes int64             `json:"traffic_limit_bytes"`
	HTTP2             bool              `json:"http2"`
	HTTP3             bool              `json:"http3"`
	HTTP2Origin       bool              `json:"http2_origin"`
	OriginInsecure    bool              `json:"origin_insecure"`
	OCSPStapling      bool              `json:"ocsp_stapling"`
	L2Enabled         bool              `json:"l2_enabled"`
	L2NodeID          string            `json:"l2_node_id"`
}

// DefaultDomainSettings 返回一组合理的默认值。
func DefaultDomainSettings() DomainSettings {
	return DomainSettings{
		StatusTTL: 0, CacheKeyQuery: "all", CacheKeyCase: "sensitive",
		HTTP2: true, HTTP2Origin: true,
		StaleEnabled: true, StaleWindowSec: 86400,
		FiveSecondTTLSec: 600, GuardMaxHops: 5,
		ForceHTTPSStatus: 301, HSTSMaxAgeDays: 365, HSTSMaxAge: 31536000,
		TLSVersions: "1.2,1.3", OriginParams: "all",
		AccessLog:       true,
		ResponseHeaders: map[string]string{}, RequestHeaders: map[string]string{},
	}
}

// OriginRoute 是分路径回源规则。
type OriginRoute struct {
	ID          int64  `json:"id"`
	DomainID    int64  `json:"domain_id"`
	PathPattern string `json:"path_pattern"`
	Origin      string `json:"origin"`
	HostRewrite string `json:"host_rewrite"`
	PathRewrite string `json:"path_rewrite"`
	Priority    int    `json:"priority"`
	Enabled     bool   `json:"enabled"`
}

// CertIssuerCustom 标记由用户上传的自定义证书，区别于 ACME 自动签发的 issuer。
const CertIssuerCustom = "custom"

// CertInfo 是证书列表条目。
type CertInfo struct {
	ID        int64     `json:"id"`
	DomainID  int64     `json:"domain_id"`
	Domain    string    `json:"domain"`
	Issuer    string    `json:"issuer"`
	Source    string    `json:"source"` // acme / custom
	ExpiresAt time.Time `json:"expires_at"`
	OCSPURL   string    `json:"ocsp_url"` // 证书中的 OCSP 地址（便于排查装订失败）
}

// CertificateDetail 是证书详情，供控制台「查看」弹窗展示。
// 字段来自解析后的 X.509 证书，便于运维核对域名覆盖、有效期与链完整性。
type CertificateDetail struct {
	CertInfo
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAtUnix   int64     `json:"expires_at_unix"`
	DaysRemaining   int       `json:"days_remaining"`
	Subject         string    `json:"subject"`
	IssuerName      string    `json:"issuer_name"`
	SerialNumber    string    `json:"serial_number"`
	SignatureAlg    string    `json:"signature_alg"`
	KeyType         string    `json:"key_type"`
	KeyBits         int       `json:"key_bits"`
	DNSNames        []string  `json:"dns_names"`
	CommonName      string    `json:"common_name"`
	IsCA            bool      `json:"is_ca"`
	SelfSigned      bool      `json:"self_signed"`
	ChainLength     int       `json:"chain_length"`
	OCSPServers     []string  `json:"ocsp_servers"`
	CRLDistribution []string  `json:"crl_distribution"`
	FingerprintSHA1 string    `json:"fingerprint_sha1"`
	Fingerprint256  string    `json:"fingerprint_sha256"`
	// CertPEM 与 KeyPEM 仅管理员可见，普通用户查看自己站点的证书时不返回私钥。
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
	HasKey  bool   `json:"has_key"`

	// 自动续签信息：RenewDays 为该站点生效的续签阈值（天），
	// AutoRenew 表示是否会自动续签（自定义证书不续签）。
	RenewDays int  `json:"renew_days"`
	AutoRenew bool `json:"auto_renew"`
}

// TrafficInfo 是域名流量统计条目。
type TrafficInfo struct {
	DomainID int64  `json:"domain_id"`
	Domain   string `json:"domain"`
	Bytes    int64  `json:"bytes"`
	Requests int64  `json:"requests"`
	Limit    int64  `json:"limit"`
}

// AccessLogEntry 是节点上报的访问日志。
//
// 字段覆盖一次完整访问的关键信息：时间、域名、协议、方法、URL、
// 状态码、访问者 IP、User-Agent、缓存状态与响应字节。
type AccessLogEntry struct {
	Timestamp time.Time `json:"ts"`
	NodeID    string    `json:"node_id"`
	Domain    string    `json:"domain"`
	Scheme    string    `json:"scheme"`   // http / https
	Protocol  string    `json:"protocol"` // HTTP/1.1、HTTP/2.0、HTTP/3.0
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	URL       string    `json:"url"`  // 完整 URL（含查询串）
	Path      string    `json:"path"` // 仅路径，保留用于规则与兼容
	Status    int       `json:"status"`
	Cache     string    `json:"cache"`
	Bytes     int64     `json:"bytes"`
	UA        string    `json:"ua"`
	Referer   string    `json:"referer"`
	Action    string    `json:"action"`
}
