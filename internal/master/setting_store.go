package master

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// MasterSettings 是存放于数据库中的主控运行参数。
type MasterSettings struct {
	AdminToken          string
	HeartbeatTimeoutSec int
	PurgeIntervalSec    int

	// Web 控制台设置（全部存放在 sys_meta）。
	AdminPath    string // 面板路径前缀，默认 /admin
	AdminPort    string // 面板监听端口，空表示与主控同端口
	AdminHTTPS   bool   // 面板是否启用 HTTPS
	AdminCertPEM string // 面板证书 PEM
	AdminKeyPEM  string // 面板私钥 PEM
	// 品牌字样的默认值见 LoadMasterSettings：未在数据库中设置时回落到默认值，
	// 管理员显式清空后（写入空串）则保持为空，便于隐藏徽标。
	PanelTitle   string // 面板标题（浏览器标题栏）
	BrandText    string // 左上角品牌文字
	BrandBadge   string // 左上角徽标文字
	DefaultCNAME string // 默认 CNAME（沿用 default_cname）
	// DefaultHostRewrite 是站点未单独设置时的默认回源 Host 重写
	//（同时作为 TLS SNI），用于 strict SNI 源站统一配置。
	DefaultHostRewrite string
	ShieldPage         string // 默认 5 秒盾页面（域名未自定义时使用）
	ShieldKey          string // 集群共享的 5 秒盾签名密钥
	ForceHTTPS301      bool   // 强制 HTTPS 默认状态码为 301（否则 302）

	// 网站图标（favicon）信息。图标二进制存放在 panel_assets 表，
	// 这里只保留展示信息与缓存版本号。
	FaviconCustom  bool
	FaviconType    string
	FaviconSize    int
	FaviconVersion string

	// brandBadgeUnset 标记数据库中尚未写入徽标配置，
	// 用于区分"从未配置"（采用默认 MASTER）与"管理员显式清空"（隐藏徽标）。
	brandBadgeUnset bool
}

func randomToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// EnsureMasterSettings 首次启动时生成默认参数，返回是否新创建。
// 每次启动都会补齐缺失的配置项（例如新增的 shield_key），而不只是首次运行。
func (s *Store) EnsureMasterSettings(ctx context.Context) (MasterSettings, bool, error) {
	var created bool
	settings, err := s.LoadMasterSettings(ctx)
	if err != nil {
		return settings, false, err
	}
	if settings.AdminToken == "" {
		token, err := randomToken()
		if err != nil {
			return settings, false, err
		}
		if err := s.SetMeta(ctx, "admin_token", token); err != nil {
			return settings, false, err
		}
		settings.AdminToken = token
		created = true
	}
	if settings.HeartbeatTimeoutSec <= 0 {
		if err := s.SetMeta(ctx, "heartbeat_timeout_sec", "15"); err != nil {
			return settings, false, err
		}
		settings.HeartbeatTimeoutSec = 15
	}
	if settings.PurgeIntervalSec <= 0 {
		if err := s.SetMeta(ctx, "purge_interval_sec", "5"); err != nil {
			return settings, false, err
		}
		settings.PurgeIntervalSec = 5
	}
	// 5 秒盾密钥必须集群共享：缺失时生成一次并持久化，所有节点下发同一值。
	if settings.ShieldKey == "" {
		key, err := randomToken()
		if err != nil {
			return settings, false, err
		}
		if err := s.SetMeta(ctx, "shield_key", key); err != nil {
			return settings, false, err
		}
		settings.ShieldKey = key
	}
	if err := s.migrateLegacyBrand(ctx); err != nil {
		return settings, false, err
	}
	return settings, created, nil
}

// migrateLegacyBrand 把旧版本的默认品牌字样升级为新默认值。
//
// 旧版本默认值是「CDN 控制台」/「MASTER」/「V0.2.0」，新版本为「Xiaolan-CDN」/「V0.2.1」。
// 只有当前值仍等于旧默认值时才替换，管理员自定义过的品牌不受影响；
// 迁移只执行一次（由 sys_meta 中的标记位记录）。
func (s *Store) migrateLegacyBrand(ctx context.Context) error {
	const migratedKey = "brand_default_migrated_v3"
	if _, err := s.GetMeta(ctx, migratedKey); err == nil {
		return nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	pairs := []struct{ key, old, next string }{
		{"brand_text", "CDN 控制台", defaultBrandText},
		{"brand_badge", "MASTER", defaultBrandBadge},
		// 老版本把默认徽标写进了数据库；仅当值仍是旧默认值时才升级，
		// 管理员自定义的徽标不会被覆盖。
		{"brand_badge", "V0.2.0", defaultBrandBadge},
	}
	for _, p := range pairs {
		cur, err := s.GetMeta(ctx, p.key)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return err
		}
		if strings.TrimSpace(cur) != p.old {
			continue
		}
		if err := s.SetMeta(ctx, p.key, p.next); err != nil {
			return err
		}
	}
	return s.SetMeta(ctx, migratedKey, "1")
}

// LoadMasterSettings 从数据库读取主控参数。
func (s *Store) LoadMasterSettings(ctx context.Context) (MasterSettings, error) {
	out := MasterSettings{}
	var err error
	if out.AdminToken, err = s.GetMeta(ctx, "admin_token"); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	raw, err := s.GetMeta(ctx, "heartbeat_timeout_sec")
	if err == nil {
		out.HeartbeatTimeoutSec, _ = strconv.Atoi(raw)
	}
	raw, err = s.GetMeta(ctx, "purge_interval_sec")
	if err == nil {
		out.PurgeIntervalSec, _ = strconv.Atoi(raw)
	}
	if out.HeartbeatTimeoutSec <= 0 {
		out.HeartbeatTimeoutSec = 15
	}
	if out.PurgeIntervalSec <= 0 {
		out.PurgeIntervalSec = 5
	}
	load := func(key string) string {
		v, _ := s.GetMeta(ctx, key)
		return v
	}
	out.AdminPath = load("admin_path")
	if out.AdminPath == "" {
		out.AdminPath = defaultAdminPath
	}
	out.AdminPort = load("admin_port")
	out.AdminHTTPS = load("admin_https") == "1"
	out.AdminCertPEM = load("admin_cert_pem")
	out.AdminKeyPEM = load("admin_key_pem")
	out.PanelTitle = load("panel_title")
	out.BrandText = load("brand_text")
	out.BrandBadge = load("brand_badge")
	// 记录徽标是否在数据库中显式设置过，区分"从未配置"（用默认 V0.2.1）
	// 与"显式清空"（隐藏徽标）。
	if _, err := s.GetMeta(ctx, "brand_badge"); errors.Is(err, sql.ErrNoRows) {
		out.brandBadgeUnset = true
	}
	out.FaviconType = load("panel_favicon_type")
	out.FaviconVersion = load("panel_favicon_version")
	if raw := load("panel_favicon_size"); raw != "" {
		out.FaviconSize, _ = strconv.Atoi(raw)
	}
	out.FaviconCustom = out.FaviconVersion != "" && out.FaviconType != ""
	out.DefaultCNAME = load("default_cname")
	if strings.TrimSpace(out.DefaultCNAME) == "" {
		out.DefaultCNAME = DefaultCNAMEAccess
	}
	out.DefaultHostRewrite = strings.TrimSpace(load("default_host_rewrite"))
	out.ShieldPage = load("shield_page")
	out.ShieldKey = load("shield_key")
	out.ForceHTTPS301 = load("force_https_default_301") != "0"
	// 管理员全局默认 CA 已移除：CA 凭据（含续签阈值/私钥算法）按用户保存在
	// billing_user_acme，不再往 sys_meta 写 acme_* 全局默认值。
	return out, nil
}

// defaultAdminPath 是控制台默认路径前缀。
const defaultAdminPath = "/admin"

// DefaultCNAMEAccess 是 CNAME 接入地址的默认值（站点把解析 CNAME 指到这里），
// 在「DNS 容灾」页设置，存放在 sys_meta.default_cname。
const DefaultCNAMEAccess = "cname.example.com"

// LegacyDefaultCNAME 是旧版初始化写入的默认值，升级时原位替换为新默认值。
const LegacyDefaultCNAME = "cname.xiaolan-cdn.com"

// 品牌字样的默认值。管理员可在「系统设置 → 品牌与外观」中修改。
const (
	defaultBrandText  = "Xiaolan-CDN"
	defaultBrandBadge = "V0.2.1"
)

// sanitizeBrand 清理品牌字样：去除控制字符、折叠空白并按字符数截断。
func sanitizeBrand(raw string, maxRunes int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			if !prevSpace {
				b.WriteRune(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if maxRunes > 0 && len(runes) > maxRunes {
		out = strings.TrimSpace(string(runes[:maxRunes]))
	}
	return out
}

// BrandTextOrDefault 返回生效的左上角品牌文字；留空时始终回落默认值，
// 避免管理员误清空后左上角变成空白。
func (m MasterSettings) BrandTextOrDefault() string {
	if t := strings.TrimSpace(m.BrandText); t != "" {
		return t
	}
	return defaultBrandText
}

// BrandBadgeOrDefault 返回生效的左上角徽标文字。
// 从未配置时用默认 MASTER；管理员显式留空表示不显示徽标。
func (m MasterSettings) BrandBadgeOrDefault() string {
	if m.brandBadgeUnset && m.BrandBadge == "" {
		return defaultBrandBadge
	}
	return strings.TrimSpace(m.BrandBadge)
}

// normalizeAdminPath 规范化面板路径：必须以 / 开头、不以 / 结尾，禁止空与根路径。
func normalizeAdminPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return defaultAdminPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	// 只允许字母、数字、下划线、中划线，避免与 API 路由冲突或注入。
	for _, r := range p[1:] {
		if !(r == '-' || r == '_' || r == '/' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return defaultAdminPath
		}
	}
	return p
}
