package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// ErrACMEActiveProviderMissing 表示用户保存过 CA 配置，但没有显式启用任何服务商。
// 签发前必须让用户选择并保存当前 CA，不能按字母序猜测。
var ErrACMEActiveProviderMissing = errors.New("已保存 CA 配置，但未选择当前启用的 CA 服务商")

// ACMEConfig 是某个用户、某个 CA 服务商的独立配置。
type ACMEConfig struct {
	Provider   string `json:"provider"`
	Email      string `json:"email"`
	EABKID     string `json:"eab_kid"`
	EABHMAC    string `json:"eab_hmac"`
	AccountKey string `json:"account_key"`
	// RenewDays 是 ACME 证书的续签阈值（天）：证书剩余有效期小于该值时发起续签。
	// 0 或负数表示使用默认值 60。
	RenewDays int `json:"renew_days"`
	// KeyType 是 ACME 签发证书的私钥算法，可选 ECC256 / ECC384 / RSA2048 / RSA4096。
	// 留空或未知值回落 ECC256。
	KeyType string `json:"key_type"`
}

// 续签阈值：证书剩余有效期小于该天数时自动续签。
const (
	defaultACMERenewDays = 60
	// maxACMERenewDays 限制上限，避免配置成远超证书寿命（90 天）的值导致每次检查都重复签发。
	maxACMERenewDays = 365
)

// ACME 证书私钥算法。默认 ECC256。
const (
	CertKeyECC256  = "ECC256"
	CertKeyECC384  = "ECC384"
	CertKeyRSA2048 = "RSA2048"
	CertKeyRSA4096 = "RSA4096"
)

// CertKeyTypes 是允许的私钥算法列表（顺序用于前端下拉框）。
var CertKeyTypes = []string{CertKeyECC256, CertKeyECC384, CertKeyRSA2048, CertKeyRSA4096}

// NormalizeCertKeyType 归一化私钥算法：留空或未知值回落 ECC256。
func NormalizeCertKeyType(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case CertKeyECC256:
		return CertKeyECC256
	case CertKeyECC384:
		return CertKeyECC384
	case CertKeyRSA2048:
		return CertKeyRSA2048
	case CertKeyRSA4096:
		return CertKeyRSA4096
	default:
		return CertKeyECC256
	}
}

// NormalizeRenewDays 归一化续签天数：未设置（<=0）回落到默认 60，超上限截断。
func NormalizeRenewDays(days int) int {
	if days <= 0 {
		return defaultACMERenewDays
	}
	if days > maxACMERenewDays {
		return maxACMERenewDays
	}
	return days
}

// SaveUsage 把节点上报的域名用量写入每日统计。
func (s *Store) SaveUsage(ctx context.Context, usage map[int64]model.DomainUsage) error {
	if len(usage) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO stats_domain_traffic (domain_id, ts, bytes, requests)
		VALUES (?, CURDATE(), ?, ?)
		ON DUPLICATE KEY UPDATE bytes=bytes+VALUES(bytes), requests=requests+VALUES(requests)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for domainID, u := range usage {
		if _, err := stmt.ExecContext(ctx, domainID, u.Bytes, u.Requests); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListCertificates 返回全部证书。
func (s *Store) ListCertificates(ctx context.Context) ([]model.CertInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.domain_id, c.domain_name, c.issuer, c.expires_at, c.cert_pem
		FROM cdn_certificates c ORDER BY c.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CertInfo
	for rows.Next() {
		var c model.CertInfo
		var certPEM string
		if err := rows.Scan(&c.ID, &c.DomainID, &c.Domain, &c.Issuer, &c.ExpiresAt, &certPEM); err != nil {
			return nil, err
		}
		c.Source = "acme"
		if c.Issuer == model.CertIssuerCustom {
			c.Source = "custom"
		}
		c.OCSPURL = ocspURLOf(certPEM)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCertificateInfo 返回证书列表条目与完整的 PEM（含私钥）。
// 调用方负责域名归属校验；私钥只在管理员请求详情时才回传前端。
func (s *Store) GetCertificateInfo(ctx context.Context, domainID int64) (model.CertInfo, string, string, error) {
	var c model.CertInfo
	var certPEM, keyPEM string
	err := s.db.QueryRowContext(ctx, `SELECT id, domain_id, domain_name, issuer, expires_at, cert_pem, key_pem
		FROM cdn_certificates WHERE domain_id=?`, domainID).
		Scan(&c.ID, &c.DomainID, &c.Domain, &c.Issuer, &c.ExpiresAt, &certPEM, &keyPEM)
	if err != nil {
		return c, "", "", err
	}
	c.Source = "acme"
	if c.Issuer == model.CertIssuerCustom {
		c.Source = "custom"
	}
	c.OCSPURL = ocspURLOf(certPEM)
	return c, certPEM, keyPEM, nil
}

// ListTraffic 返回各域名最近 30 天的流量与上限。
// 时间窗口必须与 TrafficByDomain（/gate 判定用）保持一致，
// 否则页面显示累计超过上限、而 gate 已按 30 天窗口放行，二者结论相反。
func (s *Store) ListTraffic(ctx context.Context) ([]model.TrafficInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.name,
		COALESCE(SUM(t.bytes),0), COALESCE(SUM(t.requests),0),
		COALESCE(MAX(s.traffic_limit_bytes),0)
		FROM cdn_domains d
		LEFT JOIN stats_domain_traffic t ON t.domain_id=d.id
			AND t.ts >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)
		LEFT JOIN cdn_settings s ON s.domain_id=d.id
		GROUP BY d.id, d.name ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.TrafficInfo
	for rows.Next() {
		var it model.TrafficInfo
		if err := rows.Scan(&it.DomainID, &it.Domain, &it.Bytes, &it.Requests, &it.Limit); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// TrafficByDomain 返回单个域名最近 30 天的流量。
func (s *Store) TrafficByDomain(ctx context.Context, domainID int64) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes),0) FROM stats_domain_traffic
		WHERE domain_id=? AND ts >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)`, domainID).Scan(&total)
	return total, err
}

// TrafficTotal 返回全部域名在最近 30 天的流量。
func (s *Store) TrafficTotal(ctx context.Context) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(bytes),0) FROM stats_domain_traffic
		WHERE ts >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)`).Scan(&total)
	return total, err
}

// AttemptPrefetch 增加预热任务尝试次数。
func (s *Store) AttemptPrefetch(ctx context.Context, id int64, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cdn_prefetch_tasks SET attempts=attempts+1, error=? WHERE id=?`, errMsg, id)
	return err
}

// FinishPrefetch 标记预热任务完成或失败。
func (s *Store) FinishPrefetch(ctx context.Context, id int64, success bool, errMsg string) error {
	status := "done"
	if !success {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE cdn_prefetch_tasks SET status=?, error=?, finished_at=NOW(3) WHERE id=?`, status, errMsg, id)
	return err
}

// ListPrefetch 返回最近的预热任务。
func (s *Store) ListPrefetch(ctx context.Context, limit int) ([]model.PurgeTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT p.id, d.name, p.paths, p.status, p.attempts,
		COALESCE(p.error,''), p.created_at, p.finished_at
		FROM cdn_prefetch_tasks p JOIN cdn_domains d ON d.id=p.domain_id ORDER BY p.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PurgeTask
	for rows.Next() {
		var t model.PurgeTask
		var fin sql.NullTime
		if err := rows.Scan(&t.ID, &t.Domain, &t.Path, &t.Status, &t.Attempts, &t.Error, &t.CreatedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			t.FinishedAt = &fin.Time
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SaveChallenge 保存 ACME HTTP-01 校验值。
//
// 过期时间用数据库自身的 NOW(3) 计算（读取端 PendingChallenges/GetChallenge
// 也用 NOW(3) 比较）。之前用 Go 本地时间写入、用 MySQL 时间读取，两边机器
// 时区不一致时挑战一写入就被判定过期，永远进不了配置快照，节点上永远 404。
func (s *Store) SaveChallenge(ctx context.Context, token, response string, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cdn_challenges (token, response, expires_at)
		VALUES (?,?,DATE_ADD(NOW(3), INTERVAL ? SECOND))
		ON DUPLICATE KEY UPDATE response=VALUES(response), expires_at=VALUES(expires_at)`,
		token, response, int(ttl.Seconds()))
	return err
}

// SaveChallengeAndBumpConfigVersion 在同一事务中保存挑战并递增配置版本。
// 若两者分离，SaveChallenge 成功而版本递增失败时节点永远收不到挑战，
// CA 校验会得到 404。
func (s *Store) SaveChallengeAndBumpConfigVersion(ctx context.Context, token, response string, ttl time.Duration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO cdn_challenges (token, response, expires_at)
		VALUES (?,?,DATE_ADD(NOW(3), INTERVAL ? SECOND))
		ON DUPLICATE KEY UPDATE response=VALUES(response), expires_at=VALUES(expires_at)`,
		token, response, int(ttl.Seconds())); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// PendingChallenges 返回仍在有效期内的 ACME 挑战应答，供配置快照下发到节点。
//
// ttl_seconds 是按数据库自身时钟算出的剩余秒数（相对时长）：节点收到后
// 用自己的时钟本地起算截止时间，跨机器的绝对时间依赖不再参与有效期判定。
// 查询/扫描失败返回错误而不是静默吞掉——否则挑战会无声地从快照里消失，
// 节点上永远 404 而排查方向完全落空（历史 bug 之一）。
func (s *Store) PendingChallenges(ctx context.Context) ([]model.ACMEChallenge, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT token, response, expires_at, TIMESTAMPDIFF(SECOND, NOW(3), expires_at)
		 FROM cdn_challenges WHERE expires_at > NOW(3)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.ACMEChallenge, 0, 4)
	for rows.Next() {
		var c model.ACMEChallenge
		var ttl int64
		if err := rows.Scan(&c.Token, &c.Response, &c.ExpiresAt, &ttl); err != nil {
			return out, err
		}
		if ttl < 0 {
			continue
		}
		c.TTLSeconds = int(ttl)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CleanupExpiredChallenges 清理过期的 ACME 挑战记录。
func (s *Store) CleanupExpiredChallenges(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM cdn_challenges WHERE expires_at < NOW(3)")
	return err
}

// GetChallenge 读取未过期的校验值。
func (s *Store) GetChallenge(ctx context.Context, token string) (string, error) {
	var response string
	err := s.db.QueryRowContext(ctx, `SELECT response FROM cdn_challenges WHERE token=? AND expires_at > NOW(3)`, token).Scan(&response)
	return response, err
}

// SaveCertificate 保存签发的证书。issued_at 每次签发都刷新，供续签冷却判断。
func (s *Store) SaveCertificate(ctx context.Context, domainID int64, name, certPEM, keyPEM, issuer string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cdn_certificates (domain_id, domain_name, cert_pem, key_pem, issuer, expires_at, issued_at)
		VALUES (?,?,?,?,?,?,NOW(3)) ON DUPLICATE KEY UPDATE
		domain_name=VALUES(domain_name), cert_pem=VALUES(cert_pem), key_pem=VALUES(key_pem),
		issuer=VALUES(issuer), expires_at=VALUES(expires_at), issued_at=NOW(3)`,
		domainID, name, certPEM, keyPEM, issuer, expires)
	return err
}

// GetCertificate 读取域名证书。
func (s *Store) GetCertificate(ctx context.Context, domainID int64) (string, string, error) {
	var certPEM, keyPEM string
	err := s.db.QueryRowContext(ctx, "SELECT cert_pem, key_pem FROM cdn_certificates WHERE domain_id=?", domainID).Scan(&certPEM, &keyPEM)
	return certPEM, keyPEM, err
}

// DeleteCertificate 删除域名的当前证书。
func (s *Store) DeleteCertificate(ctx context.Context, domainID int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM cdn_certificates WHERE domain_id=?", domainID)
	return err
}

// ExpiringCertificate 是待续期证书及其所属用户的续签阈值。
type ExpiringCertificate struct {
	Domain    model.Domain
	RenewDays int
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// ExpiringCertificates 返回需要续签的 ACME 证书。
//
// 判定规则：证书剩余有效期小于该域名所属用户的「续签时间」（默认 60 天）时续签。
// 域名所属用户没有 CA 配置时直接跳过：没有 CA 凭据就无法重新签发，
// 反复提交只会制造一堆失败任务。另外加了冷却：签发后 24 小时内不重复续签，
// 避免阈值大于证书寿命（例如 90 天证书配 365 天阈值）导致每次检查都重新签发、
// 快速耗尽 CA 配额。
func (s *Store) ExpiringCertificates(ctx context.Context) ([]ExpiringCertificate, error) {
	// INNER JOIN 当前启用的用户 CA 配置：没有 CA 配置的用户不参与自动续签。
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.owner_id, d.name, d.origin, d.default_ttl, d.enabled, d.created_at, d.updated_at,
			c.expires_at, c.issued_at, a.renew_days
		FROM cdn_certificates c
		JOIN cdn_domains d ON d.id=c.domain_id
		JOIN billing_user_acme_active act ON act.user_id=d.owner_id
		JOIN billing_user_acme a ON a.user_id=act.user_id AND a.provider=act.provider
		WHERE c.issuer<>?`, model.CertIssuerCustom)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	const cooldown = 24 * time.Hour
	now := time.Now()
	var out []ExpiringCertificate
	for rows.Next() {
		var item ExpiringCertificate
		var renewDays sql.NullInt64
		d, err := scanDomainWithTrailing(rows, &item.ExpiresAt, &item.IssuedAt, &renewDays)
		if err != nil {
			return nil, err
		}
		item.Domain = d
		item.RenewDays = NormalizeRenewDays(int(renewDays.Int64))
		// 冷却期内跳过，防止重复签发。
		if !item.IssuedAt.IsZero() && now.Sub(item.IssuedAt) < cooldown {
			continue
		}
		// 剩余有效期小于阈值才续签。
		if item.ExpiresAt.After(now.Add(time.Duration(item.RenewDays) * 24 * time.Hour)) {
			continue
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// scanDomainWithTrailing 读取域名基础列后，把额外列继续扫描到给定目标中。
func scanDomainWithTrailing(sc scanner, extra ...any) (model.Domain, error) {
	var d model.Domain
	dest := []any{&d.ID, &d.OwnerID, &d.Name, &d.Origin, &d.DefaultTTL, &d.Enabled, &d.CreatedAt, &d.UpdatedAt}
	dest = append(dest, extra...)
	if err := sc.Scan(dest...); err != nil {
		return d, err
	}
	return d, nil
}

// NormalizeCAProvider 把 CA 服务商名称归一化为固定存储键。
// 目前只支持三家；空值兼容旧数据按 Let's Encrypt 处理。
func NormalizeCAProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "zerossl":
		return "zerossl"
	case "google":
		return "google"
	default:
		return "letsencrypt"
	}
}

const acmeConfigColumns = `provider, email, eab_kid, eab_hmac, account_key, renew_days, key_type`

func scanACMEConfig(sc scanner) (ACMEConfig, error) {
	var cfg ACMEConfig
	var key sql.NullString
	var renewDays sql.NullInt64
	var keyType sql.NullString
	err := sc.Scan(&cfg.Provider, &cfg.Email, &cfg.EABKID, &cfg.EABHMAC, &key, &renewDays, &keyType)
	if err != nil {
		return cfg, err
	}
	cfg.Provider = NormalizeCAProvider(cfg.Provider)
	cfg.AccountKey = key.String
	cfg.RenewDays = NormalizeRenewDays(int(renewDays.Int64))
	cfg.KeyType = NormalizeCertKeyType(keyType.String)
	return cfg, nil
}

// GetACMEConfig 返回指定用户当前启用的 CA 配置。
//
// 每个用户的 CA 凭据按服务商分别存储；签发与续签只使用当前启用的服务商。
// 没有管理员全局默认 CA：每个用户（含管理员）签发前必须先保存
// 「我的 CA 凭据」。Provider 为空表示该用户尚未配置 CA。
func (s *Store) GetACMEConfig(ctx context.Context, userID int64) (ACMEConfig, error) {
	row := s.db.QueryRowContext(ctx, `SELECT a.provider, a.email, a.eab_kid, a.eab_hmac,
		a.account_key, a.renew_days, a.key_type
		FROM billing_user_acme a
		JOIN billing_user_acme_active act ON act.user_id=a.user_id AND act.provider=a.provider
		WHERE a.user_id=?`, userID)
	cfg, err := scanACMEConfig(row)
	if err == nil {
		return cfg, nil
	}
	if err != sql.ErrNoRows {
		return cfg, err
	}
	// 没有 active 记录时不要按 provider 字母序猜测：用户可能保存了多套配置，
	// 隐式选择会让实际签发服务商与面板显示不一致。没有配置才返回空配置。
	var marker int
	err = s.db.QueryRowContext(ctx, `SELECT 1 FROM billing_user_acme WHERE user_id=? LIMIT 1`, userID).Scan(&marker)
	if err == sql.ErrNoRows {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	return cfg, ErrACMEActiveProviderMissing
}

// GetACMEConfigForProvider 返回指定用户、指定 CA 服务商的独立配置。
func (s *Store) GetACMEConfigForProvider(ctx context.Context, userID int64, provider string) (ACMEConfig, error) {
	provider = NormalizeCAProvider(provider)
	row := s.db.QueryRowContext(ctx, `SELECT `+acmeConfigColumns+`
		FROM billing_user_acme WHERE user_id=? AND provider=?`, userID, provider)
	cfg, err := scanACMEConfig(row)
	if err == sql.ErrNoRows {
		return ACMEConfig{Provider: provider}, nil
	}
	return cfg, err
}

// ListACMEConfigs 返回用户的全部服务商配置，以及当前启用的服务商。
func (s *Store) ListACMEConfigs(ctx context.Context, userID int64) ([]ACMEConfig, string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+acmeConfigColumns+`
		FROM billing_user_acme WHERE user_id=? ORDER BY provider`, userID)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	configs := make([]ACMEConfig, 0, 3)
	for rows.Next() {
		cfg, err := scanACMEConfig(rows)
		if err != nil {
			return nil, "", err
		}
		configs = append(configs, cfg)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	var activeProvider string
	err = s.db.QueryRowContext(ctx, `SELECT provider FROM billing_user_acme_active WHERE user_id=?`, userID).Scan(&activeProvider)
	if err != nil && err != sql.ErrNoRows {
		return nil, "", err
	}
	activeProvider = NormalizeCAProvider(activeProvider)
	if err == sql.ErrNoRows || len(configs) == 0 {
		// 不隐式选择第一条配置；由用户显式保存要启用的服务商。
		activeProvider = ""
	}
	return configs, activeProvider, nil
}

// SaveACMEConfig 保存指定服务商的 CA 配置，并把该服务商设为当前启用项。
//
// 不同服务商使用独立行，保存 Google 的 EAB 不会覆盖已保存的 ZeroSSL 配置。
// userID == 0 是内置管理员账号（admin_token 登录）：其 CA 凭据只用于
// 未归属（owner_id=0）的站点；其它用户的站点永远只读各自用户的配置，
// 不存在全局默认回退。
func (s *Store) SaveACMEConfig(ctx context.Context, userID int64, cfg ACMEConfig) error {
	cfg.Provider = NormalizeCAProvider(cfg.Provider)
	cfg.RenewDays = NormalizeRenewDays(cfg.RenewDays)
	cfg.KeyType = NormalizeCertKeyType(cfg.KeyType)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO billing_user_acme
		(user_id, provider, email, eab_kid, eab_hmac, account_key, renew_days, key_type)
		VALUES (?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE
		email=VALUES(email), eab_kid=VALUES(eab_kid), eab_hmac=VALUES(eab_hmac),
		account_key=COALESCE(NULLIF(VALUES(account_key), ''), account_key),
		renew_days=VALUES(renew_days), key_type=VALUES(key_type)`,
		userID, cfg.Provider, cfg.Email, cfg.EABKID, cfg.EABHMAC, nullString(cfg.AccountKey),
		cfg.RenewDays, cfg.KeyType); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO billing_user_acme_active (user_id, provider)
		VALUES (?,?) ON DUPLICATE KEY UPDATE provider=VALUES(provider)`, userID, cfg.Provider); err != nil {
		return err
	}
	return tx.Commit()
}

// CreatePrefetch 创建预热任务。
func (s *Store) CreatePrefetch(ctx context.Context, domainID int64, paths []string) (int64, error) {
	raw, _ := json.Marshal(paths)
	res, err := s.db.ExecContext(ctx, `INSERT INTO cdn_prefetch_tasks (domain_id, paths, status) VALUES (?,?,'pending')`, domainID, string(raw))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// PendingPrefetch 返回待处理的预热任务。
func (s *Store) PendingPrefetch(ctx context.Context, maxAttempts int) ([]model.PurgeTask, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id, d.name, p.paths, p.status, p.attempts,
		COALESCE(p.error,''), p.created_at, p.finished_at
		FROM cdn_prefetch_tasks p JOIN cdn_domains d ON d.id=p.domain_id
		WHERE p.status='pending' AND p.attempts < ? ORDER BY p.id ASC LIMIT 20`, maxAttempts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PurgeTask
	for rows.Next() {
		var t model.PurgeTask
		var fin sql.NullTime
		if err := rows.Scan(&t.ID, &t.Domain, &t.Path, &t.Status, &t.Attempts, &t.Error, &t.CreatedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			t.FinishedAt = &fin.Time
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
