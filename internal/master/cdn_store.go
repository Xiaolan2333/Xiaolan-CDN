package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func jsonMap(raw sql.NullString) map[string]string {
	out := map[string]string{}
	if raw.Valid && raw.String != "" {
		_ = json.Unmarshal([]byte(raw.String), &out)
	}
	return out
}

// normalizeSettings 补齐未写入数据库的默认值（存量行与新列默认值对齐）。
func normalizeSettings(st *model.DomainSettings) {
	if st.CacheKeyQuery == "" {
		st.CacheKeyQuery = "all"
	}
	if st.CacheKeyCase == "" {
		st.CacheKeyCase = "sensitive"
	}
	if st.StaleWindowSec <= 0 {
		st.StaleWindowSec = 86400
	}
	if st.FiveSecondTTLSec <= 0 {
		st.FiveSecondTTLSec = 600
	}
	if st.GuardMaxHops <= 0 {
		st.GuardMaxHops = 5
	}
	if st.ForceHTTPSStatus != 302 {
		st.ForceHTTPSStatus = 301
	}
	// HSTS 以天为单位保存，秒字段由天数换算，保持两者一致。
	if st.HSTSMaxAgeDays <= 0 {
		if st.HSTSMaxAge > 0 {
			st.HSTSMaxAgeDays = st.HSTSMaxAge / 86400
		}
		if st.HSTSMaxAgeDays <= 0 {
			st.HSTSMaxAgeDays = 365
		}
	}
	st.HSTSMaxAge = st.HSTSMaxAgeDays * 86400
	if st.TLSVersions == "" {
		st.TLSVersions = "1.2,1.3"
	}
	if st.OriginParams == "" {
		st.OriginParams = "all"
	}
}

func scanSettings(s scanner) (model.DomainSettings, error) {
	var st model.DomainSettings
	var errPage, respHdr, reqHdr, shieldPage sql.NullString
	err := s.Scan(&st.BrowserTTL, &st.StatusTTL, &st.CacheKeyQuery, &st.CacheKeyCase,
		&st.CachePrefetchSec, &st.Passthrough, &st.StaleEnabled, &st.StaleWindowSec,
		&st.FiveSecondShield, &st.FiveSecondTTLSec, &shieldPage,
		&st.GuardRedirect, &st.GuardMaxHops, &st.ForceHTTPS, &st.ForceHTTPSStatus,
		&st.HSTS, &st.HSTSMaxAgeDays, &st.HSTSMaxAge, &st.TLSVersions,
		&st.Gzip, &st.HostRewrite, &st.FollowRedirect, &st.OriginParams,
		&errPage, &respHdr, &reqHdr, &st.AccessLog,
		&st.Paused, &st.TrafficLimitBytes, &st.HTTP2, &st.HTTP3, &st.HTTP2Origin,
		&st.OriginInsecure, &st.OCSPStapling, &st.L2Enabled, &st.L2NodeID)
	st.CustomErrorPage = errPage.String
	st.ShieldPage = shieldPage.String
	st.ResponseHeaders = jsonMap(respHdr)
	st.RequestHeaders = jsonMap(reqHdr)
	normalizeSettings(&st)
	return st, err
}

const settingsColumns = `browser_ttl, status_ttl, cache_key_query, cache_key_case,
	cache_prefetch_sec, passthrough, stale_enabled, stale_window_sec, five_second_shield, five_second_ttl_sec,
	shield_page, guard_redirect, guard_max_hops, force_https, force_https_status,
	hsts, hsts_max_age_days, hsts_max_age, tls_versions, gzip, host_rewrite,
	follow_redirect, origin_params, custom_error_page, response_headers,
	request_headers, access_log, paused, traffic_limit_bytes,
	http2, http3, http2_origin, origin_insecure, ocsp_stapling, l2_enabled, l2_node_id`

// settingsInsertPlaceholders 返回 domain_id + settingsColumns 对应的占位符串。
// 用运行时生成避免列增减时数与占位符不一致。
func settingsInsertPlaceholders() string {
	n := strings.Count(settingsColumns, ",") + 2 // 逗号数 + 最后一列 + domain_id
	return "(" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + ")"
}

func (s *Store) loadEdgeConfig(ctx context.Context, byID map[int64]*model.DomainConfig) error {
	settingRows, err := s.db.QueryContext(ctx, "SELECT domain_id, "+settingsColumns+" FROM cdn_settings")
	if err != nil {
		return err
	}
	defer settingRows.Close()
	for settingRows.Next() {
		var domainID int64
		var st model.DomainSettings
		var errPage, respHdr, reqHdr, shieldPage sql.NullString
		if err := settingRows.Scan(&domainID, &st.BrowserTTL, &st.StatusTTL, &st.CacheKeyQuery,
			&st.CacheKeyCase, &st.CachePrefetchSec, &st.Passthrough, &st.StaleEnabled, &st.StaleWindowSec,
			&st.FiveSecondShield, &st.FiveSecondTTLSec, &shieldPage,
			&st.GuardRedirect, &st.GuardMaxHops, &st.ForceHTTPS, &st.ForceHTTPSStatus,
			&st.HSTS, &st.HSTSMaxAgeDays, &st.HSTSMaxAge, &st.TLSVersions, &st.Gzip,
			&st.HostRewrite, &st.FollowRedirect, &st.OriginParams,
			&errPage, &respHdr, &reqHdr, &st.AccessLog,
			&st.Paused, &st.TrafficLimitBytes, &st.HTTP2, &st.HTTP3, &st.HTTP2Origin,
			&st.OriginInsecure, &st.OCSPStapling, &st.L2Enabled, &st.L2NodeID); err != nil {
			return err
		}
		st.CustomErrorPage = errPage.String
		st.ShieldPage = shieldPage.String
		st.ResponseHeaders = jsonMap(respHdr)
		st.RequestHeaders = jsonMap(reqHdr)
		normalizeSettings(&st)
		if d, ok := byID[domainID]; ok {
			d.Settings = st
			d.Paused = st.Paused
		}
	}
	if err := settingRows.Err(); err != nil {
		return err
	}

	trafficRows, err := s.db.QueryContext(ctx, `SELECT domain_id, COALESCE(SUM(bytes),0)
		FROM stats_domain_traffic WHERE ts >= DATE_SUB(CURDATE(), INTERVAL 30 DAY) GROUP BY domain_id`)
	if err != nil {
		return err
	}
	defer trafficRows.Close()
	for trafficRows.Next() {
		var domainID int64
		var used int64
		if err := trafficRows.Scan(&domainID, &used); err != nil {
			return err
		}
		if d, ok := byID[domainID]; ok {
			d.TrafficUsed = used
		}
	}
	if err := trafficRows.Err(); err != nil {
		return err
	}

	certRows, err := s.db.QueryContext(ctx, `SELECT domain_id, cert_pem, key_pem FROM cdn_certificates`)
	if err != nil {
		return err
	}
	defer certRows.Close()
	for certRows.Next() {
		var domainID int64
		var certPEM, keyPEM string
		if err := certRows.Scan(&domainID, &certPEM, &keyPEM); err != nil {
			return err
		}
		if d, ok := byID[domainID]; ok {
			d.CertPEM, d.KeyPEM = certPEM, keyPEM
		}
	}
	if err := certRows.Err(); err != nil {
		return err
	}

	ruleRows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, name, category, priority, conditions, actions, enabled
		FROM cdn_rules WHERE enabled=1 ORDER BY domain_id, priority DESC, id ASC`)
	if err != nil {
		return err
	}
	defer ruleRows.Close()
	for ruleRows.Next() {
		var r model.CdnRule
		var condRaw, actRaw string
		if err := ruleRows.Scan(&r.ID, &r.DomainID, &r.Name, &r.Category, &r.Priority,
			&condRaw, &actRaw, &r.Enabled); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(condRaw), &r.Conditions); err != nil {
			continue
		}
		if err := json.Unmarshal([]byte(actRaw), &r.Actions); err != nil {
			continue
		}
		if d, ok := byID[r.DomainID]; ok {
			d.CdnRules = append(d.CdnRules, r)
		}
	}
	if err := ruleRows.Err(); err != nil {
		return err
	}

	routeRows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, path_pattern, origin, host_rewrite,
		path_rewrite, priority, enabled FROM cdn_origin_routes WHERE enabled=1
		ORDER BY domain_id, priority DESC, id ASC`)
	if err != nil {
		return err
	}
	defer routeRows.Close()
	for routeRows.Next() {
		var r model.OriginRoute
		if err := routeRows.Scan(&r.ID, &r.DomainID, &r.PathPattern, &r.Origin,
			&r.HostRewrite, &r.PathRewrite, &r.Priority, &r.Enabled); err != nil {
			return err
		}
		if d, ok := byID[r.DomainID]; ok {
			d.OriginRoutes = append(d.OriginRoutes, r)
		}
	}
	if err := routeRows.Err(); err != nil {
		return err
	}

	redirectRows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, match_type, match_value,
		target_url, status_code, keep_query, enabled FROM cdn_redirect_rules WHERE enabled=1
		ORDER BY domain_id, id ASC`)
	if err != nil {
		return err
	}
	defer redirectRows.Close()
	for redirectRows.Next() {
		var r model.RedirectRule
		if err := redirectRows.Scan(&r.ID, &r.DomainID, &r.MatchType, &r.MatchValue,
			&r.TargetURL, &r.StatusCode, &r.KeepQuery, &r.Enabled); err != nil {
			return err
		}
		if d, ok := byID[r.DomainID]; ok {
			d.RedirectRules = append(d.RedirectRules, r)
		}
	}
	return redirectRows.Err()
}

// GetSettings 返回域名设置，未配置时返回默认值。
func (s *Store) GetSettings(ctx context.Context, domainID int64) (model.DomainSettings, error) {
	st, err := scanSettings(s.db.QueryRowContext(ctx, "SELECT "+settingsColumns+" FROM cdn_settings WHERE domain_id=?", domainID))
	if err == sql.ErrNoRows {
		return model.DefaultDomainSettings(), nil
	}
	return st, err
}

// settingsUpsertQuery 返回保存域名设置的 INSERT ... ON DUPLICATE KEY UPDATE 语句。
// 占位符按列数运行时生成，增删列时不需要手动修改。
func settingsUpsertQuery() string {
	return `INSERT INTO cdn_settings (domain_id, ` + settingsColumns + `)
		VALUES ` + settingsInsertPlaceholders() + `
		ON DUPLICATE KEY UPDATE
		browser_ttl=VALUES(browser_ttl), status_ttl=VALUES(status_ttl),
		cache_key_query=VALUES(cache_key_query), cache_key_case=VALUES(cache_key_case),
		cache_prefetch_sec=VALUES(cache_prefetch_sec), passthrough=VALUES(passthrough),
		stale_enabled=VALUES(stale_enabled), stale_window_sec=VALUES(stale_window_sec),
		five_second_shield=VALUES(five_second_shield), five_second_ttl_sec=VALUES(five_second_ttl_sec),
		shield_page=VALUES(shield_page),
		guard_redirect=VALUES(guard_redirect), guard_max_hops=VALUES(guard_max_hops),
		force_https=VALUES(force_https), force_https_status=VALUES(force_https_status),
		hsts=VALUES(hsts), hsts_max_age_days=VALUES(hsts_max_age_days),
		hsts_max_age=VALUES(hsts_max_age), tls_versions=VALUES(tls_versions),
		gzip=VALUES(gzip), host_rewrite=VALUES(host_rewrite), follow_redirect=VALUES(follow_redirect),
		origin_params=VALUES(origin_params),
		custom_error_page=VALUES(custom_error_page), response_headers=VALUES(response_headers),
		request_headers=VALUES(request_headers), access_log=VALUES(access_log),
		paused=VALUES(paused), traffic_limit_bytes=VALUES(traffic_limit_bytes),
		http2=VALUES(http2), http3=VALUES(http3), http2_origin=VALUES(http2_origin),
		origin_insecure=VALUES(origin_insecure),
		ocsp_stapling=VALUES(ocsp_stapling),
		l2_enabled=VALUES(l2_enabled), l2_node_id=VALUES(l2_node_id)`
}

// settingsArgs 返回与 settingsColumns 顺序完全一致的参数列表。
func settingsArgs(domainID int64, st model.DomainSettings, respRaw, reqRaw []byte) []any {
	return []any{
		domainID, st.BrowserTTL, st.StatusTTL, st.CacheKeyQuery, st.CacheKeyCase,
		st.CachePrefetchSec, st.Passthrough, st.StaleEnabled, st.StaleWindowSec,
		st.FiveSecondShield, st.FiveSecondTTLSec, nullString(st.ShieldPage),
		st.GuardRedirect, st.GuardMaxHops, st.ForceHTTPS, st.ForceHTTPSStatus,
		st.HSTS, st.HSTSMaxAgeDays, st.HSTSMaxAge, st.TLSVersions, st.Gzip,
		st.HostRewrite, st.FollowRedirect, st.OriginParams,
		nullString(st.CustomErrorPage), string(respRaw), string(reqRaw), st.AccessLog,
		st.Paused, st.TrafficLimitBytes, st.HTTP2, st.HTTP3, st.HTTP2Origin,
		st.OriginInsecure, st.OCSPStapling, st.L2Enabled, st.L2NodeID,
	}
}

// SaveSettings 保存域名设置并递增配置版本。
func (s *Store) SaveSettings(ctx context.Context, domainID int64, st model.DomainSettings) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	respRaw, _ := json.Marshal(st.ResponseHeaders)
	reqRaw, _ := json.Marshal(st.RequestHeaders)
	normalizeSettings(&st)
	if _, err := tx.ExecContext(ctx, settingsUpsertQuery(), settingsArgs(domainID, st, respRaw, reqRaw)...); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ListCdnRules 返回CDN 规则，category 为空时返回全部。
func (s *Store) ListCdnRules(ctx context.Context, domainID int64, category string) ([]model.CdnRule, error) {
	query := `SELECT id, domain_id, name, category, priority, conditions, actions, enabled FROM cdn_rules`
	var rows *sql.Rows
	var err error
	switch {
	case domainID > 0 && category != "":
		rows, err = s.db.QueryContext(ctx, query+" WHERE domain_id=? AND category=? ORDER BY priority DESC, id ASC", domainID, category)
	case domainID > 0:
		rows, err = s.db.QueryContext(ctx, query+" WHERE domain_id=? ORDER BY priority DESC, id ASC", domainID)
	case category != "":
		rows, err = s.db.QueryContext(ctx, query+" WHERE category=? ORDER BY domain_id, priority DESC, id ASC", category)
	default:
		rows, err = s.db.QueryContext(ctx, query+" ORDER BY domain_id, priority DESC, id ASC")
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CdnRule
	for rows.Next() {
		var r model.CdnRule
		var condRaw, actRaw string
		if err := rows.Scan(&r.ID, &r.DomainID, &r.Name, &r.Category, &r.Priority, &condRaw, &actRaw, &r.Enabled); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(condRaw), &r.Conditions)
		_ = json.Unmarshal([]byte(actRaw), &r.Actions)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateCdnRule 新建CDN 规则并递增配置版本。
func (s *Store) CreateCdnRule(ctx context.Context, r *model.CdnRule) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	condRaw, _ := json.Marshal(r.Conditions)
	actRaw, _ := json.Marshal(r.Actions)
	res, err := tx.ExecContext(ctx, `INSERT INTO cdn_rules (domain_id, name, category, priority, conditions, actions, enabled)
		VALUES (?,?,?,?,?,?,?)`, r.DomainID, r.Name, r.Category, r.Priority, string(condRaw), string(actRaw), r.Enabled)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteCdnRule 删除CDN 规则并递增配置版本。
func (s *Store) DeleteCdnRule(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM cdn_rules WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertLogs 批量写入访问日志（单条多值 INSERT，减少往返）。
func (s *Store) InsertLogs(ctx context.Context, entries []model.AccessLogEntry) error {
	if len(entries) == 0 {
		return nil
	}
	const cols = `(node_id, domain, ts, scheme, protocol, ip, method, url, path, status, cache, bytes, ua, referer, action)`
	const chunk = 200
	for start := 0; start < len(entries); start += chunk {
		end := start + chunk
		if end > len(entries) {
			end = len(entries)
		}
		batch := entries[start:end]
		var b strings.Builder
		b.WriteString("INSERT INTO cdn_access_logs " + cols + " VALUES ")
		args := make([]any, 0, len(batch)*15)
		for i, e := range batch {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
			// 时间由节点上报；节点时钟异常时退回主控当前时间。
			ts := e.Timestamp
			if ts.IsZero() {
				ts = time.Now()
			}
			args = append(args, e.NodeID, e.Domain, ts.UTC(),
				truncate(e.Scheme, 8), truncate(e.Protocol, 16), e.IP,
				truncate(e.Method, 8), truncate(e.URL, 2048), truncate(e.Path, 512),
				e.Status, e.Cache, e.Bytes, truncate(e.UA, 500), truncate(e.Referer, 500), e.Action)
		}
		if _, err := s.db.ExecContext(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// 按字节截断可能把多字节 UTF-8 字符切成半个，写入 utf8mb4 列时
	// MySQL 会报 "Incorrect string value"，导致整批日志插入失败。
	// 这里回退到最近的 rune 边界，保证内容合法。
	cut := n
	for cut > 0 && cut < len(s) && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// LogQuery 描述一次访问日志查询的过滤条件与分页参数。
type LogQuery struct {
	Domain  string   // 站点域名，空表示全部
	Search  string   // 关键字，空表示不过滤
	Allowed []string // 非管理员可见的域名白名单，nil 表示不限制
	Page    int      // 页码，从 1 开始
	Size    int      // 每页条数
}

// LogPageSizes 是允许的每页条数；与前端下拉框保持一致。
var LogPageSizes = []int{10, 25, 50, 100}

// NormalizeLogPage 把页码与每页条数收敛到允许范围：
// 非法页码回落到第 1 页，非法条数回落到 25。
func NormalizeLogPage(page, size int) (int, int) {
	if page < 1 {
		page = 1
	}
	ok := false
	for _, s := range LogPageSizes {
		if s == size {
			ok = true
			break
		}
	}
	if !ok {
		size = 25
	}
	return page, size
}

// logFilter 拼接 domain / search / allowed 过滤条件，返回 WHERE 片段与参数。
func logFilter(q LogQuery) (string, []any) {
	where := " WHERE 1=1"
	args := make([]any, 0, 12)
	if q.Domain != "" {
		where += " AND l.domain=?"
		args = append(args, q.Domain)
	}
	if q.Allowed != nil {
		if len(q.Allowed) == 0 {
			// 没有任何可见站点：直接命中空集，避免拼接 IN () 语法错误。
			return where + " AND 1=0", args
		}
		where += " AND l.domain IN (" + strings.TrimSuffix(strings.Repeat("?,", len(q.Allowed)), ",") + ")"
		for _, d := range q.Allowed {
			args = append(args, d)
		}
	}
	if q.Search != "" {
		like := "%" + q.Search + "%"
		where += ` AND (l.domain LIKE ? OR l.ip LIKE ? OR l.path LIKE ? OR l.url LIKE ? OR l.method LIKE ? OR CAST(l.status AS CHAR) LIKE ? OR l.cache LIKE ? OR l.ua LIKE ? OR l.protocol LIKE ?)`
		args = append(args, like, like, like, like, like, like, like, like, like)
	}
	return where, args
}

// CountLogs 统计当前过滤条件下的日志条数，用于计算总页数。
func (s *Store) CountLogs(ctx context.Context, q LogQuery) (int64, error) {
	where, args := logFilter(q)
	var total int64
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM cdn_access_logs l"+where, args...).Scan(&total)
	return total, err
}

// ListLogs 分页查询访问日志，按时间倒序（id 倒序等价于写入顺序倒序）。
func (s *Store) ListLogs(ctx context.Context, q LogQuery) ([]model.AccessLogEntry, error) {
	page, size := NormalizeLogPage(q.Page, q.Size)
	where, args := logFilter(q)
	query := `SELECT COALESCE(NULLIF(n.display_name,''), n.name, l.node_id), l.domain, l.ip, l.method, l.path, l.status,
		l.cache, l.bytes, l.ua, l.referer, l.action, l.ts, l.scheme, l.protocol, l.url
		FROM cdn_access_logs l LEFT JOIN cdn_nodes n ON n.id=l.node_id` + where +
		" ORDER BY l.id DESC LIMIT ? OFFSET ?"
	args = append(args, size, (page-1)*size)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AccessLogEntry
	for rows.Next() {
		var e model.AccessLogEntry
		var ts time.Time
		if err := rows.Scan(&e.NodeID, &e.Domain, &e.IP, &e.Method, &e.Path, &e.Status,
			&e.Cache, &e.Bytes, &e.UA, &e.Referer, &e.Action, &ts,
			&e.Scheme, &e.Protocol, &e.URL); err != nil {
			return nil, err
		}
		e.Timestamp = ts
		out = append(out, e)
	}
	return out, rows.Err()
}

// LogRetentionDays 返回当前日志保留天数（默认 14）。
func (s *Store) LogRetentionDays(ctx context.Context) (int, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT meta_value FROM sys_meta WHERE meta_key='log_retention_days'").Scan(&raw)
	if err != nil {
		if err == sql.ErrNoRows {
			return 14, nil
		}
		return 14, err
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days <= 0 {
		return 14, nil
	}
	return days, nil
}

// LogRetentionOptions 是可选的日志保留天数（从 1 天起）。
var LogRetentionOptions = []int{1, 3, 7, 14, 30, 60, 90}

// ValidLogRetention 判断保留天数是否在允许范围内。
func ValidLogRetention(days int) bool {
	for _, d := range LogRetentionOptions {
		if d == days {
			return true
		}
	}
	return false
}

// SetLogRetention 设置日志保留天数。
func (s *Store) SetLogRetention(ctx context.Context, days int) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sys_meta (meta_key, meta_value) VALUES ('log_retention_days', ?)
		ON DUPLICATE KEY UPDATE meta_value=VALUES(meta_value)`, strconv.Itoa(days))
	return err
}

// CleanupLogs 按配置的保留天数删除旧日志。
func (s *Store) CleanupLogs(ctx context.Context) error {
	days, err := s.LogRetentionDays(ctx)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM cdn_access_logs WHERE ts < DATE_SUB(NOW(3), INTERVAL ? DAY)", days)
	return err
}

// CleanupStats 删除过期的节点指标与域名流量记录。
// 节点指标供报表使用保留 90 天；域名流量按日汇总，保留 400 天以覆盖年度核对。
func (s *Store) CleanupStats(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM stats_node_requests WHERE ts < DATE_SUB(NOW(3), INTERVAL 90 DAY)"); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM stats_domain_traffic WHERE ts < DATE_SUB(CURDATE(), INTERVAL 400 DAY)")
	return err
}
