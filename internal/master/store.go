package master

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

//go:embed schema.sql
var schemaFS embed.FS

// Store 封装主控的所有 MySQL 操作。
type Store struct {
	db *sql.DB
}

// OpenStore 连接 MySQL 并自动建表。
func OpenStore(dsn string) (*Store, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(8)
	// 远端 MySQL 偶发 unexpected EOF：把连接寿命缩短到 10 分钟，
	// 让连接被主动轮换而不是长期闲置后被对端悄悄断开。
	db.SetConnMaxLifetime(10 * time.Minute)
	db.SetConnMaxIdleTime(3 * time.Minute)
	// 初始化（建表 + 迁移）可能因远端网络抖动而变慢，给足 90 秒并重试。
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// 远端 MySQL 常见瞬时握手失败，重试几次再放弃。
	var pingErr error
	for attempt := 1; attempt <= 5; attempt++ {
		if pingErr = db.PingContext(ctx); pingErr == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(time.Duration(attempt) * time.Second)
	}
	if pingErr != nil {
		db.Close()
		return nil, fmt.Errorf("连接 MySQL 失败: %w", pingErr)
	}
	s := &Store{db: db}
	// 迁移包含多条 ALTER/CREATE，远端抖动时重试整轮（操作均为幂等）。
	var migrateErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if migrateErr = s.migrate(ctx); migrateErr == nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
	}
	if migrateErr != nil {
		db.Close()
		return nil, migrateErr
	}
	return s, nil
}

// Close 关闭数据库连接。
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	raw, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		return err
	}
	for _, stmt := range strings.Split(string(raw), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		// 去掉注释行，避免整段注释随语句发送。
		lines := make([]string, 0, strings.Count(stmt, "\n")+1)
		for _, line := range strings.Split(stmt, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "--") {
				continue
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			continue
		}
		if _, err := s.db.ExecContext(ctx, strings.Join(lines, "\n")); err != nil {
			return fmt.Errorf("初始化表结构失败: %w", err)
		}
	}
	// CREATE TABLE IF NOT EXISTS 不会给已存在的表补列，这里做增量迁移。
	// 所有 ADD COLUMN 都不使用 AFTER：老库可能缺少 AFTER 引用的列，
	// 那会让整条 ALTER 失败，导致主控启动直接退出。
	alters := []struct{ table, column, ddl string }{
		{"cdn_cache_rules", "match_type", "ADD COLUMN match_type VARCHAR(16) NOT NULL DEFAULT ''"},
		{"cdn_settings", "stale_enabled", "ADD COLUMN stale_enabled TINYINT(1) NOT NULL DEFAULT 1"},
		{"cdn_settings", "stale_window_sec", "ADD COLUMN stale_window_sec INT NOT NULL DEFAULT 86400"},
		{"cdn_settings", "five_second_shield", "ADD COLUMN five_second_shield TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "five_second_ttl_sec", "ADD COLUMN five_second_ttl_sec INT NOT NULL DEFAULT 600"},
		{"cdn_settings", "shield_page", "ADD COLUMN shield_page TEXT"},
		{"cdn_settings", "guard_redirect", "ADD COLUMN guard_redirect TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "guard_max_hops", "ADD COLUMN guard_max_hops INT NOT NULL DEFAULT 5"},
		{"cdn_settings", "force_https_status", "ADD COLUMN force_https_status INT NOT NULL DEFAULT 301"},
		{"cdn_settings", "hsts_max_age_days", "ADD COLUMN hsts_max_age_days INT NOT NULL DEFAULT 365"},
		// 以下列在 schema 中已定义，但老库升级时需要补齐。漏补会让
		// scanSettings 的显式 SELECT 直接报 1054 Unknown column，
		// 导致全部域名设置读取失败、节点拉不到配置。
		{"cdn_settings", "browser_ttl", "ADD COLUMN browser_ttl INT NOT NULL DEFAULT 0"},
		{"cdn_settings", "status_ttl", "ADD COLUMN status_ttl INT NOT NULL DEFAULT 0"},
		{"cdn_settings", "cache_key_query", "ADD COLUMN cache_key_query VARCHAR(16) NOT NULL DEFAULT 'all'"},
		{"cdn_settings", "cache_key_case", "ADD COLUMN cache_key_case VARCHAR(16) NOT NULL DEFAULT 'sensitive'"},
		{"cdn_settings", "cache_prefetch_sec", "ADD COLUMN cache_prefetch_sec INT NOT NULL DEFAULT 0"},
		{"cdn_settings", "passthrough", "ADD COLUMN passthrough TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "force_https", "ADD COLUMN force_https TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "hsts", "ADD COLUMN hsts TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "hsts_max_age", "ADD COLUMN hsts_max_age INT NOT NULL DEFAULT 31536000"},
		{"cdn_settings", "tls_versions", "ADD COLUMN tls_versions VARCHAR(64) NOT NULL DEFAULT '1.2,1.3'"},
		{"cdn_settings", "gzip", "ADD COLUMN gzip TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "host_rewrite", "ADD COLUMN host_rewrite VARCHAR(255) NOT NULL DEFAULT ''"},
		{"cdn_settings", "follow_redirect", "ADD COLUMN follow_redirect TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "origin_params", "ADD COLUMN origin_params VARCHAR(16) NOT NULL DEFAULT 'all'"},
		{"cdn_settings", "custom_error_page", "ADD COLUMN custom_error_page TEXT"},
		{"cdn_settings", "response_headers", "ADD COLUMN response_headers TEXT"},
		{"cdn_settings", "request_headers", "ADD COLUMN request_headers TEXT"},
		{"cdn_settings", "access_log", "ADD COLUMN access_log TINYINT(1) NOT NULL DEFAULT 1"},
		{"cdn_settings", "paused", "ADD COLUMN paused TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "traffic_limit_bytes", "ADD COLUMN traffic_limit_bytes BIGINT NOT NULL DEFAULT 0"},
		{"cdn_settings", "http2", "ADD COLUMN http2 TINYINT(1) NOT NULL DEFAULT 1"},
		{"cdn_settings", "http3", "ADD COLUMN http3 TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "http2_origin", "ADD COLUMN http2_origin TINYINT(1) NOT NULL DEFAULT 1"},
		{"cdn_settings", "origin_insecure", "ADD COLUMN origin_insecure TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "ocsp_stapling", "ADD COLUMN ocsp_stapling TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "l2_enabled", "ADD COLUMN l2_enabled TINYINT(1) NOT NULL DEFAULT 0"},
		{"cdn_settings", "l2_node_id", "ADD COLUMN l2_node_id VARCHAR(64) NOT NULL DEFAULT ''"},
		{"cdn_origin_routes", "enabled", "ADD COLUMN enabled TINYINT(1) NOT NULL DEFAULT 1"},
		{"cdn_nodes", "max_object_bytes", "ADD COLUMN max_object_bytes BIGINT NOT NULL DEFAULT 0"},
		{"cdn_nodes", "max_total_bytes", "ADD COLUMN max_total_bytes BIGINT NOT NULL DEFAULT 0"},
		// 节点管理面拆分与 L2 节点后新增的列，老库同样需要补齐。
		{"cdn_nodes", "admin_address", "ADD COLUMN admin_address VARCHAR(255) NOT NULL DEFAULT ''"},
		{"cdn_nodes", "display_name", "ADD COLUMN display_name VARCHAR(128) NOT NULL DEFAULT ''"},
		{"cdn_nodes", "is_l2", "ADD COLUMN is_l2 TINYINT(1) NOT NULL DEFAULT 0"},
		// 用户系统上线后的域名归属列；缺少它所有归属查询都会失败。
		{"cdn_domains", "owner_id", "ADD COLUMN owner_id BIGINT UNSIGNED NOT NULL DEFAULT 0"},
		// 访问日志补齐协议与完整 URL（旧数据保持空串）。
		{"cdn_access_logs", "scheme", "ADD COLUMN scheme VARCHAR(8) NOT NULL DEFAULT ''"},
		{"cdn_access_logs", "protocol", "ADD COLUMN protocol VARCHAR(16) NOT NULL DEFAULT ''"},
		{"cdn_access_logs", "url", "ADD COLUMN url VARCHAR(2048) NOT NULL DEFAULT ''"},
		// ACME 续签阈值（天），默认 60；旧库补列后现有用户沿用该默认值。
		{"billing_user_acme", "renew_days", "ADD COLUMN renew_days INT NOT NULL DEFAULT 60"},
		// ACME 证书私钥算法，默认 RSA2048。
		{"billing_user_acme", "key_type", "ADD COLUMN key_type VARCHAR(16) NOT NULL DEFAULT 'RSA2048'"},
		// 证书签发时间，用于续签冷却（避免短有效期证书在阈值偏大时反复签发）。
		{"cdn_certificates", "issued_at", "ADD COLUMN issued_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"},
		// DNS 容灾：切换时会把 TTL 压到 60 秒，恢复时需要还原原始 TTL。
		{"dns_failover_configs", "original_ttl", "ADD COLUMN original_ttl INT NOT NULL DEFAULT 0"},
		// 金额字段统一迁移为 BIGINT 分，旧 DECIMAL(元) 列保留用于只读回滚。
		{"billing_plans", "price_cents", "ADD COLUMN price_cents BIGINT NOT NULL DEFAULT 0"},
		{"billing_balance_logs", "amount_cents", "ADD COLUMN amount_cents BIGINT NOT NULL DEFAULT 0"},
		{"billing_balance_logs", "balance_after_cents", "ADD COLUMN balance_after_cents BIGINT NOT NULL DEFAULT 0"},
		{"billing_orders", "amount_cents", "ADD COLUMN amount_cents BIGINT NOT NULL DEFAULT 0"},
		{"sys_users", "balance_cents", "ADD COLUMN balance_cents BIGINT NOT NULL DEFAULT 0"},
	}
	// 一次性取出当前库的所有列，避免对远端 MySQL 做几十次逐列往返
	// （每次往返约 1 秒时，逐列检查会让启动耗时逼近超时）。
	existing, err := s.existingColumns(ctx)
	if err != nil {
		return err
	}
	for _, a := range alters {
		if existing[a.table+"."+a.column] {
			continue
		}
		if _, err := s.db.ExecContext(ctx, "ALTER TABLE "+a.table+" "+a.ddl); err != nil {
			return fmt.Errorf("迁移 %s.%s 失败: %w", a.table, a.column, err)
		}
	}
	if err := s.migrateBillingMoneyCents(ctx, existing); err != nil {
		return err
	}
	// CA 凭据由「每用户一条」升级为「每用户 + 每服务商一条」。
	// 必须先换主键，否则 ZeroSSL / Google 的第二条配置无法保存。
	if err := s.ensureACMECompositePrimaryKey(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE billing_user_acme SET provider='letsencrypt' WHERE TRIM(provider)=''"); err != nil {
		return fmt.Errorf("迁移空 CA 服务商失败: %w", err)
	}
	// 老库每个用户只有一条 CA 配置，默认把它设为当前启用的服务商。
	if _, err := s.db.ExecContext(ctx, `INSERT IGNORE INTO billing_user_acme_active (user_id, provider)
		SELECT user_id, provider FROM billing_user_acme`); err != nil {
		return fmt.Errorf("迁移默认 CA 服务商失败: %w", err)
	}
	// 访问日志默认开启：把仍是旧默认(0)的站点一次性打开。
	// 用 sys_meta 标记保证只跑一次——之后用户在站点设置里关闭不会被再次打开。
	var accessLogFlag string
	err = s.db.QueryRowContext(ctx, `SELECT meta_value FROM sys_meta WHERE meta_key='access_log_default_on'`).Scan(&accessLogFlag)
	switch {
	case err == sql.ErrNoRows:
		if _, execErr := s.db.ExecContext(ctx, "UPDATE cdn_settings SET access_log=1 WHERE access_log=0"); execErr != nil {
			return fmt.Errorf("访问日志默认开启迁移失败: %w", execErr)
		}
		if _, execErr := s.db.ExecContext(ctx, `INSERT INTO sys_meta (meta_key, meta_value) VALUES ('access_log_default_on','1')
			ON DUPLICATE KEY UPDATE meta_value=VALUES(meta_value)`); execErr != nil {
			return fmt.Errorf("记录访问日志默认开启迁移标记失败: %w", execErr)
		}
	case err != nil:
		return err
	}
	// 默认 CNAME 接入地址统一为新的默认值：历史初始化写入的旧默认值
	// 原地替换，管理员自定义的值不受影响。
	var legacyCNAME string
	if err := s.db.QueryRowContext(ctx, `SELECT meta_value FROM sys_meta WHERE meta_key='default_cname'`).Scan(&legacyCNAME); err == nil {
		if legacyCNAME == LegacyDefaultCNAME {
			if _, execErr := s.db.ExecContext(ctx, `INSERT INTO sys_meta (meta_key, meta_value) VALUES ('default_cname', ?)
				ON DUPLICATE KEY UPDATE meta_value=VALUES(meta_value)`, DefaultCNAMEAccess); execErr != nil {
				return fmt.Errorf("更新默认 CNAME 接入地址失败: %w", execErr)
			}
		}
	}
	// sys_meta.meta_value 原本是 VARCHAR(255)，存放不下面板证书/私钥与自定义盾页面。
	// 改为 TEXT（仅当当前类型仍是 varchar 时才执行，避免每次启动重复 ALTER）。
	var dataType string
	if err := s.db.QueryRowContext(ctx, `SELECT DATA_TYPE FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_meta' AND COLUMN_NAME='meta_value'`).Scan(&dataType); err == nil {
		if strings.EqualFold(dataType, "varchar") {
			if _, err := s.db.ExecContext(ctx, "ALTER TABLE sys_meta MODIFY COLUMN meta_value TEXT NOT NULL"); err != nil {
				return fmt.Errorf("迁移 sys_meta.meta_value 为 TEXT 失败: %w", err)
			}
		}
	}
	return nil
}

// migrateBillingMoneyCents 把历史 DECIMAL(元) 金额一次性换算为 BIGINT 分。
// 旧列不会删除，方便回滚；迁移标记保证不会用旧的元值反复覆盖新的分值。
func (s *Store) migrateBillingMoneyCents(ctx context.Context, existing map[string]bool) error {
	var marker string
	err := s.db.QueryRowContext(ctx, `SELECT meta_value FROM sys_meta WHERE meta_key='money_cents_migrated_v1'`).Scan(&marker)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	migrations := []struct{ table, oldCol, newCol string }{
		{"billing_plans", "price", "price_cents"},
		{"billing_balance_logs", "amount", "amount_cents"},
		{"billing_balance_logs", "balance_after", "balance_after_cents"},
		{"billing_orders", "amount", "amount_cents"},
		{"sys_users", "balance", "balance_cents"},
	}
	for _, m := range migrations {
		if !existing[m.table+"."+m.oldCol] {
			continue
		}
		stmt := fmt.Sprintf("UPDATE %s SET %s=ROUND(%s*100) WHERE %s IS NOT NULL",
			m.table, m.newCol, m.oldCol, m.oldCol)
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("迁移金额字段 %s.%s 失败: %w", m.table, m.oldCol, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sys_meta (meta_key, meta_value)
		VALUES ('money_cents_migrated_v1','1') ON DUPLICATE KEY UPDATE meta_value=VALUES(meta_value)`); err != nil {
		return fmt.Errorf("记录金额迁移标记失败: %w", err)
	}
	return nil
}

// ensureACMECompositePrimaryKey 把旧版 billing_user_acme 的
// PRIMARY KEY(user_id) 升级为 PRIMARY KEY(user_id, provider)，使同一用户
// 可以同时保存 Let's Encrypt / ZeroSSL / Google 三套独立凭据。
func (s *Store) ensureACMECompositePrimaryKey(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT COLUMN_NAME
		FROM information_schema.KEY_COLUMN_USAGE
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='billing_user_acme'
		  AND CONSTRAINT_NAME='PRIMARY'
		ORDER BY ORDINAL_POSITION`)
	if err != nil {
		return fmt.Errorf("查询 CA 凭据主键失败: %w", err)
	}
	defer rows.Close()
	cols := make([]string, 0, 2)
	for rows.Next() {
		var col string
		if err := rows.Scan(&col); err != nil {
			return err
		}
		cols = append(cols, strings.ToLower(col))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	hasUser, hasProvider := false, false
	for _, col := range cols {
		hasUser = hasUser || col == "user_id"
		hasProvider = hasProvider || col == "provider"
	}
	if hasUser && hasProvider {
		return nil
	}
	if len(cols) == 1 && cols[0] == "user_id" {
		if _, err := s.db.ExecContext(ctx, "ALTER TABLE billing_user_acme DROP PRIMARY KEY, ADD PRIMARY KEY (user_id, provider)"); err != nil {
			return fmt.Errorf("升级 CA 凭据主键失败: %w", err)
		}
		return nil
	}
	if len(cols) == 0 {
		if _, err := s.db.ExecContext(ctx, "ALTER TABLE billing_user_acme ADD PRIMARY KEY (user_id, provider)"); err != nil {
			return fmt.Errorf("创建 CA 凭据主键失败: %w", err)
		}
		return nil
	}
	return fmt.Errorf("billing_user_acme 主键结构异常: %v", cols)
}

// existingColumns 一次查询返回当前库全部 "表.列" 的集合。
func (s *Store) existingColumns(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			return nil, err
		}
		out[table+"."+column] = true
	}
	return out, rows.Err()
}

// hasColumn 判断表中是否已存在指定列。
func (s *Store) hasColumn(ctx context.Context, table, column string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?`, table, column).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanDomain(s scanner) (model.Domain, error) {
	var d model.Domain
	err := s.Scan(&d.ID, &d.OwnerID, &d.Name, &d.Origin, &d.DefaultTTL, &d.Enabled, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

const nodeColumns = `id, name, display_name, is_l2, address, admin_address, region,
	status, version, config_version, token, max_object_bytes, max_total_bytes, last_heartbeat, registered_at`

func scanNode(s scanner) (model.Node, error) {
	var n model.Node
	var hb sql.NullTime
	err := s.Scan(&n.ID, &n.Name, &n.DisplayName, &n.IsL2, &n.Address, &n.AdminAddress,
		&n.Region, &n.Status, &n.Version, &n.ConfigVersion, &n.Token,
		&n.MaxObjectBytes, &n.MaxTotalBytes, &hb, &n.RegisteredAt)
	if hb.Valid {
		n.LastHeartbeat = hb.Time
	}
	return n, err
}

// NodeUpdate 是管理员可修改的节点字段。
type NodeUpdate struct {
	Name           string
	DisplayName    string
	Address        string
	AdminAddress   string
	Token          string
	IsL2           bool
	MaxObjectBytes int64
	MaxTotalBytes  int64
}

// ConfigVersion 返回当前配置版本号。
func (s *Store) ConfigVersion(ctx context.Context) (int64, error) {
	var raw string
	if err := s.db.QueryRowContext(ctx, "SELECT meta_value FROM sys_meta WHERE meta_key='config_version'").Scan(&raw); err != nil {
		return 0, err
	}
	var v int64
	if _, err := fmt.Sscan(raw, &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (s *Store) bumpConfigVersion(ctx context.Context, tx *sql.Tx) (int64, error) {
	if _, err := tx.ExecContext(ctx, "UPDATE sys_meta SET meta_value = CAST(meta_value AS UNSIGNED) + 1 WHERE meta_key='config_version'"); err != nil {
		return 0, err
	}
	var raw string
	if err := tx.QueryRowContext(ctx, "SELECT meta_value FROM sys_meta WHERE meta_key='config_version'").Scan(&raw); err != nil {
		return 0, err
	}
	var v int64
	_, err := fmt.Sscan(raw, &v)
	return v, err
}

// Snapshot 生成当前配置快照，供节点拉取。
func (s *Store) Snapshot(ctx context.Context) (*model.Snapshot, error) {
	version, err := s.ConfigVersion(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := s.ListNodeRefs(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, owner_id, name, origin, default_ttl, enabled, created_at, updated_at
		FROM cdn_domains WHERE enabled=1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var domains []model.DomainConfig
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		domains = append(domains, model.DomainConfig{
			ID: d.ID, Name: d.Name, Origin: d.Origin, DefaultTTL: d.DefaultTTL,
			Rules: []model.RuleConfig{}, Settings: model.DefaultDomainSettings(),
			CdnRules: []model.CdnRule{}, OriginRoutes: []model.OriginRoute{},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return &model.Snapshot{Version: version, Domains: []model.DomainConfig{}, Nodes: nodes, GeneratedAt: time.Now()}, nil
	}

	ruleRows, err := s.db.QueryContext(ctx, `SELECT domain_id, match_type, pattern, ttl, priority FROM cdn_cache_rules
		WHERE enabled=1 ORDER BY domain_id, priority DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer ruleRows.Close()
	byID := make(map[int64]*model.DomainConfig, len(domains))
	for i := range domains {
		byID[domains[i].ID] = &domains[i]
	}
	for ruleRows.Next() {
		var domainID int64
		var r model.RuleConfig
		if err := ruleRows.Scan(&domainID, &r.Type, &r.Pattern, &r.TTL, &r.Priority); err != nil {
			return nil, err
		}
		if d, ok := byID[domainID]; ok {
			d.Rules = append(d.Rules, r)
		}
	}
	if err := ruleRows.Err(); err != nil {
		return nil, err
	}
	if err := s.loadEdgeConfig(ctx, byID); err != nil {
		return nil, err
	}
	return &model.Snapshot{Version: version, Domains: domains, Nodes: nodes, GeneratedAt: time.Now()}, nil
}

// CreateDomain 新建域名。
func (s *Store) CreateDomain(ctx context.Context, d *model.Domain) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO cdn_domains (owner_id, name, origin, default_ttl, enabled) VALUES (?,?,?,?,?)`,
		d.OwnerID, d.Name, d.Origin, d.DefaultTTL, d.Enabled)
	if err != nil {
		return err
	}
	d.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// GetDomain 按 ID 查询域名。
func (s *Store) GetDomain(ctx context.Context, id int64) (model.Domain, error) {
	return scanDomain(s.db.QueryRowContext(ctx, `SELECT id, owner_id, name, origin, default_ttl, enabled, created_at, updated_at
		FROM cdn_domains WHERE id=?`, id))
}

// GetDomainByName 按域名查询。
func (s *Store) GetDomainByName(ctx context.Context, name string) (model.Domain, error) {
	return scanDomain(s.db.QueryRowContext(ctx, `SELECT id, owner_id, name, origin, default_ttl, enabled, created_at, updated_at
		FROM cdn_domains WHERE name=?`, name))
}

// ListDomains 返回全部域名。
func (s *Store) ListDomains(ctx context.Context) ([]model.Domain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, owner_id, name, origin, default_ttl, enabled, created_at, updated_at
		FROM cdn_domains ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomain 更新域名配置（仅更新非空字段由调用方保证）。
func (s *Store) UpdateDomain(ctx context.Context, d *model.Domain) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE cdn_domains SET owner_id=?, name=?, origin=?, default_ttl=?, enabled=? WHERE id=?`,
		d.OwnerID, d.Name, d.Origin, d.DefaultTTL, d.Enabled, d.ID); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AdoptDomain 把无归属（owner_id=0）的站点归属到指定用户。
//
// 只更新 owner_id=0 的站点，避免覆盖已有归属；站点没有归属时不动配置版本。
func (s *Store) AdoptDomain(ctx context.Context, domainID, ownerID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE cdn_domains SET owner_id=? WHERE id=? AND owner_id=0`,
		ownerID, domainID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteDomain 删除域名及其全部关联数据。
// 证书私钥、设置、规则、分路径回源都按 domain_id 关联，
// 不清理会永久残留在库里（含私钥），也会让配额统计漂移。
func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		"DELETE FROM cdn_cache_rules WHERE domain_id=?",
		"DELETE FROM cdn_settings WHERE domain_id=?",
		"DELETE FROM cdn_rules WHERE domain_id=?",
		"DELETE FROM cdn_origin_routes WHERE domain_id=?",
		"DELETE FROM cdn_certificates WHERE domain_id=?",
		"DELETE FROM cdn_prefetch_tasks WHERE domain_id=?",
		"DELETE FROM cdn_domains WHERE id=?",
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return err
		}
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateRule 新建缓存规则。
func (s *Store) CreateRule(ctx context.Context, r *model.CacheRule) error {
	if !model.ValidCacheMatchType(r.Type) {
		return fmt.Errorf("不支持的匹配类型: %q", r.Type)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO cdn_cache_rules (domain_id, match_type, pattern, ttl, priority, enabled)
		VALUES (?,?,?,?,?,?)`, r.DomainID, r.Type, r.Pattern, r.TTL, r.Priority, r.Enabled)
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

// ListRules 返回缓存规则，domainID 为 0 时返回全部。
func (s *Store) ListRules(ctx context.Context, domainID int64) ([]model.CacheRule, error) {
	query := `SELECT id, domain_id, match_type, pattern, ttl, priority, enabled FROM cdn_cache_rules`
	var rows *sql.Rows
	var err error
	if domainID > 0 {
		rows, err = s.db.QueryContext(ctx, query+" WHERE domain_id=? ORDER BY priority DESC, id ASC", domainID)
	} else {
		rows, err = s.db.QueryContext(ctx, query+" ORDER BY domain_id, priority DESC, id ASC")
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CacheRule
	for rows.Next() {
		var r model.CacheRule
		if err := rows.Scan(&r.ID, &r.DomainID, &r.Type, &r.Pattern, &r.TTL, &r.Priority, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRule 删除缓存规则。
func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM cdn_cache_rules WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateNode 添加节点记录并生成独立通信令牌。
func (s *Store) CreateNode(ctx context.Context, n *model.Node) error {
	token := n.Token
	if token == "" {
		var err error
		token, err = randomToken()
		if err != nil {
			return err
		}
	}
	n.Token = token
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_nodes
		(id, name, display_name, is_l2, address, admin_address, region, status, version, config_version, token,
		 max_object_bytes, max_total_bytes)
		VALUES (?,?,?,?,?,?,?,'offline','',0,?,?,?)`,
		n.ID, n.Name, n.DisplayName, n.IsL2, n.Address, n.AdminAddress, n.Region, token,
		n.MaxObjectBytes, n.MaxTotalBytes)
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// GetNodeToken 返回节点通信令牌。
func (s *Store) GetNodeToken(ctx context.Context, id string) (string, error) {
	var token string
	err := s.db.QueryRowContext(ctx, "SELECT token FROM cdn_nodes WHERE id=?", id).Scan(&token)
	return token, err
}

// UpsertNode 注册或更新节点信息并标记为在线；显示名称与 L2 标记由管理员维护，注册不覆盖。
func (s *Store) UpsertNode(ctx context.Context, n *model.Node) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO cdn_nodes
		(id, name, address, admin_address, region, status, version, token, last_heartbeat)
		VALUES (?,?,?,?,?,'online',?,?,NOW(3))
		ON DUPLICATE KEY UPDATE
		name=VALUES(name), address=VALUES(address), admin_address=VALUES(admin_address),
		region=VALUES(region), status='online', version=VALUES(version),
		token=IF(token='', VALUES(token), token), last_heartbeat=NOW(3)`,
		n.ID, n.Name, n.Address, n.AdminAddress, n.Region, n.Version, n.Token)
	return err
}

// UpdateHeartbeat 更新节点心跳与配置版本；节点从离线恢复在线时递增配置版本以刷新 L2 状态。
func (s *Store) UpdateHeartbeat(ctx context.Context, id string, version string, configVersion int64, st model.NodeStats) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed, err := tx.ExecContext(ctx, `UPDATE cdn_nodes SET status='online' WHERE id=? AND status<>'online'`, id)
	if err != nil {
		return err
	}
	if n, _ := changed.RowsAffected(); n > 0 {
		if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE cdn_nodes SET version=?, config_version=?, last_heartbeat=NOW(3) WHERE id=?`,
		version, configVersion, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO stats_node_requests
		(node_id, requests, hits, misses, revalidated, bytes_sent, origin_bytes, errors)
		VALUES (?,?,?,?,?,?,?,?)`, id, st.Requests, st.Hits, st.Misses, st.Revalidated,
		st.BytesSent, st.OriginBytes, st.Errors); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// 在线状态必须在提交后确认：之前的实现把 status 的更新放在事务里，
	// 但同一事务后续语句若失败会整体回滚，表现为「心跳时间在更新、
	// 状态却永远是 offline」，进而让 L2 选路一直判节点离线。
	// 这里用独立语句兜底修正，代价只有一次 UPDATE。
	_, err = s.db.ExecContext(ctx,
		`UPDATE cdn_nodes SET status='online' WHERE id=? AND status<>'online'`, id)
	return err
}

// SaveNodeReport 保存主控轮询节点时采集到的指标与配置版本。
// 与旧版心跳语义一致：节点从离线恢复在线时递增配置版本，以刷新 L2 状态。
func (s *Store) SaveNodeReport(ctx context.Context, id, version string, configVersion int64, st model.NodeStats) error {
	return s.UpdateHeartbeat(ctx, id, version, configVersion, st)
}

// MarkNodeOffline 把单个节点标记为离线；状态确实变化时才递增配置版本。
func (s *Store) MarkNodeOffline(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE cdn_nodes SET status='offline' WHERE id=? AND status<>'offline'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		_, err = s.BumpConfigVersion(ctx)
	}
	return err
}

// MarkStaleNodes 将超过 timeout 未上报心跳的节点标记为离线，并递增配置版本。
func (s *Store) MarkStaleNodes(ctx context.Context, timeout time.Duration) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cdn_nodes SET status='offline'
		WHERE status='online' AND (last_heartbeat IS NULL OR last_heartbeat < DATE_SUB(NOW(3), INTERVAL ? SECOND))`,
		int(timeout.Seconds()))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		_, err = s.BumpConfigVersion(ctx)
	}
	return err
}

func (s *Store) listNodeRefs(ctx context.Context, where string) ([]model.NodeRef, error) {
	query := `SELECT id, name, display_name, is_l2, address, region, status FROM cdn_nodes` + where +
		` ORDER BY COALESCE(NULLIF(display_name,''), name), id`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.NodeRef
	for rows.Next() {
		var n model.NodeRef
		if err := rows.Scan(&n.ID, &n.Name, &n.DisplayName, &n.IsL2, &n.Address, &n.Region, &n.Status); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListNodeRefsFresh 返回节点的实时状态，绕过任何可能过期的读取。
//
// 配置快照里的节点状态决定了 L2 选路：如果读到过期的 offline，
// 节点会一直把可用的 L2 判成不可用并回退到源站。
// 远端 MySQL 偶发读到旧值，这里在事务外显式重读一次兜底。
func (s *Store) ListNodeRefsFresh(ctx context.Context) ([]model.NodeRef, error) {
	return s.listNodeRefs(ctx, "")
}

// ListNodeRefs 返回全部节点的精简信息（供配置快照下发）。
func (s *Store) ListNodeRefs(ctx context.Context) ([]model.NodeRef, error) {
	return s.listNodeRefs(ctx, "")
}

// ListL2Nodes 返回全部 L2 节点（含离线节点，供前端选择器展示与回退提示）。
func (s *Store) ListL2Nodes(ctx context.Context) ([]model.NodeRef, error) {
	return s.listNodeRefs(ctx, " WHERE is_l2=1")
}

// ListNodes 返回全部节点。
func (s *Store) ListNodes(ctx context.Context, onlyOnline bool) ([]model.Node, error) {
	query := `SELECT ` + nodeColumns + ` FROM cdn_nodes`
	if onlyOnline {
		query += " WHERE status='online'"
	}
	query += " ORDER BY COALESCE(NULLIF(display_name,''), name), id"
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// UpdateNode 更新节点信息并递增配置版本。
func (s *Store) UpdateNode(ctx context.Context, id string, u NodeUpdate) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if u.Token != "" {
		_, err = tx.ExecContext(ctx, `UPDATE cdn_nodes SET name=?, display_name=?, is_l2=?, address=?, admin_address=?,
			max_object_bytes=?, max_total_bytes=?, token=? WHERE id=?`,
			u.Name, u.DisplayName, u.IsL2, u.Address, u.AdminAddress, u.MaxObjectBytes, u.MaxTotalBytes, u.Token, id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE cdn_nodes SET name=?, display_name=?, is_l2=?, address=?, admin_address=?,
			max_object_bytes=?, max_total_bytes=? WHERE id=?`,
			u.Name, u.DisplayName, u.IsL2, u.Address, u.AdminAddress, u.MaxObjectBytes, u.MaxTotalBytes, id)
	}
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// GetNode 按 ID 查询节点。
func (s *Store) GetNode(ctx context.Context, id string) (model.Node, error) {
	return scanNode(s.db.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM cdn_nodes WHERE id=?`, id))
}

// DeleteNode 删除节点并递增配置版本。
func (s *Store) DeleteNode(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM cdn_nodes WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AggregateStats 汇总指定时间范围内的节点指标。
// 节点上报的是每次心跳的增量（上报后清零），因此直接按行求和即可；
// 跨节点再求和得到全局总量。旧版本写入的累计值不能与新数据混算，
// 建议升级时清空 stats_node_requests（见 README 迁移说明）。
func (s *Store) AggregateStats(ctx context.Context, from, to time.Time) (model.NodeStats, error) {
	var out model.NodeStats
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(requests),0), COALESCE(SUM(hits),0),
		COALESCE(SUM(misses),0), COALESCE(SUM(revalidated),0), COALESCE(SUM(bytes_sent),0),
		COALESCE(SUM(origin_bytes),0), COALESCE(SUM(errors),0)
		FROM stats_node_requests WHERE ts BETWEEN ? AND ?`, from, to).Scan(
		&out.Requests, &out.Hits, &out.Misses, &out.Revalidated,
		&out.BytesSent, &out.OriginBytes, &out.Errors)
	return out, err
}

// AggregateStatsFromLogs 从访问日志按时间窗汇总**全部站点**的请求指标。
//
// 管理员概览使用：口径与普通用户概览一致（按访问日志统计），但覆盖所有
// 站点——不再依赖节点心跳增量表（升级清空后为空、且与日志口径不一致）。
func (s *Store) AggregateStatsFromLogs(ctx context.Context, from, to time.Time) (model.NodeStats, error) {
	var out model.NodeStats
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN cache='HIT' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN cache='MISS' THEN 1 ELSE 0 END),0), COALESCE(SUM(bytes),0)
		FROM cdn_access_logs WHERE ts BETWEEN ? AND ?`, from, to).Scan(
		&out.Requests, &out.Hits, &out.Misses, &out.BytesSent)
	return out, err
}

// SiteOverview 是站点概览的一行（按域名聚合的最近请求指标）。
type SiteOverview struct {
	Domain    string `json:"domain"`
	Requests  int64  `json:"requests"`
	Hits      int64  `json:"hits"`
	Misses    int64  `json:"misses"`
	BytesSent int64  `json:"bytes_sent"`
}

// AggregateStatsPerDomain 按域名聚合时间窗内的请求指标（请求数倒序）。
// 供管理员概览的「站点概览」表使用，覆盖所有站点。
func (s *Store) AggregateStatsPerDomain(ctx context.Context, from, to time.Time, limit int) ([]SiteOverview, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT domain, COUNT(*),
		COALESCE(SUM(CASE WHEN cache='HIT' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN cache='MISS' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(bytes),0)
		FROM cdn_access_logs WHERE ts BETWEEN ? AND ?
		GROUP BY domain ORDER BY COUNT(*) DESC LIMIT ?`, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SiteOverview, 0, 16)
	for rows.Next() {
		var it SiteOverview
		if err := rows.Scan(&it.Domain, &it.Requests, &it.Hits, &it.Misses, &it.BytesSent); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// CreatePurge 创建刷新任务。
func (s *Store) CreatePurge(ctx context.Context, domain, path string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO cdn_purge_tasks (domain, path, status) VALUES (?,?,'pending')`, domain, path)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListPurge 返回最近的刷新任务。
func (s *Store) ListPurge(ctx context.Context, limit int) ([]model.PurgeTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain, path, status, attempts,
		COALESCE(error,''), created_at, finished_at FROM cdn_purge_tasks ORDER BY id DESC LIMIT ?`, limit)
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

// PendingPurge 返回待处理的刷新任务。
func (s *Store) PendingPurge(ctx context.Context, maxAttempts int) ([]model.PurgeTask, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain, path, status, attempts,
		COALESCE(error,''), created_at, finished_at FROM cdn_purge_tasks
		WHERE status='pending' AND attempts < ? ORDER BY id ASC LIMIT 20`, maxAttempts)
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

// FinishPurge 标记刷新任务完成或失败。
func (s *Store) FinishPurge(ctx context.Context, id int64, success bool, errMsg string) error {
	status := "done"
	if !success {
		status = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE cdn_purge_tasks SET status=?, error=?, finished_at=NOW(3) WHERE id=?`,
		status, errMsg, id)
	return err
}

// AttemptPurge 增加刷新任务尝试次数。
func (s *Store) AttemptPurge(ctx context.Context, id int64, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE cdn_purge_tasks SET attempts=attempts+1, error=? WHERE id=?`, errMsg, id)
	return err
}

// GetRuleDomainID 返回缓存规则所属域名。
func (s *Store) GetRuleDomainID(ctx context.Context, id int64) (int64, error) {
	var domainID int64
	err := s.db.QueryRowContext(ctx, "SELECT domain_id FROM cdn_cache_rules WHERE id=?", id).Scan(&domainID)
	return domainID, err
}

// GetCdnRuleDomainID 返回CDN 规则所属域名。
func (s *Store) GetCdnRuleDomainID(ctx context.Context, id int64) (int64, error) {
	var domainID int64
	err := s.db.QueryRowContext(ctx, "SELECT domain_id FROM cdn_rules WHERE id=?", id).Scan(&domainID)
	return domainID, err
}
