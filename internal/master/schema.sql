-- 兼容 MySQL 5.7 / 8.0：不使用 8.0 的降序索引、函数索引等特性；
-- 被索引的 VARCHAR 使用 VARCHAR(191)，避免 utf8mb4 在旧配置下的 767 字节索引前缀限制。
-- ===================== CDN 核心：域名与节点 =====================
CREATE TABLE IF NOT EXISTS cdn_domains (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  owner_id BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '所属用户 ID，0 表示系统内置管理员',
  name VARCHAR(191) NOT NULL COMMENT '加速域名（Host）',
  origin VARCHAR(512) NOT NULL COMMENT '源站 URL',
  default_ttl INT NOT NULL DEFAULT 15 COMMENT '默认缓存秒数',
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uk_domains_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='加速域名';

CREATE TABLE IF NOT EXISTS cdn_cache_rules (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  match_type VARCHAR(16) NOT NULL DEFAULT '' COMMENT 'all/home/suffix/prefix/exact/glob/regex/param，空表示按旧语法推断',
  pattern VARCHAR(512) NOT NULL COMMENT '扩展名/前缀/路径/通配符/正则/参数条件',
  ttl INT NOT NULL DEFAULT 0 COMMENT '缓存秒数，0 表示不缓存',
  priority INT NOT NULL DEFAULT 0,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_rules_domain (domain_id, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='缓存规则';

CREATE TABLE IF NOT EXISTS cdn_nodes (
  id VARCHAR(64) NOT NULL COMMENT '节点 UUID',
  name VARCHAR(128) NOT NULL DEFAULT '' COMMENT '管理侧节点名称',
  display_name VARCHAR(128) NOT NULL DEFAULT '' COMMENT '用户侧显示名称',
  is_l2 TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否 L2 节点，仍可作为普通节点使用',
  address VARCHAR(255) NOT NULL DEFAULT '' COMMENT '数据面 host:port',
  admin_address VARCHAR(255) NOT NULL DEFAULT '' COMMENT '管理面 host:port',
  region VARCHAR(64) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL DEFAULT 'offline',
  version VARCHAR(64) NOT NULL DEFAULT '',
  config_version BIGINT NOT NULL DEFAULT 0,
  token VARCHAR(128) NOT NULL DEFAULT '' COMMENT '节点独立通信令牌',
  max_object_bytes BIGINT NOT NULL DEFAULT 0 COMMENT '单文件缓存上限（字节），0=节点默认',
  max_total_bytes BIGINT NOT NULL DEFAULT 0 COMMENT '缓存总大小上限（字节），0=节点默认',
  last_heartbeat DATETIME(3) NULL,
  registered_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='边缘节点';

-- ===================== 统计指标 =====================
CREATE TABLE IF NOT EXISTS stats_node_requests (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  node_id VARCHAR(64) NOT NULL,
  ts DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  requests BIGINT NOT NULL DEFAULT 0,
  hits BIGINT NOT NULL DEFAULT 0,
  misses BIGINT NOT NULL DEFAULT 0,
  revalidated BIGINT NOT NULL DEFAULT 0,
  bytes_sent BIGINT NOT NULL DEFAULT 0,
  origin_bytes BIGINT NOT NULL DEFAULT 0,
  errors BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_stats_node_ts (node_id, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='节点定时指标';

CREATE TABLE IF NOT EXISTS cdn_purge_tasks (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain VARCHAR(191) NOT NULL,
  path VARCHAR(1024) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts INT NOT NULL DEFAULT 0,
  error TEXT,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  finished_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  KEY idx_purge_status (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='缓存刷新任务';

-- ===================== 系统配置与账号 =====================
CREATE TABLE IF NOT EXISTS sys_meta (
  meta_key VARCHAR(64) NOT NULL,
  meta_value TEXT NOT NULL,
  PRIMARY KEY (meta_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='元数据';

INSERT IGNORE INTO sys_meta (meta_key, meta_value) VALUES ('config_version', '0');

-- 面板静态资源（如自定义 favicon），二进制存放在 MEDIUMBLOB，避免把图片塞进 sys_meta。
CREATE TABLE IF NOT EXISTS panel_assets (
  asset_key VARCHAR(64) NOT NULL,
  content_type VARCHAR(128) NOT NULL DEFAULT '',
  data MEDIUMBLOB NOT NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (asset_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='面板静态资源';

-- ===================== 计费：套餐、订单与余额 =====================
CREATE TABLE IF NOT EXISTS billing_plans (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL,
  description VARCHAR(255) NOT NULL DEFAULT '',
  price_cents BIGINT NOT NULL DEFAULT 0 COMMENT '套餐价格（分）',
  duration_days INT NOT NULL DEFAULT 30,
  domain_limit INT NOT NULL DEFAULT 1,
  node_limit INT NOT NULL DEFAULT 0,
  rule_limit INT NOT NULL DEFAULT 10,
  traffic_limit_bytes BIGINT NOT NULL DEFAULT 0,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='套餐';

CREATE TABLE IF NOT EXISTS billing_balance_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  amount_cents BIGINT NOT NULL DEFAULT 0 COMMENT '变动金额（分）',
  balance_after_cents BIGINT NOT NULL DEFAULT 0 COMMENT '变动后余额（分）',
  kind VARCHAR(16) NOT NULL DEFAULT 'adjust',
  remark VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_balance_user (user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='余额变动记录';

CREATE TABLE IF NOT EXISTS billing_user_plans (
  user_id BIGINT UNSIGNED NOT NULL,
  plan_id BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户套餐';

CREATE TABLE IF NOT EXISTS billing_orders (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id BIGINT UNSIGNED NOT NULL,
  plan_id BIGINT UNSIGNED NOT NULL,
  amount_cents BIGINT NOT NULL DEFAULT 0 COMMENT '订单金额（分）',
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  out_trade_no VARCHAR(64) NOT NULL,
  trade_no VARCHAR(128) NOT NULL DEFAULT '',
  pay_type VARCHAR(16) NOT NULL DEFAULT 'alipay',
  kind VARCHAR(16) NOT NULL DEFAULT 'plan' COMMENT 'plan / recharge',
  mode VARCHAR(16) NOT NULL DEFAULT 'new' COMMENT 'new / renew / upgrade',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  paid_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_orders_trade (out_trade_no)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='套餐订单';

CREATE TABLE IF NOT EXISTS sys_users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  username VARCHAR(64) NOT NULL COMMENT '登录账号',
  password_hash VARCHAR(255) NOT NULL COMMENT 'PBKDF2-HMAC-SHA256',
  role VARCHAR(16) NOT NULL DEFAULT 'user' COMMENT 'admin / user',
  balance_cents BIGINT NOT NULL DEFAULT 0 COMMENT '账号余额（分）',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uk_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户';

CREATE TABLE IF NOT EXISTS sys_sessions (
  token VARCHAR(64) NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (token),
  KEY idx_sessions_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='登录会话';

-- 用户级 ACME 配置：按「用户 + CA 服务商」分别保存。
-- ZeroSSL / Google 的 EAB 与账户密钥互不覆盖，切换服务商后各自仍可继续使用。
CREATE TABLE IF NOT EXISTS billing_user_acme (
  user_id BIGINT UNSIGNED NOT NULL,
  provider VARCHAR(32) NOT NULL DEFAULT 'letsencrypt',
  email VARCHAR(255) NOT NULL DEFAULT '',
  eab_kid VARCHAR(255) NOT NULL DEFAULT '',
  eab_hmac VARCHAR(255) NOT NULL DEFAULT '',
  account_key TEXT,
  renew_days INT NOT NULL DEFAULT 60 COMMENT '续签阈值（天）：剩余有效期小于该值时续签',
  key_type VARCHAR(16) NOT NULL DEFAULT 'RSA2048' COMMENT '证书私钥算法：ECC256/ECC384/RSA2048/RSA4096',
  PRIMARY KEY (user_id, provider)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户 CA 凭据（按服务商隔离）';

-- 当前用于签发/续签的 CA 服务商；每个用户一条，切换时只更新这里。
CREATE TABLE IF NOT EXISTS billing_user_acme_active (
  user_id BIGINT UNSIGNED NOT NULL,
  provider VARCHAR(32) NOT NULL DEFAULT 'letsencrypt',
  PRIMARY KEY (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户当前启用的 CA 服务商';

CREATE TABLE IF NOT EXISTS cdn_certificates (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  domain_name VARCHAR(191) NOT NULL,
  cert_pem TEXT NOT NULL,
  key_pem TEXT NOT NULL,
  issuer VARCHAR(32) NOT NULL DEFAULT '',
  expires_at DATETIME(3) NOT NULL,
  issued_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) COMMENT '最近一次签发时间，用于续签冷却',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE KEY uk_cert_domain (domain_id),
  KEY idx_cert_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='TLS 证书';

CREATE TABLE IF NOT EXISTS cdn_challenges (
  token VARCHAR(128) NOT NULL,
  response VARCHAR(512) NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  PRIMARY KEY (token)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='ACME HTTP-01 校验';

CREATE TABLE IF NOT EXISTS cdn_prefetch_tasks (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  paths TEXT NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  attempts INT NOT NULL DEFAULT 0,
  error TEXT,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  finished_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  KEY idx_prefetch_status (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='缓存预热任务';

CREATE TABLE IF NOT EXISTS stats_domain_traffic (
  domain_id BIGINT UNSIGNED NOT NULL,
  ts DATE NOT NULL,
  bytes BIGINT NOT NULL DEFAULT 0,
  requests BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (domain_id, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='域名每日流量';

CREATE TABLE IF NOT EXISTS cdn_origin_routes (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  path_pattern VARCHAR(512) NOT NULL COMMENT '路径前缀或 regex:',
  origin VARCHAR(512) NOT NULL DEFAULT '' COMMENT '回源地址，留空使用域名默认源站',
  host_rewrite VARCHAR(255) NOT NULL DEFAULT '' COMMENT '回源 Host，留空使用源站主机',
  path_rewrite VARCHAR(512) NOT NULL DEFAULT '' COMMENT '重写后的回源路径，支持 {path} 占位符',
  priority INT NOT NULL DEFAULT 0,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (id),
  KEY idx_origin_routes_domain (domain_id, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='分路径回源';

CREATE TABLE IF NOT EXISTS cdn_redirect_rules (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  match_type VARCHAR(16) NOT NULL DEFAULT 'domain' COMMENT 'domain / url',
  match_value VARCHAR(512) NOT NULL COMMENT '匹配域名或 URL 路径',
  target_url VARCHAR(2048) NOT NULL COMMENT '重定向目标地址',
  status_code INT NOT NULL DEFAULT 302 COMMENT '301 / 302',
  keep_query TINYINT(1) NOT NULL DEFAULT 1 COMMENT '是否保留原请求参数',
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (id),
  KEY idx_redirect_rules_domain (domain_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='站点级重定向规则';

-- ===================== CDN 缓存、安全与证书配置 =====================
CREATE TABLE IF NOT EXISTS cdn_settings (
  domain_id BIGINT UNSIGNED NOT NULL,
  browser_ttl INT NOT NULL DEFAULT 0,
  status_ttl INT NOT NULL DEFAULT 0,
  cache_key_query VARCHAR(16) NOT NULL DEFAULT 'all',
  cache_key_case VARCHAR(16) NOT NULL DEFAULT 'sensitive',
  cache_prefetch_sec INT NOT NULL DEFAULT 0,
  passthrough TINYINT(1) NOT NULL DEFAULT 0 COMMENT '透传模式：跳过防护、规则和缓存，只做流式回源',
  stale_enabled TINYINT(1) NOT NULL DEFAULT 1 COMMENT '过时缓存兜底',
  stale_window_sec INT NOT NULL DEFAULT 86400 COMMENT '陈旧内容可返回的最长秒数',
  five_second_shield TINYINT(1) NOT NULL DEFAULT 0 COMMENT '5 秒盾',
  five_second_ttl_sec INT NOT NULL DEFAULT 600 COMMENT '5 秒盾验证有效期',
  shield_page TEXT COMMENT '5 秒盾页面 HTML，支持 {url} 占位符',
  guard_redirect TINYINT(1) NOT NULL DEFAULT 0 COMMENT '302 跳转防护',
  guard_max_hops INT NOT NULL DEFAULT 5 COMMENT '已处理跳转次数上限',
  force_https TINYINT(1) NOT NULL DEFAULT 0,
  force_https_status INT NOT NULL DEFAULT 301 COMMENT '强制 HTTPS 的跳转状态码 301/302',
  hsts TINYINT(1) NOT NULL DEFAULT 0,
  hsts_max_age_days INT NOT NULL DEFAULT 365 COMMENT 'HSTS 有效期（天）',
  hsts_max_age INT NOT NULL DEFAULT 31536000 COMMENT 'HSTS 有效期（秒，兼容字段）',
  tls_versions VARCHAR(64) NOT NULL DEFAULT '1.2,1.3' COMMENT '启用的 TLS 版本，逗号分隔',
  gzip TINYINT(1) NOT NULL DEFAULT 0,
  host_rewrite VARCHAR(255) NOT NULL DEFAULT '',
  follow_redirect TINYINT(1) NOT NULL DEFAULT 0,
  origin_params VARCHAR(16) NOT NULL DEFAULT 'all',
  custom_error_page TEXT,
  response_headers TEXT,
  request_headers TEXT,
  access_log TINYINT(1) NOT NULL DEFAULT 1 COMMENT '访问日志默认开启',
  paused TINYINT(1) NOT NULL DEFAULT 0,
  traffic_limit_bytes BIGINT NOT NULL DEFAULT 0 COMMENT '流量上限（字节），0 表示不限',
  http2 TINYINT(1) NOT NULL DEFAULT 1,
  http3 TINYINT(1) NOT NULL DEFAULT 0,
  http2_origin TINYINT(1) NOT NULL DEFAULT 1,
  origin_insecure TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'HTTPS 回源忽略证书校验',
  ocsp_stapling TINYINT(1) NOT NULL DEFAULT 0,
  l2_enabled TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否启用 L2 节点回源',
  l2_node_id VARCHAR(64) NOT NULL DEFAULT '' COMMENT '指定的 L2 节点 ID',
  PRIMARY KEY (domain_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='域名加速设置';

-- 通用边缘规则：rewrite = 规则引擎；security = 访问管控/频控。
CREATE TABLE IF NOT EXISTS cdn_rules (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(128) NOT NULL DEFAULT '',
  category VARCHAR(16) NOT NULL DEFAULT 'rewrite',
  priority INT NOT NULL DEFAULT 0,
  conditions TEXT NOT NULL,
  actions TEXT NOT NULL,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  PRIMARY KEY (id),
  KEY idx_cdn_rules (domain_id, category, priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='边缘规则引擎';

-- 实时日志（保留 14 天）。
-- ===================== CDN 访问日志 =====================
CREATE TABLE IF NOT EXISTS cdn_access_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  node_id VARCHAR(64) NOT NULL DEFAULT '',
  domain VARCHAR(191) NOT NULL DEFAULT '',
  ts DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  scheme VARCHAR(8) NOT NULL DEFAULT '' COMMENT 'http / https',
  protocol VARCHAR(16) NOT NULL DEFAULT '' COMMENT 'HTTP/1.1 等',
  ip VARCHAR(64) NOT NULL DEFAULT '',
  method VARCHAR(8) NOT NULL DEFAULT '',
  url VARCHAR(2048) NOT NULL DEFAULT '' COMMENT '完整 URL（含查询串）',
  path VARCHAR(512) NOT NULL DEFAULT '',
  status INT NOT NULL DEFAULT 0,
  cache VARCHAR(16) NOT NULL DEFAULT '',
  bytes BIGINT NOT NULL DEFAULT 0,
  ua VARCHAR(512) NOT NULL DEFAULT '',
  referer VARCHAR(512) NOT NULL DEFAULT '',
  action VARCHAR(32) NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  KEY idx_access_logs_ts (ts),
  KEY idx_access_logs_domain (domain, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='访问日志';

-- ===================== DNS 华为云容灾 =====================
CREATE TABLE IF NOT EXISTS dns_zones (
  id VARCHAR(64) NOT NULL COMMENT '华为云 zone ID',
  name VARCHAR(191) NOT NULL DEFAULT '' COMMENT '二级域名',
  zone_type VARCHAR(32) NOT NULL DEFAULT 'public',
  record_count INT NOT NULL DEFAULT 0,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_dns_zones_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='华为云 DNS 域名缓存';

CREATE TABLE IF NOT EXISTS dns_backup_targets (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL DEFAULT '',
  record_type VARCHAR(16) NOT NULL DEFAULT 'A',
  value VARCHAR(255) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='备用解析目标';

CREATE TABLE IF NOT EXISTS dns_failover_configs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL DEFAULT '',
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  zone_id VARCHAR(64) NOT NULL DEFAULT '',
  zone_name VARCHAR(191) NOT NULL DEFAULT '',
  recordset_id VARCHAR(64) NOT NULL DEFAULT '',
  record_name VARCHAR(191) NOT NULL DEFAULT '',
  record_type VARCHAR(16) NOT NULL DEFAULT 'A',
  original_records TEXT,
  original_ttl INT NOT NULL DEFAULT 0,
  check_method VARCHAR(16) NOT NULL DEFAULT 'TCPING',
  check_target VARCHAR(255) NOT NULL DEFAULT '',
  check_port INT NOT NULL DEFAULT 80,
  check_path VARCHAR(512) NOT NULL DEFAULT '/',
  timeout_ms INT NOT NULL DEFAULT 1000,
  interval_sec INT NOT NULL DEFAULT 10,
  fail_threshold INT NOT NULL DEFAULT 3,
  loss_trigger_pct DECIMAL(5,2) NOT NULL DEFAULT 50.00,
  loss_recover_pct DECIMAL(5,2) NOT NULL DEFAULT 10.00,
  sample_count INT NOT NULL DEFAULT 3,
  confirm_count INT NOT NULL DEFAULT 2,
  switch_mode VARCHAR(16) NOT NULL DEFAULT 'pause',
  backup_target_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  backup_value VARCHAR(255) NOT NULL DEFAULT '',
  switch_applied TINYINT(1) NOT NULL DEFAULT 0,
  state VARCHAR(16) NOT NULL DEFAULT 'normal',
  loss_pct DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  consecutive_failures INT NOT NULL DEFAULT 0,
  consecutive_recoveries INT NOT NULL DEFAULT 0,
  last_check_at DATETIME(3) NULL,
  last_switch_at DATETIME(3) NULL,
  last_error VARCHAR(512) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_dns_failover_enabled (enabled, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='DNS 容灾配置与状态';

CREATE TABLE IF NOT EXISTS dns_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  config_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  domain VARCHAR(191) NOT NULL DEFAULT '',
  state VARCHAR(16) NOT NULL DEFAULT '',
  event VARCHAR(64) NOT NULL DEFAULT '',
  detail VARCHAR(1024) NOT NULL DEFAULT '',
  loss_pct DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  KEY idx_dns_events_config (config_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='DNS 容灾事件日志';


