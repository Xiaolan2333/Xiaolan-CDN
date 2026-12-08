package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

const (
	dnsAKKey = "dns_huawei_ak"
	dnsSKKey = "dns_huawei_sk"

	// 历史遗留的配置项。区域与端点已固定为新加坡，不再读取，
	// 但保留清理逻辑，避免老库里残留无效数据。
	dnsEndpointKey = "dns_huawei_endpoint"
	dnsRegionKey   = "dns_huawei_region"
)

// dnsCredentialKeys 是当前生效的凭据字段。
var dnsCredentialKeys = []string{dnsAKKey, dnsSKKey}

// dnsLegacyKeys 是需要清理的历史字段。
var dnsLegacyKeys = []string{dnsEndpointKey, dnsRegionKey}

// GetDNSCredentials 读取华为云（Intl）DNS 凭据。
func (s *Store) GetDNSCredentials(ctx context.Context) (model.DNSCredentials, error) {
	var c model.DNSCredentials
	for i, key := range dnsCredentialKeys {
		v, err := s.GetMeta(ctx, key)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return c, err
		}
		switch i {
		case 0:
			c.AK = v
		case 1:
			c.SK = v
		}
	}
	return c, nil
}

// SaveDNSCredentials 保存华为云 DNS 凭据；留空的项保持原值。
func (s *Store) SaveDNSCredentials(ctx context.Context, c model.DNSCredentials) error {
	pairs := []struct{ key, value string }{
		{dnsAKKey, c.AK},
		{dnsSKKey, c.SK},
	}
	for _, p := range pairs {
		if p.value == "" {
			continue
		}
		if err := s.SetMeta(ctx, p.key, p.value); err != nil {
			return err
		}
	}
	return nil
}

// ClearDNSCredentials 清空凭据，并顺带删除历史遗留的区域/端点配置。
func (s *Store) ClearDNSCredentials(ctx context.Context) error {
	for _, key := range append(append([]string{}, dnsCredentialKeys...), dnsLegacyKeys...) {
		if err := s.SetMeta(ctx, key, ""); err != nil {
			return err
		}
	}
	return nil
}

// SaveDNSZones 覆盖拉取到的华为云域名缓存。
func (s *Store) SaveDNSZones(ctx context.Context, zones []model.DNSZone) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM dns_zones"); err != nil {
		return err
	}
	for _, z := range zones {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_zones (id, name, zone_type, record_count, updated_at)
			VALUES (?,?,?,?,NOW(3))`, z.ID, z.Name, z.Type, z.RecordCount); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListDNSZones 返回已拉取的华为云域名列表。
func (s *Store) ListDNSZones(ctx context.Context) ([]model.DNSZone, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, zone_type, record_count, updated_at
		FROM dns_zones ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSZone
	for rows.Next() {
		var z model.DNSZone
		if err := rows.Scan(&z.ID, &z.Name, &z.Type, &z.RecordCount, &z.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// CreateDNSBackupTarget 新建备用解析目标。
func (s *Store) CreateDNSBackupTarget(ctx context.Context, t *model.DNSBackupTarget) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO dns_backup_targets (name, record_type, value) VALUES (?,?,?)`,
		t.Name, t.Type, t.Value)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	t.ID = id
	return nil
}

// ListDNSBackupTargets 返回全部备用解析目标。
func (s *Store) ListDNSBackupTargets(ctx context.Context) ([]model.DNSBackupTarget, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, record_type, value, created_at FROM dns_backup_targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSBackupTarget
	for rows.Next() {
		var t model.DNSBackupTarget
		if err := rows.Scan(&t.ID, &t.Name, &t.Type, &t.Value, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteDNSBackupTarget 删除备用解析目标。
func (s *Store) DeleteDNSBackupTarget(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM dns_backup_targets WHERE id=?", id)
	return err
}

const dnsConfigSelectColumns = `id, name, enabled, zone_id, zone_name, recordset_id, record_name,
	record_type, original_records, original_ttl, check_method, check_target, check_port, check_path,
	timeout_ms, interval_sec, fail_threshold, loss_trigger_pct, loss_recover_pct,
	sample_count, confirm_count, switch_mode, backup_target_id, backup_value,
	switch_applied, state, loss_pct, consecutive_failures, consecutive_recoveries,
	last_check_at, last_switch_at, last_error, created_at, updated_at`

var dnsConfigWriteColumns = []string{
	"name", "enabled", "zone_id", "zone_name", "recordset_id", "record_name", "record_type",
	"original_records", "original_ttl", "check_method", "check_target", "check_port", "check_path",
	"timeout_ms", "interval_sec", "fail_threshold", "loss_trigger_pct", "loss_recover_pct",
	"sample_count", "confirm_count", "switch_mode", "backup_target_id", "backup_value",
}

func dnsPlaceholders(n int) string {
	out := make([]string, n)
	for i := range out {
		out[i] = "?"
	}
	return strings.Join(out, ",")
}

func scanDNSConfig(s scanner) (model.DNSFailoverConfig, error) {
	var c model.DNSFailoverConfig
	var original sql.NullString
	var checkAt, switchAt sql.NullTime
	err := s.Scan(&c.ID, &c.Name, &c.Enabled, &c.ZoneID, &c.ZoneName, &c.RecordsetID,
		&c.RecordName, &c.RecordType, &original, &c.OriginalTTL, &c.CheckMethod, &c.CheckTarget, &c.CheckPort,
		&c.CheckPath, &c.TimeoutMS, &c.IntervalSec, &c.FailThreshold, &c.LossTriggerPct,
		&c.LossRecoverPct, &c.SampleCount, &c.ConfirmCount, &c.SwitchMode, &c.BackupTargetID,
		&c.BackupValue, &c.SwitchApplied, &c.State, &c.LossPct, &c.ConsecutiveFailures,
		&c.ConsecutiveRecoveries, &checkAt, &switchAt, &c.LastError, &c.CreatedAt, &c.UpdatedAt)
	if original.Valid && original.String != "" {
		_ = json.Unmarshal([]byte(original.String), &c.OriginalRecords)
	}
	if checkAt.Valid {
		c.LastCheckAt = checkAt.Time
	}
	if switchAt.Valid {
		c.LastSwitchAt = switchAt.Time
	}
	return c, err
}

func dnsConfigArgs(c *model.DNSFailoverConfig) []any {
	raw, _ := json.Marshal(c.OriginalRecords)
	return []any{
		c.Name, c.Enabled, c.ZoneID, c.ZoneName, c.RecordsetID, c.RecordName, c.RecordType,
		string(raw), c.OriginalTTL, c.CheckMethod, c.CheckTarget, c.CheckPort, c.CheckPath,
		c.TimeoutMS, c.IntervalSec, c.FailThreshold, c.LossTriggerPct, c.LossRecoverPct,
		c.SampleCount, c.ConfirmCount, c.SwitchMode, c.BackupTargetID, c.BackupValue,
	}
}

// CreateDNSFailoverConfig 新建容灾配置。
func (s *Store) CreateDNSFailoverConfig(ctx context.Context, c *model.DNSFailoverConfig) error {
	cols := strings.Join(dnsConfigWriteColumns, ",")
	query := `INSERT INTO dns_failover_configs (` + cols + `) VALUES (` + dnsPlaceholders(len(dnsConfigWriteColumns)) + `)`
	res, err := s.db.ExecContext(ctx, query, dnsConfigArgs(c)...)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	c.ID = id
	return nil
}

// UpdateDNSFailoverConfig 更新容灾配置（不改变当前状态）。
func (s *Store) UpdateDNSFailoverConfig(ctx context.Context, c *model.DNSFailoverConfig) error {
	sets := make([]string, 0, len(dnsConfigWriteColumns))
	for _, col := range dnsConfigWriteColumns {
		sets = append(sets, col+"=?")
	}
	args := dnsConfigArgs(c)
	args = append(args, c.ID)
	_, err := s.db.ExecContext(ctx, `UPDATE dns_failover_configs SET `+strings.Join(sets, ",")+` WHERE id=?`, args...)
	return err
}

// GetDNSFailoverConfig 按 ID 查询配置。
func (s *Store) GetDNSFailoverConfig(ctx context.Context, id int64) (model.DNSFailoverConfig, error) {
	return scanDNSConfig(s.db.QueryRowContext(ctx,
		`SELECT `+dnsConfigSelectColumns+` FROM dns_failover_configs WHERE id=?`, id))
}

// ListDNSFailoverConfigs 返回全部容灾配置。
func (s *Store) ListDNSFailoverConfigs(ctx context.Context) ([]model.DNSFailoverConfig, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dnsConfigSelectColumns+` FROM dns_failover_configs ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSFailoverConfig
	for rows.Next() {
		c, err := scanDNSConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListEnabledDNSFailoverConfigs 返回启用中的配置供后台检测。
func (s *Store) ListEnabledDNSFailoverConfigs(ctx context.Context) ([]model.DNSFailoverConfig, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+dnsConfigSelectColumns+
		` FROM dns_failover_configs WHERE enabled=1 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSFailoverConfig
	for rows.Next() {
		c, err := scanDNSConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteDNSFailoverConfig 删除容灾配置。
func (s *Store) DeleteDNSFailoverConfig(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM dns_failover_configs WHERE id=?", id)
	return err
}

// UpdateDNSFailoverRuntime 持久化检测结果与状态；switched 为真时同时记录切换时间。
func (s *Store) UpdateDNSFailoverRuntime(ctx context.Context, c *model.DNSFailoverConfig, switched bool) error {
	if switched {
		_, err := s.db.ExecContext(ctx, `UPDATE dns_failover_configs SET state=?, switch_applied=?, loss_pct=?,
			consecutive_failures=?, consecutive_recoveries=?, last_check_at=NOW(3),
			last_switch_at=NOW(3), last_error=? WHERE id=?`,
			c.State, c.SwitchApplied, c.LossPct, c.ConsecutiveFailures, c.ConsecutiveRecoveries, c.LastError, c.ID)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE dns_failover_configs SET state=?, switch_applied=?, loss_pct=?,
		consecutive_failures=?, consecutive_recoveries=?, last_check_at=NOW(3), last_error=? WHERE id=?`,
		c.State, c.SwitchApplied, c.LossPct, c.ConsecutiveFailures, c.ConsecutiveRecoveries, c.LastError, c.ID)
	return err
}

// SetDNSFailoverRecords 保存恢复用的原始解析记录与 TTL。
func (s *Store) SetDNSFailoverRecords(ctx context.Context, id int64, records []string, ttl int) error {
	raw, _ := json.Marshal(records)
	_, err := s.db.ExecContext(ctx,
		"UPDATE dns_failover_configs SET original_records=?, original_ttl=? WHERE id=?",
		string(raw), ttl, id)
	return err
}

// SetDNSFailoverRecordset 纠正在名称匹配后发现的记录集 ID/名称偏差。
func (s *Store) SetDNSFailoverRecordset(ctx context.Context, id int64, recordsetID, recordName string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE dns_failover_configs SET recordset_id=?, record_name=? WHERE id=?",
		recordsetID, recordName, id)
	return err
}

// AddDNSEvent 写入容灾事件日志。
func (s *Store) AddDNSEvent(ctx context.Context, ev *model.DNSEvent) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO dns_events
		(config_id, domain, state, event, detail, loss_pct) VALUES (?,?,?,?,?,?)`,
		ev.ConfigID, ev.Domain, ev.State, ev.Event, ev.Detail, ev.LossPct)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	ev.ID = id
	return nil
}

// ListDNSEvents 返回最近的容灾事件日志。
func (s *Store) ListDNSEvents(ctx context.Context, limit int) ([]model.DNSEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, config_id, domain, state, event, detail, loss_pct, created_at
		FROM dns_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSEvent
	for rows.Next() {
		var ev model.DNSEvent
		if err := rows.Scan(&ev.ID, &ev.ConfigID, &ev.Domain, &ev.State, &ev.Event,
			&ev.Detail, &ev.LossPct, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}
