package master

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func (s *Server) dnsEvent(ctx context.Context, c *model.DNSFailoverConfig, event, detail string) {
	ev := model.DNSEvent{
		ConfigID: c.ID, Domain: c.RecordName, State: c.State,
		Event: event, Detail: detail, LossPct: c.LossPct,
	}
	if err := s.store.AddDNSEvent(ctx, &ev); err != nil {
		s.log.Printf("[dns] 写入事件日志失败 %s: %v", c.Name, err)
	}
	s.log.Printf("[dns] 域名=%s 状态=%s 事件=%s 丢包率=%.2f%% %s", c.Name, c.State, event, c.LossPct, detail)
}

func dnsConfigDisplayName(c *model.DNSFailoverConfig) string {
	if strings.TrimSpace(c.Name) != "" {
		return c.Name
	}
	return c.RecordName
}

// lossBelowRecover 判断当前丢包率是否已达到恢复条件。
// 恢复阈值为 0 表示“必须完全无丢包才恢复”，而不是永不恢复。
func lossBelowRecover(c *model.DNSFailoverConfig, loss float64) bool {
	if c.LossRecoverPct <= 0 {
		return loss <= 0
	}
	return loss < c.LossRecoverPct
}

// normalizeDNSName 统一域名比较口径：去掉结尾点并转小写。
func normalizeDNSName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// qualifiedDNSName 把记录名补成 FQDN。
//
// 华为云记录集的 name 有三种语义：裸前缀（www）会补成 www.zone.，
// 带结尾点的完整域名原样使用，不带结尾点的完整域名会被再拼一次 zone。
// 这里统一转成「带结尾点的 FQDN」，供与接口返回的 name 精确比较。
func qualifiedDNSName(recordName, zoneName string) string {
	name := normalizeDNSName(recordName)
	zone := normalizeDNSName(zoneName)
	if name == "" {
		return ""
	}
	if zone != "" && (name == zone || strings.HasSuffix(name, "."+zone)) {
		return name + "."
	}
	if zone != "" {
		return name + "." + zone + "."
	}
	return name + "."
}

// ensureOriginalRecords 在首次切换前保存原始解析记录。
//
// 优先按 recordset_id 精确查询：配置里的 record_name 可能是裸前缀，
// 用名称过滤既可能查不到，也可能因同名不同线路的记录集而匹配错。
func (s *Server) ensureOriginalRecords(ctx context.Context, c *model.DNSFailoverConfig, client *huaweiDNSClient) error {
	if len(c.OriginalRecords) > 0 {
		return nil
	}
	if strings.TrimSpace(c.RecordsetID) != "" {
		set, err := client.ShowRecordSet(ctx, c.ZoneID, c.RecordsetID)
		if err != nil && !isHuaweiNotFound(err) {
			return err
		}
		if set != nil {
			if len(set.Records) == 0 {
				return fmt.Errorf("解析记录集 %s 没有可保存的记录值", c.RecordsetID)
			}
			c.OriginalRecords = set.Records
			c.OriginalTTL = set.TTL
			return s.store.SetDNSFailoverRecords(ctx, c.ID, c.OriginalRecords, c.OriginalTTL)
		}
	}
	// 记录集 ID 失效时回退到按名称查找（同时兼容裸前缀与 FQDN 两种写法）。
	sets, err := client.ListRecordSets(ctx, c.ZoneID, "", strings.ToUpper(c.RecordType))
	if err != nil {
		return err
	}
	wantName := qualifiedDNSName(c.RecordName, c.ZoneName)
	wantBare := normalizeDNSName(c.RecordName)
	for _, set := range sets {
		got := qualifiedDNSName(set.Name, c.ZoneName)
		if got != wantName && normalizeDNSName(set.Name) != wantBare {
			continue
		}
		if len(set.Records) == 0 {
			return fmt.Errorf("解析记录集 %s 没有可保存的记录值", set.ID)
		}
		// 名称匹配到的记录集与配置里保存的 ID 不一致时，一并纠正 ID，
		// 否则后续 UpdateRecordSet 仍会打到一个已不存在的资源上。
		if set.ID != c.RecordsetID {
			c.RecordsetID = set.ID
			if err := s.store.SetDNSFailoverRecordset(ctx, c.ID, c.RecordsetID, c.RecordName); err != nil {
				return err
			}
		}
		if c.RecordName == "" {
			c.RecordName = set.Name
		}
		c.OriginalRecords = set.Records
		c.OriginalTTL = set.TTL
		return s.store.SetDNSFailoverRecords(ctx, c.ID, c.OriginalRecords, c.OriginalTTL)
	}
	return fmt.Errorf("未找到解析记录集 %s（%s），请重新选择解析记录", c.RecordName, c.RecordType)
}

// switchValueFor 返回备用解析期间使用的记录值（用户配置的目标值）。
//
// 暂停解析不使用记录值：它通过华为云 SetRecordSetsStatus 接口把记录集
// 状态置为 DISABLE（见 applyDNSSwitch），记录值原样保留。
func switchValueFor(c *model.DNSFailoverConfig) (string, error) {
	if strings.TrimSpace(c.BackupValue) == "" {
		return "", fmt.Errorf("未配置备用解析目标")
	}
	return strings.TrimSpace(c.BackupValue), nil
}

// switchTTL 是备用解析期间使用的 TTL：
// 统一压到 60 秒，保证切换与恢复能在一分钟内全网生效。
const switchTTL = 60

// applyDNSSwitch 按切换方式修改华为云解析记录。
func (s *Server) applyDNSSwitch(ctx context.Context, c *model.DNSFailoverConfig) error {
	creds, err := s.store.GetDNSCredentials(ctx)
	if err != nil {
		return err
	}
	client := newHuaweiDNSClient(creds)
	// 校验记录集存在并纠正失效的 ID（两种切换方式都需要）。
	if err := s.ensureOriginalRecords(ctx, c, client); err != nil {
		return err
	}
	if c.SwitchMode == model.DNSSwitchPause {
		// 暂停解析走 v2.1 SetRecordSetsStatus 接口把记录集置为 DISABLE：
		// 记录值原样保留，恢复时置回 ENABLE 即可。把 A 记录改成 0.0.0.0
		// 之类的黑洞值会被华为云校验拒绝（DNS.0308 Invalid record set value）。
		if err := client.SetRecordSetStatus(ctx, c.RecordsetID, "DISABLE"); err != nil {
			return err
		}
	} else {
		value, err := switchValueFor(c)
		if err != nil {
			return err
		}
		if err := client.UpdateRecordSet(ctx, c.ZoneID, c.RecordsetID, []string{value}, switchTTL); err != nil {
			return err
		}
	}
	c.LastSwitchAt = time.Now()
	c.SwitchApplied = true
	return nil
}

// restoreDNS 恢复原始解析记录。
func (s *Server) restoreDNS(ctx context.Context, c *model.DNSFailoverConfig) error {
	creds, err := s.store.GetDNSCredentials(ctx)
	if err != nil {
		return err
	}
	client := newHuaweiDNSClient(creds)
	if c.SwitchMode == model.DNSSwitchPause {
		// 暂停解析从未改过记录值，把状态置回 ENABLE 即恢复原解析。
		if err := client.SetRecordSetStatus(ctx, c.RecordsetID, "ENABLE"); err != nil {
			return err
		}
		c.SwitchApplied = false
		c.LastSwitchAt = time.Now()
		return nil
	}
	if len(c.OriginalRecords) == 0 {
		return fmt.Errorf("没有原始解析记录，无法恢复")
	}
	ttl := c.OriginalTTL
	if ttl <= 0 {
		// 老配置没有保存原始 TTL 时回落到 300，避免继续沿用切换时的 60 秒。
		ttl = 300
	}
	if err := client.UpdateRecordSet(ctx, c.ZoneID, c.RecordsetID, c.OriginalRecords, ttl); err != nil {
		return err
	}
	c.SwitchApplied = false
	c.LastSwitchAt = time.Now()
	return nil
}

// evaluateDNSFailover 完成一次检测、判定、切换/恢复，并持久化状态与日志。
func (s *Server) evaluateDNSFailover(ctx context.Context, c *model.DNSFailoverConfig, force bool) error {
	// 当前 ticker 是串行执行的；这里仍显式加锁，避免未来改成并发检测后
	// 同一配置的 LossPct/State/SwitchApplied 被多次评估交叉修改。
	s.dnsEvalMu.Lock()
	defer s.dnsEvalMu.Unlock()
	if !force && c.IntervalSec > 0 && time.Since(c.LastCheckAt) < time.Duration(c.IntervalSec)*time.Second {
		return nil
	}
	res := checkDNSTarget(ctx, c)
	c.LossPct = res.Loss
	c.LastCheckAt = time.Now()
	c.LastError = res.LastError

	if res.Failures > 0 {
		c.ConsecutiveFailures += res.Failures
	} else {
		c.ConsecutiveFailures = 0
	}
	if res.Failures == 0 && lossBelowRecover(c, res.Loss) {
		c.ConsecutiveRecoveries++
	} else {
		c.ConsecutiveRecoveries = 0
	}

	byLoss := c.LossTriggerPct > 0 && res.Loss > c.LossTriggerPct
	byFailures := c.FailThreshold > 0 && c.ConsecutiveFailures >= c.FailThreshold
	trigger := byLoss || byFailures
	switched := false

	if c.State == model.DNSStateNormal {
		if !trigger {
			if err := s.store.UpdateDNSFailoverRuntime(ctx, c, false); err != nil {
				return err
			}
			return nil
		}
		reason := fmt.Sprintf("丢包率 %.2f%% 超过触发阈值 %.2f%%", res.Loss, c.LossTriggerPct)
		if byFailures && !byLoss {
			reason = fmt.Sprintf("连续失败 %d 次达到阈值 %d", c.ConsecutiveFailures, c.FailThreshold)
		}
		c.State = model.DNSStateDisaster
		s.dnsEvent(ctx, c, "触发容灾", reason)
		mode := "暂停解析"
		if c.SwitchMode == model.DNSSwitchBackup {
			mode = "切换至备用解析 " + c.BackupValue
		}
		if err := s.applyDNSSwitch(ctx, c); err != nil {
			c.LastError = err.Error()
			c.SwitchApplied = false
			s.dnsEvent(ctx, c, "切换失败", err.Error())
		} else {
			s.dnsEvent(ctx, c, "切换执行", mode)
			switched = true
		}
	} else {
		if !c.SwitchApplied {
			if err := s.applyDNSSwitch(ctx, c); err != nil {
				c.LastError = err.Error()
				s.dnsEvent(ctx, c, "切换重试失败", err.Error())
			} else {
				c.LastError = ""
				c.SwitchApplied = true
				s.dnsEvent(ctx, c, "切换重试成功", res.Detail)
				switched = true
			}
		}
		recovered := res.Failures == 0 && lossBelowRecover(c, res.Loss) &&
			c.ConsecutiveRecoveries >= c.ConfirmCount
		if recovered {
			if err := s.restoreDNS(ctx, c); err != nil {
				c.LastError = err.Error()
				s.dnsEvent(ctx, c, "恢复失败", err.Error())
			} else {
				confirmed := c.ConsecutiveRecoveries
				c.LastError = ""
				c.State = model.DNSStateNormal
				c.ConsecutiveFailures = 0
				c.ConsecutiveRecoveries = 0
				s.dnsEvent(ctx, c, "容灾解除", fmt.Sprintf("丢包率 %.2f%% 低于恢复阈值 %.2f%%，连续确认 %d 次，已恢复原解析",
					res.Loss, c.LossRecoverPct, confirmed))
				switched = true
			}
		} else if c.SwitchApplied {
			s.dnsEvent(ctx, c, "容灾保持", res.Detail)
		}
	}
	return s.store.UpdateDNSFailoverRuntime(ctx, c, switched)
}

// runDNSFailoverOnce 由后台 ticker 调用，逐配置执行检测。
func (s *Server) runDNSFailoverOnce(ctx context.Context) {
	configs, err := s.store.ListEnabledDNSFailoverConfigs(ctx)
	if err != nil {
		s.log.Printf("查询 DNS 容灾配置失败: %v", err)
		return
	}
	for i := range configs {
		if ctx.Err() != nil {
			return
		}
		c := &configs[i]
		if c.CheckMethod == "" || c.CheckTarget == "" {
			continue
		}
		if err := s.evaluateDNSFailover(ctx, c, false); err != nil {
			s.log.Printf("DNS 容灾检测失败 %s: %v", dnsConfigDisplayName(c), err)
		}
	}
}
