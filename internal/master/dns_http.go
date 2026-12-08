package master

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func maskDNSSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 6 {
		return strings.Repeat("*", len(s))
	}
	return s[:3] + "***" + s[len(s)-3:]
}

type dnsConfigInput struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	ZoneID          string   `json:"zone_id"`
	ZoneName        string   `json:"zone_name"`
	RecordsetID     string   `json:"recordset_id"`
	RecordName      string   `json:"record_name"`
	RecordType      string   `json:"record_type"`
	OriginalRecords []string `json:"original_records"`
	OriginalTTL     int      `json:"original_ttl"`
	CheckMethod     string   `json:"check_method"`
	CheckTarget     string   `json:"check_target"`
	CheckPort       int      `json:"check_port"`
	CheckPath       string   `json:"check_path"`
	TimeoutMS       int      `json:"timeout_ms"`
	IntervalSec     int      `json:"interval_sec"`
	FailThreshold   int      `json:"fail_threshold"`
	LossTriggerPct  float64  `json:"loss_trigger_pct"`
	LossRecoverPct  float64  `json:"loss_recover_pct"`
	SampleCount     int      `json:"sample_count"`
	ConfirmCount    int      `json:"confirm_count"`
	SwitchMode      string   `json:"switch_mode"`
	BackupTargetID  int64    `json:"backup_target_id"`
}

func validDNSCheckMethod(m string) bool {
	return m == model.DNSCheckTCPing || m == model.DNSCheckICMP || m == model.DNSCheckHTTP
}

// applyDNSConfigInput 校验并叠加请求字段。
func (s *Server) applyDNSConfigInput(ctx context.Context, in dnsConfigInput, c *model.DNSFailoverConfig) error {
	if strings.TrimSpace(in.Name) == "" {
		return errors.New("配置名称必填")
	}
	if strings.TrimSpace(in.ZoneID) == "" || strings.TrimSpace(in.RecordsetID) == "" || strings.TrimSpace(in.RecordName) == "" {
		return errors.New("请先拉取并选择华为云域名与解析记录")
	}
	if !validDNSCheckMethod(in.CheckMethod) {
		return errors.New("检测方式必须是 TCPING / ICMP / HTTP")
	}
	if strings.TrimSpace(in.CheckTarget) == "" {
		return errors.New("检测目标必填")
	}
	if in.TimeoutMS < 100 || in.TimeoutMS > 60000 {
		return errors.New("超时时间需在 100 ~ 60000 毫秒之间")
	}
	if in.IntervalSec < 1 || in.IntervalSec > 3600 {
		return errors.New("检测间隔需在 1 ~ 3600 秒之间")
	}
	if in.FailThreshold < 1 || in.FailThreshold > 100 {
		return errors.New("失败切换阈值需在 1 ~ 100 之间")
	}
	if in.LossTriggerPct < 0 || in.LossTriggerPct > 100 || in.LossRecoverPct < 0 || in.LossRecoverPct > 100 {
		return errors.New("丢包率阈值需在 0 ~ 100 之间")
	}
	if in.LossTriggerPct > 0 && in.LossRecoverPct >= in.LossTriggerPct {
		return errors.New("恢复阈值必须低于触发阈值，避免状态抖动")
	}
	if in.SampleCount < 1 || in.SampleCount > 20 {
		return errors.New("采样次数需在 1 ~ 20 之间")
	}
	if in.ConfirmCount < 1 || in.ConfirmCount > 20 {
		return errors.New("恢复确认次数需在 1 ~ 20 之间")
	}
	if in.SwitchMode != model.DNSSwitchPause && in.SwitchMode != model.DNSSwitchBackup {
		return errors.New("切换方式必须是 pause 或 backup")
	}
	port := in.CheckPort
	if port == 0 {
		port = 80
	}
	if port < 1 || port > 65535 {
		return errors.New("检测端口需在 1 ~ 65535 之间")
	}
	path := in.CheckPath
	if path == "" {
		path = "/"
	}
	recordType := strings.ToUpper(strings.TrimSpace(in.RecordType))
	if recordType == "" {
		recordType = "A"
	}
	// NS / SOA 是系统默认记录集，华为云不允许修改，
	// 选中它们做容灾必然在触发时失败，这里提前拒绝。
	if recordType == "NS" || recordType == "SOA" {
		return errors.New("NS / SOA 是系统记录，不能用于容灾，请选择 A / AAAA / CNAME 记录")
	}
	backupValue := c.BackupValue
	if in.SwitchMode == model.DNSSwitchBackup {
		if in.BackupTargetID <= 0 {
			return errors.New("切换至备用解析时请选择备用解析对象")
		}
		targets, err := s.store.ListDNSBackupTargets(ctx)
		if err != nil {
			return err
		}
		found := false
		for _, t := range targets {
			if t.ID == in.BackupTargetID {
				backupValue = t.Value
				found = true
				break
			}
		}
		if !found {
			return errors.New("所选备用解析对象不存在")
		}
	}

	c.Name = strings.TrimSpace(in.Name)
	c.Enabled = in.Enabled
	c.ZoneID = strings.TrimSpace(in.ZoneID)
	c.ZoneName = strings.TrimSuffix(strings.TrimSpace(in.ZoneName), ".")
	c.RecordsetID = strings.TrimSpace(in.RecordsetID)
	c.RecordName = strings.TrimSuffix(strings.TrimSpace(in.RecordName), ".")
	c.RecordType = recordType
	if len(in.OriginalRecords) > 0 {
		c.OriginalRecords = in.OriginalRecords
		if in.OriginalTTL > 0 {
			c.OriginalTTL = in.OriginalTTL
		}
	}
	c.CheckMethod = in.CheckMethod
	c.CheckTarget = strings.TrimSpace(in.CheckTarget)
	c.CheckPort = port
	c.CheckPath = path
	c.TimeoutMS = in.TimeoutMS
	c.IntervalSec = in.IntervalSec
	c.FailThreshold = in.FailThreshold
	c.LossTriggerPct = in.LossTriggerPct
	c.LossRecoverPct = in.LossRecoverPct
	c.SampleCount = in.SampleCount
	c.ConfirmCount = in.ConfirmCount
	c.SwitchMode = in.SwitchMode
	c.BackupTargetID = in.BackupTargetID
	c.BackupValue = backupValue
	return nil
}

func (s *Server) getDNSCredentials(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.GetDNSCredentials(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// AK 不脱敏（前端会回传该值保存，脱敏后回传会覆盖真实 AK）；
	// SK 脱敏由 putDNSCredentials 识别 *** 后保留原值。
	c.SK = maskDNSSecret(c.SK)
	cname, _ := s.store.GetMeta(r.Context(), "default_cname")
	if strings.TrimSpace(cname) == "" {
		cname = DefaultCNAMEAccess
	}
	writeJSON(w, http.StatusOK, map[string]any{"ak": c.AK, "sk": c.SK, "default_cname": cname})
}

func (s *Server) putDNSCredentials(w http.ResponseWriter, r *http.Request) {
	// DefaultCNAME 是 CNAME 接入地址（站点把解析 CNAME 指到这里），
	// 与凭据在同一个设置页保存，存放于独立的 sys_meta.default_cname。
	var in struct {
		model.DNSCredentials
		DefaultCNAME string `json:"default_cname"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in.AK = strings.TrimSpace(in.AK)
	current, err := s.store.GetDNSCredentials(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if in.AK == "" {
		in.AK = current.AK
	}
	if in.SK == "" || strings.Contains(in.SK, "***") {
		in.SK = current.SK
	}
	if err := s.store.SaveDNSCredentials(r.Context(), in.DNSCredentials); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.SetMeta(r.Context(), "default_cname", strings.TrimSpace(in.DefaultCNAME)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 华为云 DNS 凭据已更新（区域固定 %s）", defaultHuaweiDNSRegion)
	writeJSON(w, http.StatusOK, map[string]any{
		"ak": in.AK, "sk": maskDNSSecret(in.SK), "default_cname": strings.TrimSpace(in.DefaultCNAME),
	})
}

func (s *Server) clearDNSCredentials(w http.ResponseWriter, r *http.Request) {
	// 顺带清掉历史遗留的 endpoint / region 配置项。
	if err := s.store.ClearDNSCredentials(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 华为云 DNS 凭据已清空")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) pullDNSZones(w http.ResponseWriter, r *http.Request) {
	creds, err := s.store.GetDNSCredentials(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if creds.AK == "" || creds.SK == "" {
		writeErr(w, http.StatusBadRequest, "请先在上方保存华为云 AK / SK")
		return
	}
	zones, err := newHuaweiDNSClient(creds).ListZones(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := s.store.SaveDNSZones(r.Context(), zones); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 已拉取华为云 DNS 域名 %d 个", len(zones))
	writeJSON(w, http.StatusOK, map[string]any{"zones": zones})
}

func (s *Server) getDNSZones(w http.ResponseWriter, r *http.Request) {
	zones, err := s.store.ListDNSZones(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": zones})
}

func (s *Server) listDNSRecordSets(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ZoneID string `json:"zone_id"`
		Name   string `json:"name"`
		Type   string `json:"type"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.ZoneID) == "" {
		writeErr(w, http.StatusBadRequest, "请先选择华为云域名")
		return
	}
	creds, err := s.store.GetDNSCredentials(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if creds.AK == "" || creds.SK == "" {
		writeErr(w, http.StatusBadRequest, "请先保存华为云 AK / SK")
		return
	}
	sets, err := newHuaweiDNSClient(creds).ListRecordSets(r.Context(), req.ZoneID, req.Name, req.Type)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recordsets": sets})
}

func (s *Server) createDNSBackup(w http.ResponseWriter, r *http.Request) {
	var in model.DNSBackupTarget
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.Value) == "" {
		writeErr(w, http.StatusBadRequest, "名称与解析目标必填")
		return
	}
	if strings.TrimSpace(in.Type) == "" {
		in.Type = "A"
	}
	if err := s.store.CreateDNSBackupTarget(r.Context(), &in); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 新增备用解析 %s -> %s", in.Name, in.Value)
	writeJSON(w, http.StatusCreated, in)
}

func (s *Server) listDNSBackups(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDNSBackupTargets(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": items})
}

func (s *Server) deleteDNSBackup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.DeleteDNSBackupTarget(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) listDNSConfigs(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListDNSFailoverConfigs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configs": items})
}

func (s *Server) createDNSConfig(w http.ResponseWriter, r *http.Request) {
	var in dnsConfigInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c := model.DNSFailoverConfig{State: model.DNSStateNormal}
	if err := s.applyDNSConfigInput(r.Context(), in, &c); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.CreateDNSFailoverConfig(r.Context(), &c); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 新增容灾配置 %s", c.Name)
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) updateDNSConfig(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.store.GetDNSFailoverConfig(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "配置不存在")
		return
	}
	var in dnsConfigInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyDNSConfigInput(r.Context(), in, &c); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdateDNSFailoverConfig(r.Context(), &c); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 更新容灾配置 %s", c.Name)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) deleteDNSConfig(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.DeleteDNSFailoverConfig(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Printf("[dns] 删除容灾配置 %d", id)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) checkDNSConfig(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := s.store.GetDNSFailoverConfig(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "配置不存在")
		return
	}
	if err := s.evaluateDNSFailover(r.Context(), &c, true); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) listDNSEvents(w http.ResponseWriter, r *http.Request) {
	events, err := s.store.ListDNSEvents(r.Context(), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
