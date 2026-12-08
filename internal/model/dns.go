package model

import "time"

// DNS 检测方式。
const (
	DNSCheckTCPing = "TCPING"
	DNSCheckICMP   = "ICMP"
	DNSCheckHTTP   = "HTTP"
)

// DNS 切换方式。
const (
	DNSSwitchPause  = "pause"
	DNSSwitchBackup = "backup"
)

// DNS 容灾状态。
const (
	DNSStateNormal   = "normal"
	DNSStateDisaster = "disaster"
)

// DNSCredentials 是华为云 DNS 的 AK/SK 配置。
//
// 公网域名是全局资源，官方文档要求固定在国际站 ap-southeast-3（亚太-新加坡）
// 区域调用，选错区域会出现查询为空或创建失败。因此区域与端点都由服务端
// 固定，不对外开放配置，只保留 AK / SK 两项。
type DNSCredentials struct {
	AK string `json:"ak"`
	SK string `json:"sk"`
}

// DNSZone 是华为云 DNS 控制台可见的二级域名。
type DNSZone struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Status      string    `json:"status"`
	RecordCount int       `json:"record_count"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DNSRecordSet 是华为云 DNS 的解析记录集。
type DNSRecordSet struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     int      `json:"ttl"`
	Status  string   `json:"status"`
	Line    string   `json:"line"`
}

// DNSBackupTarget 是可下拉选择的备用解析目标。
type DNSBackupTarget struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
}

// DNSFailoverConfig 是单个域名/记录集的容灾配置与当前状态。
type DNSFailoverConfig struct {
	ID                    int64     `json:"id"`
	Name                  string    `json:"name"`
	Enabled               bool      `json:"enabled"`
	ZoneID                string    `json:"zone_id"`
	ZoneName              string    `json:"zone_name"`
	RecordsetID           string    `json:"recordset_id"`
	RecordName            string    `json:"record_name"`
	RecordType            string    `json:"record_type"`
	OriginalRecords       []string  `json:"original_records"`
	OriginalTTL           int       `json:"original_ttl"`
	CheckMethod           string    `json:"check_method"`
	CheckTarget           string    `json:"check_target"`
	CheckPort             int       `json:"check_port"`
	CheckPath             string    `json:"check_path"`
	TimeoutMS             int       `json:"timeout_ms"`
	IntervalSec           int       `json:"interval_sec"`
	FailThreshold         int       `json:"fail_threshold"`
	LossTriggerPct        float64   `json:"loss_trigger_pct"`
	LossRecoverPct        float64   `json:"loss_recover_pct"`
	SampleCount           int       `json:"sample_count"`
	ConfirmCount          int       `json:"confirm_count"`
	SwitchMode            string    `json:"switch_mode"`
	BackupTargetID        int64     `json:"backup_target_id"`
	BackupValue           string    `json:"backup_value"`
	SwitchApplied         bool      `json:"switch_applied"`
	State                 string    `json:"state"`
	LossPct               float64   `json:"loss_pct"`
	ConsecutiveFailures   int       `json:"consecutive_failures"`
	ConsecutiveRecoveries int       `json:"consecutive_recoveries"`
	LastCheckAt           time.Time `json:"last_check_at"`
	LastSwitchAt          time.Time `json:"last_switch_at"`
	LastError             string    `json:"last_error"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// DNSEvent 是容灾检测、切换与恢复的日志条目。
type DNSEvent struct {
	ID        int64     `json:"id"`
	ConfigID  int64     `json:"config_id"`
	Domain    string    `json:"domain"`
	State     string    `json:"state"`
	Event     string    `json:"event"`
	Detail    string    `json:"detail"`
	LossPct   float64   `json:"loss_pct"`
	CreatedAt time.Time `json:"created_at"`
}
