// Package config 提供极简 JSON 配置加载（支持 ${ENV_VAR} 环境变量展开）。
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// expandEnv 展开 ${VAR} 与 ${VAR:-默认值}，支持默认值中嵌套变量。
func expandEnv(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); {
		rel := strings.Index(raw[i:], "${")
		if rel < 0 {
			b.WriteString(raw[i:])
			break
		}
		start := i + rel
		b.WriteString(raw[i:start])

		depth, j := 1, start+2
		for ; j < len(raw) && depth > 0; j++ {
			if raw[j] == '{' && j > start && raw[j-1] == '$' {
				depth++
			} else if raw[j] == '}' {
				depth--
			}
		}
		if depth != 0 {
			b.WriteString(raw[start:])
			break
		}
		expr := raw[start+2 : j-1]
		name, def := expr, ""
		if idx := strings.Index(expr, ":-"); idx >= 0 {
			name, def = expr[:idx], expr[idx+2:]
		}
		if val, ok := os.LookupEnv(strings.TrimSpace(name)); ok {
			b.WriteString(val)
		} else if def != "" {
			b.WriteString(expandEnv(def))
		} else {
			b.WriteString("${" + expr + "}")
		}
		i = j
	}
	return b.String()
}

// Load 读取 JSON 配置文件，展开环境变量后反序列化到 v。
func Load(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取配置 %s: %w", path, err)
	}
	expanded := expandEnv(string(raw))
	if err := json.Unmarshal([]byte(expanded), v); err != nil {
		return fmt.Errorf("解析配置 %s: %w", path, err)
	}
	return nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// DatabaseConfig 是 MySQL 连接参数。
// 各字段支持 ${ENV} 展开，便于用环境变量注入密码等敏感信息。
// Port 用 flexibleInt 接收：允许 JSON 中写数字 3306 或字符串 "3306"，
// 这样 `${CDN_DB_PORT}` 展开后无论带不带引号都能解析。
type DatabaseConfig struct {
	Host     string      `json:"host"`
	Port     flexibleInt `json:"port"`
	User     string      `json:"user"`
	Password string      `json:"password"`
	DBName   string      `json:"dbname"`
}

// flexibleInt 是能同时解析 JSON 数字与数字字符串的整数类型。
type flexibleInt int

func (f *flexibleInt) UnmarshalJSON(raw []byte) error {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("端口必须是数字: %w", err)
	}
	*f = flexibleInt(n)
	return nil
}

// dsn 组合成 go-sql-driver/mysql 的连接串。
// 仍保留 parseTime=true（读取 DATETIME 到 time.Time 必需）。
// 未配置任何字段时返回空串，交由调用方报"mysql 配置缺失"。
func (d DatabaseConfig) dsn() string {
	if d.Host == "" && d.User == "" && d.DBName == "" {
		return ""
	}
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := int(d.Port)
	if port <= 0 {
		port = 3306
	}
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=true&loc=Local",
		d.User, d.Password, host, port, d.DBName)
}

// Master 配置文件只包含数据库连接信息，其余设置均存于数据库 meta 表。
//
// 推荐写法：
//
//	{
//	  "database": { "host": "127.0.0.1", "port": 3306, "user": "root",
//	                "password": "secret", "dbname": "xiaolan-cdn" }
//	}
//
// 兼容旧写法 `{"mysql_dsn": "..."}`；环境变量 CDN_MYSQL_DSN 优先级最高。
type Master struct {
	Database   DatabaseConfig `json:"database"`
	MySQLDSN   string         `json:"mysql_dsn,omitempty"` // 旧格式，可选
	ListenAddr string         `json:"-"`                   // 来自 CDN_LISTEN_ADDR，默认 :9000
}

func (m *Master) defaults() {
	// DSN 优先级：CDN_MYSQL_DSN > 旧字段 mysql_dsn > database 对象。
	switch {
	case os.Getenv("CDN_MYSQL_DSN") != "":
		m.MySQLDSN = os.Getenv("CDN_MYSQL_DSN")
	case m.MySQLDSN != "":
		// 保留旧格式配置
	default:
		m.MySQLDSN = m.Database.dsn()
	}
	m.ListenAddr = envOr("CDN_LISTEN_ADDR", ":9000")
}

// LoadMaster 读取主控配置。
func LoadMaster(path string) (Master, error) {
	var c Master
	if err := Load(path, &c); err != nil {
		return c, err
	}
	c.defaults()
	return c, nil
}

// Node 配置。
// 端口均可直接写在 JSON 中；留空时按默认规则派生或读取环境变量。
type Node struct {
	// ID 是节点 ID，必须与主控「节点控制 → 添加节点」中创建的 ID 一致。
	// 留空时使用数据目录下 node.id 中持久化的随机 ID（适合由主控预先生成并下发）。
	// 环境变量 CDN_NODE_ID 优先。
	ID string `json:"id"`
	// Port 是 HTTP 数据面端口（也用于派生默认的数据目录）。
	Port string `json:"port"`
	// HTTPSPort 是 HTTPS / HTTP3 数据面端口，留空默认 Port+10000。
	HTTPSPort string `json:"https_port"`
	// AdminPort 是管理面（/_admin/）端口，留空表示与 HTTP 数据面同端口。
	AdminPort string `json:"admin_port"`
	// Token 是节点通信令牌，可直接写在 JSON 中；环境变量 CDN_NODE_TOKEN 优先。
	Token string `json:"token"`

	// 以下字段均为派生值，不写入配置文件。
	AdvertiseAddr           string
	ListenAddr              string
	AdminListenAddr         string
	DataDir                 string
	HTTPSAddr               string
	Name                    string
	Region                  string
	MaxCacheMB              int64
	MaxObjectMB             int64
	OriginTimeoutSec        int
	HeartbeatIntervalSec    int
	StaleWhileRevalidateSec int
}

func (n *Node) defaults() {
	// 节点 ID：环境变量优先，其次读取 JSON 中的 id 字段。
	// 都为空时由 LoadOrCreateNodeID 使用数据目录中持久化的随机 ID。
	if env := os.Getenv("CDN_NODE_ID"); env != "" {
		n.ID = env
	}
	if n.Port == "" {
		n.Port = envOr("CDN_PORT", "80")
	}
	// 令牌：环境变量优先，其次读取 JSON 中的 token 字段。
	if env := os.Getenv("CDN_NODE_TOKEN"); env != "" {
		n.Token = env
	}
	port := n.Port
	ip := envOr("CDN_IP", "127.0.0.1")
	n.ListenAddr = ":" + port
	n.AdvertiseAddr = envOr("CDN_ADVERTISE_ADDR", ip+":"+port)
	n.DataDir = envOr("CDN_DATA_DIR", "./data/node-"+port)
	n.Name = envOr("CDN_NODE_NAME", "node-"+port)
	n.Region = envOr("CDN_REGION", "")

	// 管理端口：JSON > 环境变量 > 与数据面同端口。
	adminPort := strings.TrimPrefix(strings.TrimSpace(n.AdminPort), ":")
	if adminPort == "" {
		adminPort = strings.TrimPrefix(strings.TrimSpace(os.Getenv("CDN_ADMIN_PORT")), ":")
	}
	if adminPort == "" || adminPort == port {
		n.AdminListenAddr = n.ListenAddr
	} else {
		n.AdminListenAddr = ":" + adminPort
	}

	// HTTPS/HTTP3 端口：JSON > 环境变量 > 默认 443。
	httpsPort := strings.TrimPrefix(strings.TrimSpace(n.HTTPSPort), ":")
	if httpsPort == "" {
		httpsPort = strings.TrimPrefix(strings.TrimSpace(os.Getenv("CDN_HTTPS_ADDR")), ":")
	}
	if httpsPort == "" {
		httpsPort = "443"
	}
	n.HTTPSAddr = ":" + httpsPort

	n.MaxCacheMB = 10 * 1024
	n.MaxObjectMB = 500
	n.OriginTimeoutSec = 10
	n.HeartbeatIntervalSec = 15
	n.StaleWhileRevalidateSec = 86400
	// HTTP/3 默认开启，不再提供开关。
}

// LoadNode 读取节点配置并派生所有运行参数。
func LoadNode(path string) (Node, error) {
	var c Node
	if err := Load(path, &c); err != nil {
		return c, err
	}
	c.defaults()
	return c, nil
}
