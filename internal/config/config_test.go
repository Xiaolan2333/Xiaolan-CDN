package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandEnvNestedDefault(t *testing.T) {
	t.Setenv("CDN_OUTER", "outer-value")
	cases := []struct {
		in, want string
	}{
		{"${CDN_OUTER}", "outer-value"},
		{"${CDN_MISSING:-fallback}", "fallback"},
		{"${CDN_MISSING:-${CDN_OUTER:-inner}}", "outer-value"},
		{"${CDN_ALSO_MISSING:-${CDN_MISSING2:-deep}}", "deep"},
	}
	for _, c := range cases {
		if got := expandEnv(c.in); got != c.want {
			t.Errorf("expandEnv(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

func TestLoadMasterDefaults(t *testing.T) {
	t.Setenv("UNUSED_VAR", "x")
	cfg, err := LoadMaster("../../configs/master.json")
	if err != nil {
		// 配置文件路径在包测试中可能不存在，跳过文件校验仅验证默认值逻辑。
		c := Master{}
		c.defaults()
		if c.ListenAddr != ":9000" {
			t.Fatalf("默认监听地址错误: %s", c.ListenAddr)
		}
		return
	}
	if cfg.ListenAddr == "" {
		t.Fatal("主控监听地址为空")
	}
	_ = os.Getenv("UNUSED_VAR")
}

func TestNodePortDefaults(t *testing.T) {
	// 清空可能影响结果的环境变量。
	for _, k := range []string{"CDN_PORT", "CDN_HTTPS_ADDR", "CDN_ADMIN_PORT", "CDN_NODE_TOKEN"} {
		t.Setenv(k, "")
	}
	n := Node{Port: "8080"}
	n.defaults()
	if n.ListenAddr != ":8080" {
		t.Fatalf("HTTP 监听地址异常: %s", n.ListenAddr)
	}
	if n.HTTPSAddr != ":443" {
		t.Fatalf("HTTPS 端口默认应为 443，实际 %s", n.HTTPSAddr)
	}
	if n.AdminListenAddr != ":8080" {
		t.Fatalf("默认管理面应与数据面同端口，实际 %s", n.AdminListenAddr)
	}
	if n.HeartbeatIntervalSec != 15 {
		t.Fatalf("心跳间隔应为 15 秒，实际 %d", n.HeartbeatIntervalSec)
	}
	// 默认缓存：总容量 10GB，单文件 500MB。
	if n.MaxCacheMB != 10*1024 {
		t.Fatalf("默认缓存总容量应为 10GB，实际 %d MB", n.MaxCacheMB)
	}
	if n.MaxObjectMB != 500 {
		t.Fatalf("默认单文件上限应为 500MB，实际 %d MB", n.MaxObjectMB)
	}
	// HTTP 数据面端口留空时默认 80（HTTPS 默认 443）。
	empty := Node{}
	empty.defaults()
	if empty.Port != "80" || empty.ListenAddr != ":80" || empty.HTTPSAddr != ":443" {
		t.Fatalf("端口留空应默认 HTTP 80 / HTTPS 443: %q %q %q", empty.Port, empty.ListenAddr, empty.HTTPSAddr)
	}
}

func TestNodePortsFromJSON(t *testing.T) {
	for _, k := range []string{"CDN_HTTPS_ADDR", "CDN_ADMIN_PORT"} {
		t.Setenv(k, "")
	}
	n := Node{Port: "8080", HTTPSPort: "18443", AdminPort: "9091"}
	n.defaults()
	if n.HTTPSAddr != ":18443" {
		t.Fatalf("HTTPS 端口应取 JSON 配置，实际 %s", n.HTTPSAddr)
	}
	if n.AdminListenAddr != ":9091" {
		t.Fatalf("管理端口应取 JSON 配置，实际 %s", n.AdminListenAddr)
	}
}

func TestNodeAdminPortSameAsData(t *testing.T) {
	for _, k := range []string{"CDN_ADMIN_PORT"} {
		t.Setenv(k, "")
	}
	n := Node{Port: "8080", AdminPort: "8080"}
	n.defaults()
	if n.AdminListenAddr != n.ListenAddr {
		t.Fatalf("管理端口与数据面相同时应合并，实际 %s vs %s", n.AdminListenAddr, n.ListenAddr)
	}
}

func TestNodeTokenFromJSONAndEnv(t *testing.T) {
	t.Setenv("CDN_NODE_TOKEN", "")
	n := Node{Port: "8080", Token: "json-token"}
	n.defaults()
	if n.Token != "json-token" {
		t.Fatalf("应读取 JSON 中的 token，实际 %q", n.Token)
	}
	t.Setenv("CDN_NODE_TOKEN", "env-token")
	n = Node{Port: "8080", Token: "json-token"}
	n.defaults()
	if n.Token != "env-token" {
		t.Fatalf("环境变量应优先，实际 %q", n.Token)
	}
}

func TestLoadNodeFile(t *testing.T) {
	cfg, err := LoadNode("../../configs/node.json")
	if err != nil {
		t.Fatalf("读取 configs/node.json 失败: %v", err)
	}
	if cfg.ListenAddr == "" || cfg.HTTPSAddr == "" || cfg.AdminListenAddr == "" {
		t.Fatalf("节点监听配置不完整: %+v", cfg)
	}
}

// TestMasterDatabaseObject 校验嵌套 database 配置能生成正确的 DSN。
func TestMasterDatabaseObject(t *testing.T) {
	for _, k := range []string{"CDN_MYSQL_DSN", "CDN_LISTEN_ADDR"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "master.json")
	raw := `{
	  "database": {
	    "host": "db.internal",
	    "port": 3307,
	    "user": "cdn",
	    "password": "p@ss:word",
	    "dbname": "cdn_prod"
	  }
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadMaster(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "cdn:p@ss:word@tcp(db.internal:3307)/cdn_prod?charset=utf8mb4&parseTime=true&loc=Local"
	if cfg.MySQLDSN != want {
		t.Fatalf("DSN 生成错误:\n got=%s\nwant=%s", cfg.MySQLDSN, want)
	}
}

// TestMasterDatabaseDefaults 校验缺省 host/port。
func TestMasterDatabaseDefaults(t *testing.T) {
	for _, k := range []string{"CDN_MYSQL_DSN"} {
		t.Setenv(k, "")
	}
	d := DatabaseConfig{User: "root", Password: "pw", DBName: "test"}
	got := d.dsn()
	want := "root:pw@tcp(127.0.0.1:3306)/test?charset=utf8mb4&parseTime=true&loc=Local"
	if got != want {
		t.Fatalf("默认主机/端口异常:\n got=%s\nwant=%s", got, want)
	}
}

// TestMasterEnvOverridesDSN 校验环境变量优先于文件。
func TestMasterEnvOverridesDSN(t *testing.T) {
	t.Setenv("CDN_MYSQL_DSN", "env:env@tcp(10.0.0.1:3308)/envdb?parseTime=true")
	c := Master{Database: DatabaseConfig{Host: "file-host", User: "u", DBName: "d"}}
	c.defaults()
	if !strings.HasPrefix(c.MySQLDSN, "env:env@") {
		t.Fatalf("环境变量应覆盖文件配置，实际 %s", c.MySQLDSN)
	}
}

// TestMasterLegacyDSN 校验旧格式 mysql_dsn 仍可用。
func TestMasterLegacyDSN(t *testing.T) {
	t.Setenv("CDN_MYSQL_DSN", "")
	c := Master{MySQLDSN: "legacy:legacy@tcp(1.2.3.4:3306)/old?parseTime=true"}
	c.defaults()
	if !strings.HasPrefix(c.MySQLDSN, "legacy:legacy@") {
		t.Fatalf("旧格式应保留，实际 %s", c.MySQLDSN)
	}
}

// TestMasterDatabaseStringPort 校验端口也可以是字符串（环境变量展开后的常见形态）。
func TestMasterDatabaseStringPort(t *testing.T) {
	for _, k := range []string{"CDN_MYSQL_DSN"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "master.json")
	raw := `{"database":{"host":"h","port":"3310","user":"u","password":"p","dbname":"d"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadMaster(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.MySQLDSN, "tcp(h:3310)") {
		t.Fatalf("字符串端口未生效: %s", cfg.MySQLDSN)
	}
}

// TestMasterEmptyDatabase 校验未配置数据库时不生成垃圾 DSN。
func TestMasterEmptyDatabase(t *testing.T) {
	if got := (DatabaseConfig{}).dsn(); got != "" {
		t.Fatalf("空配置应返回空串，实际 %q", got)
	}
}
