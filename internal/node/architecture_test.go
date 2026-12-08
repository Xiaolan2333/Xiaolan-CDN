package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNodeHasNoOutboundMasterCalls 是架构守护测试：
// 节点侧代码不允许引用主控地址或主控 API 路径。
//
// 设计要求是「主控 → 节点」单向通信：所有信息交换都由主控调用节点管理面完成，
// 节点不得主动连接主控。若有人重新引入节点出站请求，这里会直接失败。
func TestNodeHasNoOutboundMasterCalls(t *testing.T) {
	// 仅检查非测试源码，避免测试文件里的注释误伤。
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// 允许出现的标记：这些是节点管理面自己的路由，不是出站调用。
	forbidden := []string{
		"MasterURL",              // 已删除的配置字段
		"CDN_MASTER_URL",         // 已废弃的环境变量
		"/api/v1/nodes/register", // 旧的节点注册接口
		"/api/v1/nodes/",         // 旧的心跳/日志接口
		"/api/v1/config",         // 旧的配置拉取接口
		"api/v1/acme/challenge",  // 旧的挑战回源
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, bad := range forbidden {
			if strings.Contains(text, bad) {
				t.Errorf("%s 中出现节点出站调用标记 %q：节点不允许主动请求主控", name, bad)
			}
		}
	}
}

// TestNodeConfigHasNoMasterURL 确认节点配置结构不再包含主控地址字段。
func TestNodeConfigHasNoMasterURL(t *testing.T) {
	// config.Node 的 JSON 序列化里不应出现 CDN 主控地址相关键。
	// 这里通过反射字段名做粗粒度检查，避免直接依赖结构体字段列表。
	raw, err := os.ReadFile("../config/config.go")
	if err != nil {
		t.Skip("跳过：无法读取 config 包源码")
	}
	text := string(raw)
	// 定位 Node 结构体段落
	idx := strings.Index(text, "type Node struct")
	if idx < 0 {
		t.Fatal("未找到 Node 结构体")
	}
	section := text[idx:]
	if end := strings.Index(section, "\n}"); end > 0 {
		section = section[:end]
	}
	if strings.Contains(section, "MasterURL") {
		t.Fatal("config.Node 不应再包含 MasterURL 字段（节点不主动连接主控）")
	}
}
