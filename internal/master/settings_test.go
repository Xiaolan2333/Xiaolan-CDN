package master

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func columnCount(cols string) int {
	cols = strings.TrimSpace(cols)
	if cols == "" {
		return 0
	}
	return strings.Count(cols, ",") + 1
}

// TestSettingsUpsertShape 直接校验生产 SQL 的列数、占位符数量与参数数量一致。
// 该用例用于防止新增设置列时遗漏占位符，导致 MySQL 1136
// Column count doesn't match value count at row 1。
func TestSettingsUpsertShape(t *testing.T) {
	st := model.DefaultDomainSettings()
	query := settingsUpsertQuery()

	cols := columnCount(settingsColumns)

	valuesStart := strings.Index(query, "VALUES")
	valuesEnd := strings.Index(query, "ON DUPLICATE")
	if valuesStart < 0 || valuesEnd < 0 {
		t.Fatal("SQL 结构异常：缺少 VALUES 或 ON DUPLICATE 子句")
	}
	valuesPart := query[valuesStart+len("VALUES") : valuesEnd]
	placeholders := strings.Count(valuesPart, "?")
	args := len(settingsArgs(1, st, []byte("{}"), []byte("{}")))

	if placeholders != cols+1 {
		t.Fatalf("占位符 %d 个，应为列数 %d + domain_id 1 个", placeholders, cols)
	}
	if args != placeholders {
		t.Fatalf("参数 %d 个，与占位符 %d 个不一致", args, placeholders)
	}
}

// TestSettingsColumnsMatchScan 校验 SELECT 列数与 scanSettings 的接收字段个数一致。
// settingsArgs 的长度即扫描字段数，这里直接对比，避免每加列都要改测试常量。
func TestSettingsColumnsMatchScan(t *testing.T) {
	if got, want := columnCount(settingsColumns), len(settingsArgs(1, model.DefaultDomainSettings(), nil, nil))-1; got != want {
		t.Fatalf("scanSettings 期望 %d 列，实际 settingsColumns 定义了 %d 列", want, got)
	}
}

// schemaTableColumns 从内嵌 schema.sql 中解析指定表的列名。
func schemaTableColumns(t *testing.T, table string) map[string]bool {
	t.Helper()
	raw, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)CREATE TABLE IF NOT EXISTS ` + table + ` \((.*?)\) ENGINE`)
	m := re.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("schema.sql 中找不到表 %s", table)
	}
	cols := map[string]bool{}
	for _, line := range strings.Split(m[1], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "--") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.ToLower(fields[0])
		switch name {
		case "primary", "unique", "key", "index", "constraint", "fulltext":
			continue
		}
		cols[name] = true
	}
	return cols
}

// TestSettingsColumnsExistInSchema 校验 settingsColumns 引用的每一列都在 schema.sql
// 的 cdn_settings 定义中。scanSettings 使用显式列名 SELECT，列缺失会让 MySQL
// 直接报 1054 Unknown column，全部域名设置读取失败。
func TestSettingsColumnsExistInSchema(t *testing.T) {
	cols := schemaTableColumns(t, "cdn_settings")
	for _, col := range strings.Split(settingsColumns, ",") {
		col = strings.TrimSpace(col)
		if col == "" {
			continue
		}
		if !cols[col] {
			t.Errorf("cdn_settings 缺少列 %q（schema.sql 未定义）", col)
		}
	}
}

// TestSettingsMigrationCoversSchema 校验 schema.sql 中 cdn_settings 的每一列
// 都出现在增量迁移列表中（domain_id 是主键，无需迁移）。
// 否则老库升级后 CREATE TABLE IF NOT EXISTS 不会补列，SELECT 直接失败。
func TestSettingsMigrationCoversSchema(t *testing.T) {
	raw, err := os.ReadFile("store.go")
	if err != nil {
		t.Fatal(err)
	}
	migrated := map[string]bool{}
	for _, m := range regexp.MustCompile(`\{"cdn_settings", "([a-z0-9_]+)"`).FindAllStringSubmatch(string(raw), -1) {
		migrated[m[1]] = true
	}
	for col := range schemaTableColumns(t, "cdn_settings") {
		if col == "domain_id" {
			continue
		}
		if !migrated[col] {
			t.Errorf("cdn_settings.%s 在 schema.sql 中存在，但 migrate 未包含它的增量迁移", col)
		}
	}
}

// TestNodeColumnsExistInSchema 校验节点显式查询列在 schema.sql 中都存在。
func TestNodeColumnsExistInSchema(t *testing.T) {
	cols := schemaTableColumns(t, "cdn_nodes")
	for _, col := range strings.Split(nodeColumns, ",") {
		col = strings.TrimSpace(col)
		if col == "" {
			continue
		}
		if !cols[col] {
			t.Errorf("cdn_nodes 缺少列 %q（nodeColumns 引用）", col)
		}
	}
}
