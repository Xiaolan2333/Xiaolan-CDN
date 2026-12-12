package master

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func creds(ak, sk string) model.DNSCredentials {
	return model.DNSCredentials{AK: ak, SK: sk}
}

// TestHuaweiFixedEndpoint 校验区域与端点固定为新加坡。
//
// 公网域名是全局资源，华为云官方要求在国际站 ap-southeast-3 调用：
// 选错区域会出现查询为空或创建失败，因此不提供任何切换入口。
func TestHuaweiFixedEndpoint(t *testing.T) {
	if defaultHuaweiDNSRegion != "ap-southeast-3" {
		t.Fatalf("区域必须固定 ap-southeast-3，实际 %q", defaultHuaweiDNSRegion)
	}
	if defaultHuaweiDNSEndpoint != "https://dns.ap-southeast-3.myhuaweicloud.com" {
		t.Fatalf("端点必须固定新加坡，实际 %q", defaultHuaweiDNSEndpoint)
	}
	if got := newHuaweiDNSClient(creds("ak", "sk")).endpoint(); got != defaultHuaweiDNSEndpoint {
		t.Fatalf("客户端端点错误: %q", got)
	}
}

// TestHuaweiTrimCredentials 校验 AK/SK 首尾空白被清理。
func TestHuaweiTrimCredentials(t *testing.T) {
	c := newHuaweiDNSClient(model.DNSCredentials{AK: "  ak  ", SK: "\tsk\n"})
	if c.creds.AK != "ak" || c.creds.SK != "sk" {
		t.Fatalf("AK/SK 未去空白: ak=%q sk=%q", c.creds.AK, c.creds.SK)
	}
}

// TestHuaweiCanonicalURIAppendsSlash 覆盖官方文档最容易踩的坑：
// 规范 URI 对非根路径必须补尾斜杠，否则签名校验失败。
func TestHuaweiCanonicalURIAppendsSlash(t *testing.T) {
	cases := map[string]string{
		"/":                          "/",
		"/v2/zones":                  "/v2/zones/",
		"/v2/zones/abc123":           "/v2/zones/abc123/",
		"/v2.1/zones/z/recordsets/r": "/v2.1/zones/z/recordsets/r/",
	}
	for in, want := range cases {
		if got := canonicalURI(in); got != want {
			t.Fatalf("canonicalURI(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestHuaweiCanonicalQuery 校验查询串按规范排序与编码。
func TestHuaweiCanonicalQuery(t *testing.T) {
	got := canonicalQueryString(map[string][]string{"type": {"public"}, "limit": {"500"}})
	if want := "limit=500&type=public"; got != want {
		t.Fatalf("规范化查询串错误: got %q want %q", got, want)
	}
	// 空值也必须保留 =。
	got = canonicalQueryString(map[string][]string{"marker": {""}, "limit": {"2"}})
	if want := "limit=2&marker="; got != want {
		t.Fatalf("空值查询串错误: got %q want %q", got, want)
	}
	// 空格必须编码为 %20 而不是 +。
	if got := rfc3986Escape("a b"); got != "a%20b" {
		t.Fatalf("空格编码错误: %q", got)
	}
	// - _ . ~ 不编码。
	if got := rfc3986Escape("a-b_c.d~e"); got != "a-b_c.d~e" {
		t.Fatalf("保留字符被错误编码: %q", got)
	}
	// 中文按 UTF-8 字节编码。
	if got := rfc3986Escape("中文"); got != "%E4%B8%AD%E6%96%87" {
		t.Fatalf("中文编码错误: %q", got)
	}
}

// TestHuaweiSignatureOfficialSample 用官方文档的权威样例验算签名。
//
// 样例（HUAWEI-DNS-API-AK-SK.md §2.5）：
//
//	GET https://service.region.example.com/v1/77b6.../vpcs?limit=2&marker=13551d6b-...
//	X-Sdk-Date: 20191115T033655Z
//	SHA256(CanonicalRequest) = b25362e603ee30f4f25e7858e8a7160fd36e803bb2dfe206278659d71a9bcd7a
//
// 只要规范请求构造正确，这个哈希就必须逐字节一致。
func TestHuaweiSignatureOfficialSample(t *testing.T) {
	const (
		method   = "GET"
		uri      = "/v1/77b6a44cba5143ab91d13ab9a8ff44fd/vpcs"
		query    = "limit=2&marker=13551d6b-755d-4757-b956-536f674975c0"
		host     = "service.region.example.com"
		date     = "20191115T033655Z"
		wantHash = "b25362e603ee30f4f25e7858e8a7160fd36e803bb2dfe206278659d71a9bcd7a"
	)

	canonical := huaweiCanonicalRequest(method, canonicalURI(uri), query, host, date, nil)
	// 规范请求里的 URI 必须已补尾斜杠。
	if !strings.Contains(canonical, "/vpcs/\n") {
		t.Fatalf("规范 URI 缺少尾斜杠:\n%s", canonical)
	}
	// 最后一个头与 SignedHeaders 之间必须是空行。
	if !strings.Contains(canonical, "x-sdk-date:"+date+"\n\n") {
		t.Fatalf("规范头之后缺少空行:\n%s", canonical)
	}
	// 无 body 时用空串哈希。
	if !strings.Contains(canonical, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
		t.Fatalf("空 payload 哈希错误:\n%s", canonical)
	}

	if got := sha256Hex([]byte(canonical)); got != wantHash {
		t.Fatalf("规范请求哈希不符官方样例:\n got %s\nwant %s\ncanonical:\n%s", got, wantHash, canonical)
	}

	if got := huaweiStringToSign(canonical, date); !strings.HasPrefix(got, "SDK-HMAC-SHA256\n"+date+"\n"+wantHash) {
		t.Fatalf("待签名串格式错误:\n%s", got)
	}
	sig := huaweiAuthorization("AK", "SK", canonical, date)
	if !strings.HasPrefix(sig, "SDK-HMAC-SHA256 Access=AK, SignedHeaders=content-type;host;x-sdk-date, Signature=") {
		t.Fatalf("Authorization 格式错误: %s", sig)
	}
}

// TestHuaweiAuthorizationUsesActualHost 校验签名使用实际请求的 Host。
func TestHuaweiAuthorizationUsesActualHost(t *testing.T) {
	sigA := huaweiAuthorization("ak", "sk",
		huaweiCanonicalRequest("GET", canonicalURI("/v2/zones"), "limit=500",
			"dns.ap-southeast-3.myhuaweicloud.com", "20260101T000000Z", nil),
		"20260101T000000Z")
	if !strings.Contains(sigA, "SDK-HMAC-SHA256 Access=ak") {
		t.Fatalf("签名格式错误: %s", sigA)
	}
	sigB := huaweiAuthorization("ak", "sk",
		huaweiCanonicalRequest("GET", canonicalURI("/v2/zones"), "limit=500",
			"other.host.example.com", "20260101T000000Z", nil),
		"20260101T000000Z")
	if sigA == sigB {
		t.Fatal("Host 不同时签名必须不同")
	}
	sigC := huaweiAuthorization("ak", "sk",
		huaweiCanonicalRequest("GET", canonicalURI("/v2/zones"), "limit=500",
			"dns.ap-southeast-3.myhuaweicloud.com", "20260101T000000Z", []byte(`{"a":1}`)),
		"20260101T000000Z")
	if sigA == sigC {
		t.Fatal("请求体不同时签名必须不同")
	}
}

// dnsMock 是模拟华为云 DNS 的测试服务端。
type dnsMock struct {
	server      *httptest.Server
	zones       []huaweiZone
	recordsets  map[string][]huaweiRecordSet
	updates     []map[string]any
	updateCalls int
	statusCalls []string
	// failFirst 模拟前 N 次请求返回 500，用于验证重试。
	failFirst int
	calls     int
}

func newDNSMock(t *testing.T) *dnsMock {
	t.Helper()
	m := &dnsMock{recordsets: map[string][]huaweiRecordSet{}}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls++

		// 校验签名头存在且 Host 参与签名。
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "SDK-HMAC-SHA256 Access=") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"APIGW.0301","message":"Incorrect IAM authentication information"}`))
			return
		}
		if !strings.Contains(auth, "SignedHeaders=content-type;host;x-sdk-date") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"APIGW.0301","message":"bad signed headers"}`))
			return
		}
		if r.Header.Get("X-Sdk-Date") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"APIGW.0301","message":"missing x-sdk-date"}`))
			return
		}

		if m.failFirst > 0 {
			m.failFirst--
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"DNS.0000","message":"internal error"}`))
			return
		}

		path := r.URL.Path
		switch {
		case path == "/v2/zones" && r.Method == http.MethodGet:
			writeMockJSON(w, map[string]any{
				"zones": m.zones,
				"links": map[string]string{"next": ""},
			})
		case strings.HasSuffix(path, "/recordsets") && r.Method == http.MethodGet:
			zoneID := mockZoneID(path)
			sets := m.recordsets[zoneID]
			// 模拟服务端的 name/type 过滤。
			if want := r.URL.Query().Get("name"); want != "" {
				filtered := make([]huaweiRecordSet, 0, len(sets))
				for _, s := range sets {
					if strings.EqualFold(strings.TrimSuffix(s.Name, "."), strings.TrimSuffix(want, ".")) ||
						strings.EqualFold(s.Name, want) {
						filtered = append(filtered, s)
					}
				}
				sets = filtered
			}
			if want := r.URL.Query().Get("type"); want != "" {
				filtered := make([]huaweiRecordSet, 0, len(sets))
				for _, s := range sets {
					if strings.EqualFold(s.Type, want) {
						filtered = append(filtered, s)
					}
				}
				sets = filtered
			}
			writeMockJSON(w, map[string]any{
				"recordsets": sets,
				"links":      map[string]string{"next": ""},
			})
		case strings.Contains(path, "/recordsets/") && r.Method == http.MethodGet:
			zoneID, setID := mockZoneAndSetID(path)
			for _, s := range m.recordsets[zoneID] {
				if s.ID == setID {
					writeMockJSON(w, s)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"DNS.0403","message":"recordset not found"}`))
		case strings.Contains(path, "/statuses/set") && r.Method == http.MethodPut:
			// v2.1 SetRecordSetsStatus：PUT /v2.1/recordsets/{id}/statuses/set
			var body struct {
				Status string `json:"status"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.statusCalls = append(m.statusCalls, strings.ToUpper(body.Status))
			setID := mockStatusSetID(path)
			for zoneID, sets := range m.recordsets {
				for i := range sets {
					if m.recordsets[zoneID][i].ID != setID {
						continue
					}
					m.recordsets[zoneID][i].Status = strings.ToUpper(body.Status)
					w.WriteHeader(http.StatusAccepted)
					writeMockJSON(w, m.recordsets[zoneID][i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"DNS.0403","message":"recordset not found"}`))
		case strings.Contains(path, "/recordsets/") && r.Method == http.MethodPut:
			m.updateCalls++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.updates = append(m.updates, body)
			zoneID, setID := mockZoneAndSetID(path)
			for i := range m.recordsets[zoneID] {
				if m.recordsets[zoneID][i].ID != setID {
					continue
				}
				if v, ok := body["records"].([]any); ok {
					recs := make([]string, 0, len(v))
					for _, x := range v {
						recs = append(recs, x.(string))
					}
					m.recordsets[zoneID][i].Records = recs
				}
				if v, ok := body["ttl"].(float64); ok {
					m.recordsets[zoneID][i].TTL = int(v)
				}
				m.recordsets[zoneID][i].Status = "ENABLE"
			}
			w.WriteHeader(http.StatusAccepted)
			writeMockJSON(w, map[string]any{"status": "PENDING_UPDATE"})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"DNS.0401","message":"not found"}`))
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func writeMockJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// mockZoneID 从 /v2.1/zones/{id}/recordsets 中取 zone id。
func mockZoneID(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 && parts[1] == "zones" {
		return parts[2]
	}
	return ""
}

// mockZoneAndSetID 从 /v2.1/zones/{z}/recordsets/{s} 中取两个 ID。
func mockZoneAndSetID(path string) (string, string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 5 && parts[1] == "zones" && parts[3] == "recordsets" {
		return parts[2], parts[4]
	}
	return "", ""
}

// mockStatusSetID 从 /v2.1/recordsets/{id}/statuses/set 中取记录集 ID。
func mockStatusSetID(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 5 && parts[1] == "recordsets" && parts[4] == "set" {
		return parts[2]
	}
	return ""
}

func mockClient(t *testing.T, m *dnsMock) *huaweiDNSClient {
	t.Helper()
	c := newHuaweiDNSClient(creds("ak", "sk"))
	// 仅测试中把端点指向本地 mock。
	c.baseURL = m.server.URL
	return c
}

// TestHuaweiListZones 校验域名列表按 type=public 拉取并去掉结尾点。
func TestHuaweiListZones(t *testing.T) {
	m := newDNSMock(t)
	m.zones = []huaweiZone{
		{ID: "z1", Name: "example.com.", ZoneType: "public", Status: "ACTIVE", RecordNum: 3},
		{ID: "z2", Name: "deleted.com.", ZoneType: "public", Status: "PENDING_DELETE", RecordNum: 0},
	}
	zones, err := mockClient(t, m).ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 1 {
		t.Fatalf("应过滤正在删除的域名，实际 %d 个", len(zones))
	}
	if zones[0].Name != "example.com" {
		t.Fatalf("域名应去掉结尾点: %q", zones[0].Name)
	}
	if zones[0].RecordCount != 3 {
		t.Fatalf("记录数错误: %d", zones[0].RecordCount)
	}
	if zones[0].Type != "public" {
		t.Fatalf("zone_type 应正确解析（旧实现读的是不存在的 type 字段）: %q", zones[0].Type)
	}
}

// TestHuaweiListRecordSets 校验记录集拉取与过滤。
func TestHuaweiListRecordSets(t *testing.T) {
	m := newDNSMock(t)
	m.recordsets["z1"] = []huaweiRecordSet{
		{ID: "r1", Name: "www.example.com.", Type: "A", Records: []string{"1.1.1.1"}, TTL: 300, Status: "ENABLE"},
		{ID: "r2", Name: "api.example.com.", Type: "CNAME", Records: []string{"target.example.net."}, TTL: 600, Status: "ENABLE"},
	}
	c := mockClient(t, m)
	sets, err := c.ListRecordSets(context.Background(), "z1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 2 {
		t.Fatalf("记录集数量错误: %d", len(sets))
	}
	if sets[0].Name != "www.example.com" {
		t.Fatalf("记录集名称应去掉结尾点: %q", sets[0].Name)
	}

	filtered, err := c.ListRecordSets(context.Background(), "z1", "www.example.com.", "A")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].ID != "r1" {
		t.Fatalf("按名称与类型过滤失败: %+v", filtered)
	}
}

// TestHuaweiUpdateRecordSetPreservesIdentity 校验更新时使用服务端返回的
// 规范 name/type/line/weight，避免把裸前缀拼成 www.example.com.example.com.。
func TestHuaweiUpdateRecordSetPreservesIdentity(t *testing.T) {
	m := newDNSMock(t)
	m.recordsets["z1"] = []huaweiRecordSet{
		{ID: "r1", Name: "www.example.com.", Type: "A", Records: []string{"1.1.1.1"}, TTL: 300,
			Status: "ENABLE", Line: "default_view", Weight: 1},
	}
	c := mockClient(t, m)
	if err := c.UpdateRecordSet(context.Background(), "z1", "r1", []string{"0.0.0.0"}, 60); err != nil {
		t.Fatal(err)
	}
	if len(m.updates) != 1 {
		t.Fatalf("应发起一次更新，实际 %d 次", len(m.updates))
	}
	body := m.updates[0]
	if body["name"] != "www.example.com." {
		t.Fatalf("更新 body 的 name 必须是服务端返回的 FQDN，实际 %v", body["name"])
	}
	if body["type"] != "A" {
		t.Fatalf("更新 body 缺少 type: %v", body["type"])
	}
	if body["line"] != "default_view" {
		t.Fatalf("更新 body 必须保留 line: %v", body["line"])
	}
	if body["weight"] != float64(1) {
		t.Fatalf("更新 body 必须保留 weight: %v", body["weight"])
	}
	if body["ttl"] != float64(60) {
		t.Fatalf("ttl 应为 60: %v", body["ttl"])
	}
}

// TestHuaweiUpdateRetryOn5xx 校验 5xx 会自动重试。
func TestHuaweiUpdateRetryOn5xx(t *testing.T) {
	m := newDNSMock(t)
	m.recordsets["z1"] = []huaweiRecordSet{
		{ID: "r1", Name: "www.example.com.", Type: "A", Records: []string{"1.1.1.1"}, TTL: 300,
			Status: "ENABLE"},
	}
	m.failFirst = 1
	c := mockClient(t, m)
	if err := c.UpdateRecordSet(context.Background(), "z1", "r1", []string{"0.0.0.0"}, 60); err != nil {
		t.Fatalf("5xx 应重试并成功: %v", err)
	}
	if m.updateCalls != 1 {
		t.Fatalf("重试后应只成功更新一次，实际 %d", m.updateCalls)
	}
}

// TestHuaweiSetRecordSetStatus 校验暂停/恢复解析走 v2.1 状态接口：
// PUT /v2.1/recordsets/{id}/statuses/set，body {"status": ENABLE|DISABLE}，
// 记录值不被修改（黑洞值会被华为云 DNS.0308 校验拒绝）。
func TestHuaweiSetRecordSetStatus(t *testing.T) {
	m := newDNSMock(t)
	m.recordsets["z1"] = []huaweiRecordSet{
		{ID: "r1", Name: "www.example.com.", Type: "A", Records: []string{"1.1.1.1"}, TTL: 300, ZoneID: "z1", Status: "ENABLE"},
	}
	c := mockClient(t, m)
	if err := c.SetRecordSetStatus(context.Background(), "r1", "DISABLE"); err != nil {
		t.Fatal(err)
	}
	if len(m.statusCalls) != 1 || m.statusCalls[0] != "DISABLE" {
		t.Fatalf("应发起一次 DISABLE 状态调用，实际 %v", m.statusCalls)
	}
	if m.recordsets["z1"][0].Status != "DISABLE" {
		t.Fatalf("记录集应处于 DISABLE: %q", m.recordsets["z1"][0].Status)
	}
	if got := strings.Join(m.recordsets["z1"][0].Records, ","); got != "1.1.1.1" {
		t.Fatalf("暂停解析不得修改记录值: %q", got)
	}

	if err := c.SetRecordSetStatus(context.Background(), "r1", "ENABLE"); err != nil {
		t.Fatal(err)
	}
	if len(m.statusCalls) != 2 || m.statusCalls[1] != "ENABLE" {
		t.Fatalf("应发起一次 ENABLE 状态调用，实际 %v", m.statusCalls)
	}
	if m.recordsets["z1"][0].Status != "ENABLE" {
		t.Fatalf("记录集应恢复 ENABLE: %q", m.recordsets["z1"][0].Status)
	}

	if err := c.SetRecordSetStatus(context.Background(), "r1", "bogus"); err == nil {
		t.Fatal("非法状态值应报错")
	}
}

// TestHuaweiNoRetryOn4xx 校验 4xx 不重试（参数/权限问题重试无意义）。
func TestHuaweiNoRetryOn4xx(t *testing.T) {
	m := newDNSMock(t)
	c := mockClient(t, m)
	err := c.do(context.Background(), http.MethodGet, "/v2/zones/unknown", nil, nil, nil)
	if err == nil {
		t.Fatal("未知路径应返回错误")
	}
	if m.calls != 1 {
		t.Fatalf("4xx 不应重试，实际请求 %d 次", m.calls)
	}
}

// TestHuaweiErrorHint 校验错误码被翻译成可操作提示。
func TestHuaweiErrorHint(t *testing.T) {
	cases := []struct {
		err  *HuaweiDNSError
		want string
	}{
		{&HuaweiDNSError{Status: 401, Code: "APIGW.0301"}, "AK/SK 不正确"},
		{&HuaweiDNSError{Status: 403, Code: "DNS.0303"}, "IAM 账号缺少"},
		{&HuaweiDNSError{Status: 404, Code: "DNS.0403"}, "资源不存在"},
		{&HuaweiDNSError{Status: 400, Code: "DNS.0101", Message: "The zone name is invalid."}, "FQDN"},
	}
	for _, c := range cases {
		if got := c.err.Error(); !strings.Contains(got, c.want) {
			t.Fatalf("错误提示缺少 %q: %s", c.want, got)
		}
	}
	// API 网关用 error_code / error_msg 两字段，必须也能被解析。
	gateway := &HuaweiDNSError{Status: 401, ErrorCode: "APIGW.0301",
		ErrorMsg: "Incorrect IAM authentication information: Unauthorized", RequestID: "abc123"}
	got := gateway.Error()
	for _, want := range []string{"APIGW.0301", "AK/SK 不正确", "request_id=abc123"} {
		if !strings.Contains(got, want) {
			t.Fatalf("网关错误缺失 %q: %s", want, got)
		}
	}
	if isHuaweiNotFound(&HuaweiDNSError{Status: 400}) {
		t.Fatal("400 不应判定为 NotFound")
	}
	if !isHuaweiNotFound(&HuaweiDNSError{Status: 404}) {
		t.Fatal("404 应判定为 NotFound")
	}
}

// TestHuaweiQualifiedName 校验记录名归一化。
func TestHuaweiQualifiedName(t *testing.T) {
	cases := []struct{ record, zone, want string }{
		{"www", "example.com", "www.example.com."},
		{"www.example.com.", "example.com", "www.example.com."},
		{"www.example.com", "example.com", "www.example.com."},
		{"EXAMPLE.COM", "example.com", "example.com."},
	}
	for _, c := range cases {
		if got := qualifiedDNSName(c.record, c.zone); got != c.want {
			t.Fatalf("qualifiedDNSName(%q,%q) = %q, want %q", c.record, c.zone, got, c.want)
		}
	}
}

// TestHuaweiNextMarker 校验翻页 marker 提取。
func TestHuaweiNextMarker(t *testing.T) {
	if got := huaweiNextMarker(""); got != "" {
		t.Fatalf("空链接应返回空 marker: %q", got)
	}
	got := huaweiNextMarker("https://dns.example.com/v2/zones?limit=500&marker=abc%2Fdef")
	if got != "abc/def" {
		t.Fatalf("marker 解析错误: %q", got)
	}
	if got := huaweiNextMarker("https://dns.example.com/v2/zones?limit=500"); got != "" {
		t.Fatalf("无 marker 应返回空: %q", got)
	}
}

// TestHuaweiPagination 校验列表接口按 links.next 翻页。
func TestHuaweiPagination(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			writeMockJSON(w, map[string]any{
				"zones": []huaweiZone{{ID: "z1", Name: "a.com.", ZoneType: "public", Status: "ACTIVE"}},
				"links": map[string]string{
					"next": "https://x/v2/zones?limit=500&marker=z1",
				},
			})
			return
		}
		if r.URL.Query().Get("marker") != "z1" {
			t.Errorf("第二页应带 marker=z1，实际 %q", r.URL.Query().Get("marker"))
		}
		writeMockJSON(w, map[string]any{
			"zones": []huaweiZone{{ID: "z2", Name: "b.com.", ZoneType: "public", Status: "ACTIVE"}},
			"links": map[string]string{"next": ""},
		})
	}))
	defer server.Close()

	c := newHuaweiDNSClient(creds("ak", "sk"))
	c.baseURL = server.URL
	zones, err := c.ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 {
		t.Fatalf("翻页应合并两页结果，实际 %d 个", len(zones))
	}
	if calls != 2 {
		t.Fatalf("应请求两页，实际 %d 次", calls)
	}
}

// TestHuaweiMissingCredentials 校验未配置 AK/SK 时给出明确错误。
func TestHuaweiMissingCredentials(t *testing.T) {
	c := newHuaweiDNSClient(creds("", ""))
	err := c.do(context.Background(), http.MethodGet, "/v2/zones", nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "AK / SK") {
		t.Fatalf("应提示配置 AK/SK，实际: %v", err)
	}
}

type trackedReadCloser struct {
	r        *strings.Reader
	finished bool
}

func (t *trackedReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err == io.EOF {
		t.finished = true
	}
	return n, err
}
func (t *trackedReadCloser) Close() error { return nil }

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendOnceDrainsOversizedResponseBody(t *testing.T) {
	body := &trackedReadCloser{r: strings.NewReader(strings.Repeat("x", 5<<20))}
	client := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       body,
			Request:    req,
		}, nil
	})}
	c := &huaweiDNSClient{baseURL: "http://example.test", client: client}
	status, raw, _, err := c.sendOnce(context.Background(), http.MethodGet,
		"http://example.test/v2/zones", "example.test", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("sendOnce failed: status=%d err=%v", status, err)
	}
	if len(raw) != 4<<20 {
		t.Fatalf("expected first 4MiB, got %d", len(raw))
	}
	if !body.finished {
		t.Fatal("response body was not fully drained")
	}
}
