package master

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// 华为云云解析服务（DNS）公网接口。
//
// 公网域名是全局资源，官方文档要求固定在国际站 ap-southeast-3（亚太-新加坡）
// 区域调用：选错区域会出现查询为空或创建失败。本模块只操作公网域名与
// 公网记录集，因此区域与端点都是固定值，不提供配置入口。
const (
	defaultHuaweiDNSRegion   = "ap-southeast-3"
	defaultHuaweiDNSEndpoint = "https://dns.ap-southeast-3.myhuaweicloud.com"

	huaweiAlgorithm     = "SDK-HMAC-SHA256"
	huaweiContentType   = "application/json"
	huaweiSignedHeaders = "content-type;host;x-sdk-date"

	// 请求超时与重试：仅对 429、5xx、网络错误做指数退避，
	// 4xx 属于参数或权限问题，重试没有意义。
	huaweiHTTPTimeout = 20 * time.Second
	huaweiMaxAttempts = 3
)

const hexUpper = "0123456789ABCDEF"

// rfc3986Escape 按 RFC 3986 编码单个字符串：
// 只保留 A-Z a-z 0-9 - _ . ~，空格编码为 %20（不是 +）。
func rfc3986Escape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&0x0f])
		}
	}
	return b.String()
}

// escapePath 逐段编码路径并保留分隔符 /。
//
// 调用方传入的是未编码的原始路径（路径参数是 UUID 或固定字面量），
// 编码后既用于实际请求，也用于签名，避免两处编码不一致。
func escapePath(p string) string {
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	segments := strings.Split(p, "/")
	for i, s := range segments {
		segments[i] = rfc3986Escape(s)
	}
	return strings.Join(segments, "/")
}

// canonicalURI 是签名用的规范化 URI。
//
// 华为云规范要求规范 URI 必须以 / 结尾（根路径 / 除外）：
// 实际请求 /v2/zones/{id}，参与签名的是 /v2/zones/{id}/。
// 漏掉这个尾斜杠会让所有带路径参数的请求签名校验失败。
func canonicalURI(p string) string {
	out := escapePath(p)
	if !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

// canonicalQueryString 生成签名与请求共用的规范化查询串：
// key、value 分别按 RFC 3986 编码，按编码后的 key 升序排列，
// 无值也保留 =（parm2=）。无查询参数时为空字符串。
func canonicalQueryString(query url.Values) string {
	if len(query) == 0 {
		return ""
	}
	type pair struct{ k, v string }
	pairs := make([]pair, 0, len(query))
	for k, values := range query {
		if len(values) == 0 {
			pairs = append(pairs, pair{rfc3986Escape(k), ""})
			continue
		}
		for _, v := range values {
			pairs = append(pairs, pair{rfc3986Escape(k), rfc3986Escape(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256Hex(key, data string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(data))
	return hex.EncodeToString(mac.Sum(nil))
}

// huaweiCanonicalRequest 拼装规范请求。
//
// 注意换行陷阱：canonicalHeaders 的每个条目自身以 \n 结尾，规范请求在
// CanonicalHeaders 之后还要再加一个 \n 分隔，因此最后一个头与
// SignedHeaders 之间必然是一个空行。切勿先把 headers 串 TrimEnd 再拼接。
func huaweiCanonicalRequest(method, canonicalURIValue, canonicalQuery, host, date string, body []byte) string {
	canonicalHeaders := "content-type:" + huaweiContentType + "\n" +
		"host:" + host + "\n" +
		"x-sdk-date:" + date + "\n"
	return method + "\n" + canonicalURIValue + "\n" + canonicalQuery + "\n" +
		canonicalHeaders + "\n" + huaweiSignedHeaders + "\n" + sha256Hex(body)
}

// huaweiStringToSign 生成待签名串。
func huaweiStringToSign(canonicalRequest, date string) string {
	return huaweiAlgorithm + "\n" + date + "\n" + sha256Hex([]byte(canonicalRequest))
}

// huaweiAuthorization 生成 Authorization 请求头。
func huaweiAuthorization(ak, sk, canonicalRequest, date string) string {
	signature := hmacSHA256Hex(sk, huaweiStringToSign(canonicalRequest, date))
	return fmt.Sprintf("%s Access=%s, SignedHeaders=%s, Signature=%s",
		huaweiAlgorithm, ak, huaweiSignedHeaders, signature)
}

// HuaweiDNSError 是华为云返回的业务/网关错误。
//
// 华为云有两套错误体：业务接口用 code/message，API 网关（APIGW.*）
// 用 error_code/error_msg。两者都要能解析，否则网关错误只能显示
// 一段原始 JSON，用户看不到可操作的提示。
type HuaweiDNSError struct {
	Status    int    `json:"-"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	ErrorCode string `json:"error_code"`
	ErrorMsg  string `json:"error_msg"`
	RequestID string `json:"-"`
}

// normalize 把两套错误字段统一到 Code/Message。
func (e *HuaweiDNSError) normalize() {
	if e.Code == "" {
		e.Code = e.ErrorCode
	}
	if e.Message == "" {
		e.Message = e.ErrorMsg
	}
}

func (e *HuaweiDNSError) Error() string {
	e.normalize()
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	head := fmt.Sprintf("华为云 DNS 返回 %d", e.Status)
	if e.Code != "" {
		head += " " + e.Code
	}
	out := head + ": " + msg
	if hint := huaweiErrorHint(e); hint != "" {
		out += "（" + hint + "）"
	}
	if e.RequestID != "" {
		out += " [request_id=" + e.RequestID + "]"
	}
	return out
}

// huaweiErrorHint 把常见错误翻译成可操作的提示。
func huaweiErrorHint(e *HuaweiDNSError) string {
	switch {
	case strings.HasPrefix(e.Code, "APIGW.0301"), e.Status == http.StatusUnauthorized:
		return "AK/SK 不正确，或凭据不属于华为云国际站账号"
	case strings.HasPrefix(e.Code, "APIGW.0303"):
		return "本机时钟与服务端相差超过 15 分钟，请先校时"
	case strings.HasPrefix(e.Code, "APIGW.0308"):
		return "请求体超过 12MB，请拆分后重试"
	case strings.HasPrefix(e.Code, "APIGW."):
		return "API 网关拒绝请求，请检查签名、时钟与配额"
	case e.Status == http.StatusForbidden:
		return "IAM 账号缺少 dns:zone:list / dns:recordset:update 等授权项"
	case e.Status == http.StatusNotFound:
		return "资源不存在，可能已被删除；请重新拉取域名与解析记录"
	case strings.Contains(e.Message, "name is invalid"):
		return "域名必须是以 . 结尾的 FQDN"
	case strings.Contains(e.Message, "record_num"):
		return "域名下仍有记录集，需先删除记录集"
	case strings.Contains(e.Message, "already exists"):
		return "同名资源已存在，可直接从列表中选择"
	}
	return ""
}

// isHuaweiNotFound 判断是否为资源不存在，便于调用方做降级处理。
func isHuaweiNotFound(err error) bool {
	var he *HuaweiDNSError
	return errors.As(err, &he) && he.Status == http.StatusNotFound
}

// huaweiDNSClient 是华为云 DNS 公网接口客户端，使用 AK/SK（SDK-HMAC-SHA256）鉴权。
//
// baseURL 仅用于测试替换为本地 mock 服务器；线上固定为新加坡端点，
// 不通过任何配置项暴露。
type huaweiDNSClient struct {
	creds   model.DNSCredentials
	baseURL string
	client  *http.Client
}

// newHuaweiDNSClient 构造客户端。
//
// 区域与端点固定为新加坡（ap-southeast-3），不接受外部覆盖：
// 公网域名是全局资源，选错区域的直接后果是查询为空或创建失败。
func newHuaweiDNSClient(creds model.DNSCredentials) *huaweiDNSClient {
	creds.AK = strings.TrimSpace(creds.AK)
	creds.SK = strings.TrimSpace(creds.SK)
	return &huaweiDNSClient{
		creds:   creds,
		baseURL: defaultHuaweiDNSEndpoint,
		client:  &http.Client{Timeout: huaweiHTTPTimeout},
	}
}

// endpoint 返回 API 端点。区域固定新加坡，线上端点也是固定值；
// baseURL 只在测试中替换为本地 mock。
func (c *huaweiDNSClient) endpoint() string {
	if c.baseURL != "" {
		return c.baseURL
	}
	return defaultHuaweiDNSEndpoint
}

// sendOnce 发出一次签名请求，返回状态码、响应体与请求 ID。
func (c *huaweiDNSClient) sendOnce(ctx context.Context, method, rawURL, host string, payload []byte) (int, []byte, string, error) {
	var bodyReader io.Reader = http.NoBody
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, "", err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, "", err
	}
	// Go 的 Header 里设置 Host 是无效的，必须写 req.Host，
	// 否则实际发出的 Host 与参与签名的 Host 可能不一致。
	req.Host = host
	date := time.Now().UTC().Format("20060102T150405Z")
	req.Header.Set("Content-Type", huaweiContentType)
	req.Header.Set("X-Sdk-Date", date)
	canonical := huaweiCanonicalRequest(method, canonicalURI(parsed.Path), parsed.RawQuery, host, date, payload)
	req.Header.Set("Authorization", huaweiAuthorization(c.creds.AK, c.creds.SK, canonical, date))

	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	// LimitReader 只读取前 4MB；继续丢弃剩余响应体，确保连接可被 Transport 复用。
	_, drainErr := io.Copy(io.Discard, resp.Body)
	if readErr != nil && len(raw) == 0 {
		return resp.StatusCode, nil, resp.Header.Get("X-Request-Id"), readErr
	}
	if drainErr != nil && len(raw) == 0 {
		return resp.StatusCode, nil, resp.Header.Get("X-Request-Id"), drainErr
	}
	return resp.StatusCode, raw, resp.Header.Get("X-Request-Id"), nil
}

// do 执行一次 API 调用：签名、重试、错误解析与响应反序列化。
func (c *huaweiDNSClient) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if c.creds.AK == "" || c.creds.SK == "" {
		return errors.New("华为云 DNS 凭据未配置，请先填写 AK / SK")
	}
	endpoint, err := url.Parse(c.endpoint())
	if err != nil || endpoint.Host == "" {
		return fmt.Errorf("华为云 DNS 端点无效: %q", c.endpoint())
	}
	var payload []byte
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	host := endpoint.Host
	rawURL := endpoint.Scheme + "://" + host + escapePath(path)
	if canonicalQuery := canonicalQueryString(query); canonicalQuery != "" {
		rawURL += "?" + canonicalQuery
	}

	var lastErr error
	for attempt := 0; attempt < huaweiMaxAttempts; attempt++ {
		if attempt > 0 {
			// 指数退避 1s、2s，附加少量随机抖动避免同时重试。
			delay := time.Duration(1<<uint(attempt-1)) * time.Second
			delay += time.Duration(rand.Int63n(int64(250 * time.Millisecond)))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		status, raw, requestID, err := c.sendOnce(ctx, method, rawURL, host, payload)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = fmt.Errorf("请求华为云 DNS 失败: %w", err)
			continue
		}
		if status >= 200 && status < 300 {
			if out != nil && len(raw) > 0 {
				if err := json.Unmarshal(raw, out); err != nil {
					return fmt.Errorf("解析华为云 DNS 响应失败: %w", err)
				}
			}
			return nil
		}
		he := &HuaweiDNSError{Status: status, RequestID: requestID}
		_ = json.Unmarshal(raw, he)
		he.Status = status
		he.RequestID = requestID
		he.normalize()
		if he.Code == "" && he.Message == "" && len(raw) > 0 {
			he.Message = strings.TrimSpace(string(raw))
		}
		// 仅 429 与 5xx 值得重试。
		if status == http.StatusTooManyRequests || status >= 500 {
			lastErr = he
			continue
		}
		return he
	}
	if lastErr == nil {
		lastErr = errors.New("未知错误")
	}
	return fmt.Errorf("华为云 DNS 请求重试 %d 次后失败: %w", huaweiMaxAttempts, lastErr)
}

// huaweiZone 是域名（Zone）响应的关键字段。
type huaweiZone struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	ZoneType  string `json:"zone_type"`
	Status    string `json:"status"`
	RecordNum int    `json:"record_num"`
	TTL       int    `json:"ttl"`
}

// huaweiLinks 是列表接口的翻页链接。
type huaweiLinks struct {
	Next string `json:"next"`
}

// huaweiNextMarker 从 links.next 里取出 marker；为空表示没有下一页。
func huaweiNextMarker(next string) string {
	if next == "" {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil {
		return ""
	}
	return u.Query().Get("marker")
}

// ListZones 拉取全部公网域名，自动翻页（limit=500，links.next 非空继续）。
func (c *huaweiDNSClient) ListZones(ctx context.Context) ([]model.DNSZone, error) {
	out := make([]model.DNSZone, 0, 32)
	marker := ""
	for page := 0; page < 100; page++ {
		query := url.Values{"type": {"public"}, "limit": {"500"}}
		if marker != "" {
			query.Set("marker", marker)
		}
		var resp struct {
			Zones []huaweiZone `json:"zones"`
			Links huaweiLinks  `json:"links"`
		}
		if err := c.do(ctx, http.MethodGet, "/v2/zones", query, nil, &resp); err != nil {
			return nil, err
		}
		for _, z := range resp.Zones {
			// 正在删除的域名直接跳过，避免选中后更新失败。
			if strings.EqualFold(z.Status, "PENDING_DELETE") {
				continue
			}
			out = append(out, model.DNSZone{
				ID:          z.ID,
				Name:        strings.TrimSuffix(z.Name, "."),
				Type:        z.ZoneType,
				RecordCount: z.RecordNum,
			})
		}
		next := huaweiNextMarker(resp.Links.Next)
		if next == "" || next == marker {
			break
		}
		marker = next
	}
	return out, nil
}

// huaweiRecordSet 是记录集响应的关键字段。
type huaweiRecordSet struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Records     []string    `json:"records"`
	TTL         int         `json:"ttl"`
	Status      string      `json:"status"`
	Line        string      `json:"line"`
	Weight      int         `json:"weight"`
	ZoneID      string      `json:"zone_id"`
	ZoneName    string      `json:"zone_name"`
	Description string      `json:"description"`
	Default     bool        `json:"default"`
	Links       huaweiLinks `json:"links"`
}

// recordsetPath 拼接记录集接口路径（v2.1 才能修改带线路/权重的记录）。
func recordsetPath(zoneID string, rest ...string) string {
	p := "/v2.1/zones/" + url.PathEscape(zoneID) + "/recordsets"
	for _, s := range rest {
		p += "/" + url.PathEscape(s)
	}
	return p
}

// ListRecordSets 拉取指定域名下的记录集，自动翻页。
// name 与 recordType 为可选的服务端过滤条件。
func (c *huaweiDNSClient) ListRecordSets(ctx context.Context, zoneID, name, recordType string) ([]model.DNSRecordSet, error) {
	if strings.TrimSpace(zoneID) == "" {
		return nil, errors.New("缺少域名 ID")
	}
	out := make([]model.DNSRecordSet, 0, 32)
	marker := ""
	for page := 0; page < 100; page++ {
		query := url.Values{"limit": {"500"}}
		if name != "" {
			query.Set("name", name)
		}
		if recordType != "" {
			query.Set("type", strings.ToUpper(recordType))
		}
		if marker != "" {
			query.Set("marker", marker)
		}
		var resp struct {
			RecordSets []huaweiRecordSet `json:"recordsets"`
			Links      huaweiLinks       `json:"links"`
		}
		if err := c.do(ctx, http.MethodGet, recordsetPath(zoneID), query, nil, &resp); err != nil {
			return nil, err
		}
		for _, r := range resp.RecordSets {
			out = append(out, model.DNSRecordSet{
				ID:      r.ID,
				Name:    strings.TrimSuffix(r.Name, "."),
				Type:    r.Type,
				Records: r.Records,
				TTL:     r.TTL,
			})
		}
		next := huaweiNextMarker(resp.Links.Next)
		if next == "" || next == marker {
			break
		}
		marker = next
	}
	return out, nil
}

// ShowRecordSet 按 ID 查询单个记录集。
func (c *huaweiDNSClient) ShowRecordSet(ctx context.Context, zoneID, recordsetID string) (*model.DNSRecordSet, error) {
	if strings.TrimSpace(zoneID) == "" || strings.TrimSpace(recordsetID) == "" {
		return nil, errors.New("缺少域名 ID 或记录集 ID")
	}
	var raw huaweiRecordSet
	if err := c.do(ctx, http.MethodGet, recordsetPath(zoneID, recordsetID), nil, nil, &raw); err != nil {
		return nil, err
	}
	return &model.DNSRecordSet{
		ID:      raw.ID,
		Name:    strings.TrimSuffix(raw.Name, "."),
		Type:    raw.Type,
		Records: raw.Records,
		TTL:     raw.TTL,
	}, nil
}

// handleRecordSet 是修改需要的原始记录集信息（含线路与权重）。
func (c *huaweiDNSClient) handleRecordSet(ctx context.Context, zoneID, recordsetID string) (*huaweiRecordSet, error) {
	var raw huaweiRecordSet
	if err := c.do(ctx, http.MethodGet, recordsetPath(zoneID, recordsetID), nil, nil, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}

// UpdateRecordSet 修改记录集的记录值，用于暂停解析或切换备用解析。
//
// v2.1 的更新接口要求带上 name 与 type，且 name 必须是记录集自身的 FQDN
// （带结尾点）。直接拿配置里的裸前缀会生成 www.example.com.example.com.，
// 因此这里先按 ID 读一次，用服务端返回的规范 name/type/line/weight 回写。
func (c *huaweiDNSClient) UpdateRecordSet(ctx context.Context, zoneID, recordsetID string, records []string, ttl int) error {
	cur, err := c.handleRecordSet(ctx, zoneID, recordsetID)
	if err != nil {
		return err
	}
	body := map[string]any{
		"name":    cur.Name,
		"type":    cur.Type,
		"records": records,
	}
	if ttl <= 0 {
		ttl = cur.TTL
	}
	if ttl <= 0 {
		ttl = 300
	}
	body["ttl"] = ttl
	if cur.Line != "" {
		body["line"] = cur.Line
	}
	if cur.Weight > 0 {
		body["weight"] = cur.Weight
	}
	if cur.Description != "" {
		body["description"] = cur.Description
	}
	if err := c.do(ctx, http.MethodPut, recordsetPath(zoneID, recordsetID), nil, body, nil); err != nil {
		return err
	}
	// 更新是异步的（202 + PENDING_UPDATE），等状态落定再返回，
	// 避免紧接着的检测读到中间态而误判。
	return c.waitRecordSetSettled(ctx, zoneID, recordsetID)
}

// waitRecordSetSettled 轮询记录集直到离开 PENDING_* 状态。
//
// 记录集的状态是 ENABLE / DISABLE（中间态为 PENDING_*），不是 ACTIVE。
// 超时不视为失败：请求已被受理，状态最终会落定，只是本次不再等待。
func (c *huaweiDNSClient) waitRecordSetSettled(ctx context.Context, zoneID, recordsetID string) error {
	if strings.TrimSpace(zoneID) == "" {
		return nil
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		cur, err := c.handleRecordSet(ctx, zoneID, recordsetID)
		if err == nil {
			switch st := strings.ToUpper(cur.Status); {
			case st == "ERROR":
				return fmt.Errorf("记录集 %s 更新失败（状态 ERROR）", recordsetID)
			case !strings.HasPrefix(st, "PENDING"):
				return nil
			}
		} else if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// recordSetStatusPath 拼接记录集状态接口路径（v2.1 SetRecordSetsStatus）。
func recordSetStatusPath(recordsetID string) string {
	return "/v2.1/recordsets/" + url.PathEscape(recordsetID) + "/statuses/set"
}

// SetRecordSetStatus 启用（ENABLE）或暂停（DISABLE）解析记录。
//
// 暂停解析必须走这个接口（v2.1 SetRecordSetsStatus）：状态位暂停解析，
// 记录值原样保留，恢复时置回 ENABLE 即可。把 A 记录改成 0.0.0.0 之类的
// 黑洞值会被华为云校验拒绝（DNS.0308 Invalid record set value）。
// 成功返回 202 Accepted 与记录集完整详情。
func (c *huaweiDNSClient) SetRecordSetStatus(ctx context.Context, recordsetID, status string) error {
	if strings.TrimSpace(recordsetID) == "" {
		return errors.New("缺少记录集 ID")
	}
	status = strings.ToUpper(strings.TrimSpace(status))
	if status != "ENABLE" && status != "DISABLE" {
		return errors.New("记录集状态必须是 ENABLE 或 DISABLE")
	}
	var updated huaweiRecordSet
	if err := c.do(ctx, http.MethodPut, recordSetStatusPath(recordsetID), nil,
		map[string]any{"status": status}, &updated); err != nil {
		return err
	}
	// 状态变更是异步的（PENDING_DISABLE / PENDING_ENABLE），等它落定再返回，
	// 避免紧接着的检测读到中间态而误判。
	return c.waitRecordSetSettled(ctx, updated.ZoneID, recordsetID)
}
