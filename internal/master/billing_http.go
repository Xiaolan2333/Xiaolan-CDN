package master

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// parseMoneyCents 把支付回调金额解析为整数分。
func parseMoneyCents(raw string) (int64, error) {
	v, err := model.ParseMoneyYuan(raw)
	return int64(v), err
}

// checkQuota 检查用户在套餐配额内是否可继续创建资源。
func (s *Server) checkQuota(w http.ResponseWriter, r *http.Request, kind string) bool {
	u := mustUser(r)
	if u.IsAdmin() {
		return true
	}
	up, err := s.store.GetUserPlan(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusForbidden, "无有效套餐，请先购买套餐")
		return false
	}
	var used, limit int64
	switch kind {
	case "domain":
		used, limit = up.Usage.Domains, int64(up.Plan.DomainLimit)
	case "node":
		used, limit = up.Usage.Nodes, int64(up.Plan.NodeLimit)
	case "rule":
		used, limit = up.Usage.Rules, int64(up.Plan.RuleLimit)
	default:
		return true
	}
	if limit > 0 && used >= limit {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("套餐配额已用尽（%s: %d/%d），请升级套餐", kind, used, limit))
		return false
	}
	return true
}

func (s *Server) listPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListPlans(r.Context(), true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

func (s *Server) myPlan(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	if u.IsAdmin() {
		writeJSON(w, http.StatusOK, map[string]any{"admin": true})
		return
	}
	up, err := s.store.GetUserPlan(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "无有效套餐")
		return
	}
	writeJSON(w, http.StatusOK, up)
}

func (s *Server) adminListPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListPlans(r.Context(), false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": plans})
}

func (s *Server) adminCreatePlan(w http.ResponseWriter, r *http.Request) {
	var p model.Plan
	if err := decodeJSON(w, r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.Name == "" || p.DurationDays <= 0 {
		writeErr(w, http.StatusBadRequest, "套餐名称与有效期必填")
		return
	}
	if err := s.store.CreatePlan(r.Context(), &p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

// planPatchInput 用指针区分“未提交”与“提交了 0/false”，
// 避免部分更新把字段清零或把套餐下架。
type planPatchInput struct {
	Name              *string      `json:"name"`
	Description       *string      `json:"description"`
	Price             *model.Money `json:"price"`
	DurationDays      *int         `json:"duration_days"`
	DomainLimit       *int         `json:"domain_limit"`
	NodeLimit         *int         `json:"node_limit"`
	RuleLimit         *int         `json:"rule_limit"`
	TrafficLimitBytes *int64       `json:"traffic_limit_bytes"`
	Active            *bool        `json:"is_active"`
}

// applyPlanPatch 把补丁应用到套餐，仅覆盖显式提交的字段。
func applyPlanPatch(p *model.Plan, in planPatchInput) {
	if in.Name != nil && *in.Name != "" {
		p.Name = *in.Name
	}
	if in.Description != nil {
		p.Description = *in.Description
	}
	if in.Price != nil && *in.Price >= 0 {
		p.Price = *in.Price
	}
	if in.DurationDays != nil && *in.DurationDays > 0 {
		p.DurationDays = *in.DurationDays
	}
	if in.DomainLimit != nil && *in.DomainLimit >= 0 {
		p.DomainLimit = *in.DomainLimit
	}
	if in.NodeLimit != nil && *in.NodeLimit >= 0 {
		p.NodeLimit = *in.NodeLimit
	}
	if in.RuleLimit != nil && *in.RuleLimit >= 0 {
		p.RuleLimit = *in.RuleLimit
	}
	if in.TrafficLimitBytes != nil && *in.TrafficLimitBytes >= 0 {
		p.TrafficLimitBytes = *in.TrafficLimitBytes
	}
	if in.Active != nil {
		p.Active = *in.Active
	}
}

func (s *Server) adminUpdatePlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.store.GetPlan(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "套餐不存在")
		return
	}
	var in planPatchInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	applyPlanPatch(&p, in)
	if err := s.store.UpdatePlan(r.Context(), &p); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) adminDeletePlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.DeletePlan(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func epaySign(params map[string]string, key string) string {
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if v == "" || k == "sign" || k == "sign_type" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(params[k])
		b.WriteString("&")
	}
	b.WriteString("key=")
	b.WriteString(key)
	sum := md5.Sum([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func (s *Server) payCreate(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	if u.IsAdmin() {
		writeErr(w, http.StatusBadRequest, "管理员无需购买套餐")
		return
	}
	var req struct {
		PlanID  int64  `json:"plan_id"`
		PayType string `json:"pay_type"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	plan, err := s.store.GetPlan(r.Context(), req.PlanID)
	if err != nil || !plan.Active {
		writeErr(w, http.StatusNotFound, "套餐不存在或已下架")
		return
	}
	if req.PayType == "" {
		req.PayType = "alipay"
	}
	// 单用户同一时间只有一个套餐：同套餐续费，不同套餐升级补差价。
	mode, amount := "new", plan.Price
	if current, err := s.store.GetUserPlan(r.Context(), u.ID); err == nil && current.Plan.ID > 0 {
		if current.Plan.ID == plan.ID {
			mode = "renew"
			amount = plan.Price
		} else {
			mode = "upgrade"
			amount = plan.Price - current.Plan.Price
			if amount < 0 {
				amount = 0
			}
		}
	}
	tradeNo := fmt.Sprintf("CDN%d%d", time.Now().UnixNano(), u.ID)
	if req.PayType == "balance" {
		balance, err := s.store.GetBalance(r.Context(), u.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if balance < amount {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("余额不足（余额 %s，需要 %s）", balance.YuanString(), amount.YuanString()))
			return
		}
		// 扣款、建单、激活套餐在一个事务内完成，避免扣款成功但订单未支付。
		if err := s.store.PayOrderWithBalance(r.Context(), u.ID, plan.ID, amount, tradeNo, mode); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "paid", "mode": mode, "out_trade_no": tradeNo, "amount": amount,
		})
		return
	}
	payURL, err := s.buildEpayURL(r.Context(), r, u.ID, plan.ID, amount, plan.Name, tradeNo, req.PayType, "plan", mode)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": mode, "out_trade_no": tradeNo, "pay_url": payURL, "amount": amount,
	})
}

// payRecharge 使用易支付为账号余额充值。
func (s *Server) payRecharge(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	if u.IsAdmin() {
		writeErr(w, http.StatusBadRequest, "管理员无需充值")
		return
	}
	var req struct {
		Amount  model.Money `json:"amount"`
		PayType string      `json:"pay_type"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Amount <= 0 {
		writeErr(w, http.StatusBadRequest, "充值金额必须大于 0")
		return
	}
	if req.PayType == "" {
		req.PayType = "alipay"
	}
	tradeNo := fmt.Sprintf("RC%d%d", time.Now().UnixNano(), u.ID)
	payURL, err := s.buildEpayURL(r.Context(), r, u.ID, 0, req.Amount, "余额充值", tradeNo, req.PayType, "recharge", "new")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"out_trade_no": tradeNo, "pay_url": payURL, "amount": req.Amount,
	})
}

// buildEpayURL 创建订单并生成易支付跳转地址。
func (s *Server) buildEpayURL(ctx context.Context, r *http.Request, userID, planID int64,
	amount model.Money, name, tradeNo, payType, kind, mode string) (string, error) {
	gateway, _ := s.store.GetMeta(ctx, "epay_url")
	pid, _ := s.store.GetMeta(ctx, "epay_pid")
	key, _ := s.store.GetMeta(ctx, "epay_key")
	if gateway == "" || pid == "" || key == "" {
		return "", fmt.Errorf("管理员尚未配置易支付")
	}
	if _, err := s.store.CreateOrder(ctx, userID, planID, amount, tradeNo, payType, kind, mode); err != nil {
		return "", err
	}
	params := map[string]string{
		"pid": pid, "money": amount.YuanString(), "name": name,
		"out_trade_no": tradeNo,
		"notify_url":   s.payURL(r, "/api/v1/pay/notify"),
		"return_url":   s.payURL(r, "/api/v1/pay/return"),
		"type":         payType,
	}
	params["sign"] = epaySign(params, key)
	params["sign_type"] = "MD5"
	query := url.Values{}
	for k, v := range params {
		query.Set(k, v)
	}
	return strings.TrimRight(gateway, "/") + "/pay/submit.php?" + query.Encode(), nil
}

func (s *Server) myBalance(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	balance, err := s.store.GetBalance(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"balance": balance})
}

func (s *Server) balanceLogs(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	logs, err := s.store.BalanceLogs(r.Context(), u.ID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) adminSetUserPlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		PlanID    int64  `json:"plan_id"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	expiresAt := time.Now().AddDate(100, 0, 0)
	if req.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, req.ExpiresAt); err == nil {
			expiresAt = t
		} else {
			writeErr(w, http.StatusBadRequest, "到期时间格式应为 RFC3339")
			return
		}
	}
	if err := s.store.SetUserPlan(r.Context(), id, req.PlanID, expiresAt); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id, "plan_id": req.PlanID, "expires_at": expiresAt})
}

func (s *Server) adminSetUserBalance(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Balance model.Money `json:"balance"`
		Remark  string      `json:"remark"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetBalance(r.Context(), id, req.Balance, req.Remark); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id, "balance": req.Balance})
}

func (s *Server) payURL(r *http.Request, path string) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host + path
}

// payNotify 是易支付异步回调（公开接口，依据 MD5 签名校验）。
// 处理失败必须返回 fail，否则易支付视为已送达不再重试，用户付款后订单会永久丢失。
func (s *Server) payNotify(w http.ResponseWriter, r *http.Request) {
	if _, err := s.payCallback(r); err != nil {
		s.log.Printf("[pay] 回调处理失败: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("fail"))
		return
	}
	_, _ = w.Write([]byte("success"))
}

// payReturn 是易支付同步跳转页面。
func (s *Server) payReturn(w http.ResponseWriter, r *http.Request) {
	order, err := s.payCallback(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": order.Status, "out_trade_no": order.OutTradeNo})
}

func (s *Server) payCallback(r *http.Request) (model.Order, error) {
	params := map[string]string{}
	for k, values := range r.URL.Query() {
		if len(values) > 0 {
			params[k] = values[0]
		}
	}
	if err := r.ParseForm(); err == nil {
		for k, values := range r.PostForm {
			if len(values) > 0 {
				params[k] = values[0]
			}
		}
	}
	key, _ := s.store.GetMeta(r.Context(), "epay_key")
	sign := params["sign"]
	delete(params, "sign")
	delete(params, "sign_type")
	if key == "" || sign != epaySign(params, key) {
		return model.Order{}, fmt.Errorf("签名校验失败")
	}
	tradeNo := params["out_trade_no"]
	if tradeNo == "" {
		return model.Order{}, fmt.Errorf("缺少订单号")
	}
	if params["trade_status"] != "" && params["trade_status"] != "TRADE_SUCCESS" {
		return model.Order{}, fmt.Errorf("支付未成功")
	}
	order, err := s.store.GetOrderByTradeNo(r.Context(), tradeNo)
	if err != nil {
		return model.Order{}, fmt.Errorf("订单不存在")
	}
	// 校验回调金额与订单金额一致，防止篡改 money 参数少付多得。
	// 金额统一换算为整数分后比较，避免 float64 精度误差。
	if raw := params["money"]; raw != "" {
		paidCents, err := parseMoneyCents(raw)
		if err != nil || paidCents != int64(order.Amount) {
			return model.Order{}, fmt.Errorf("回调金额与订单不一致")
		}
	}
	if err := s.store.MarkOrderPaid(r.Context(), tradeNo, params["trade_no"]); err != nil {
		return model.Order{}, err
	}
	return s.store.GetOrderByTradeNo(r.Context(), tradeNo)
}

func (s *Server) listOrders(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	userID := u.ID
	if u.IsAdmin() && r.URL.Query().Get("all") == "1" {
		userID = 0
	}
	orders, err := s.store.ListOrders(r.Context(), userID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"orders": orders})
}

func (s *Server) adminMarkPaid(w http.ResponseWriter, r *http.Request) {
	tradeNo := r.PathValue("trade")
	if err := s.store.MarkOrderPaid(r.Context(), tradeNo, "manual"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "paid"})
}

func (s *Server) getEpayConfig(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for _, k := range []string{"epay_url", "epay_pid", "epay_key"} {
		v, _ := s.store.GetMeta(r.Context(), k)
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putEpayConfig(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// default_cname（CNAME 接入地址）已移至「DNS 容灾」页设置。
	for _, k := range []string{"epay_url", "epay_pid", "epay_key"} {
		if v, ok := in[k]; ok {
			if err := s.store.SetMeta(r.Context(), k, v); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// addNode 手动添加节点。
func (s *Server) addNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		IP          string `json:"ip"`
		Port        string `json:"port"`
		AdminPort   string `json:"admin_port"`
		Token       string `json:"token"`
		IsL2        bool   `json:"is_l2"`
		// 缓存限制（字节），0 表示节点使用本地默认值。
		MaxObjectBytes int64 `json:"max_object_bytes"`
		MaxTotalBytes  int64 `json:"max_total_bytes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ID == "" || req.IP == "" {
		writeErr(w, http.StatusBadRequest, "节点 ID 与 IP 必填")
		return
	}
	if !validNodeID(req.ID) {
		writeErr(w, http.StatusBadRequest, "节点 ID 只能包含字母、数字、点、下划线与连字符，长度不超过 64")
		return
	}
	if err := validateCacheLimits(req.MaxObjectBytes, req.MaxTotalBytes); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// HTTP 数据面端口不在面板设置：默认 80（HTTPS 默认 443）。
	// 需要其它端口的节点在节点配置文件的 port / https_port 中设置。
	port := strings.TrimPrefix(strings.TrimSpace(req.Port), ":")
	if port == "" {
		port = "80"
	}
	// 管理端口：独立的端口（如 8000），不占用 HTTP/HTTPS 数据面端口。
	// 主控轮询状态与推送配置走 ip:管理端口/_admin/；留空回落到 HTTP 端口。
	adminPort := strings.TrimPrefix(strings.TrimSpace(req.AdminPort), ":")
	if adminPort == "" {
		adminPort = port
	}
	n := &model.Node{ID: req.ID, Name: req.Name, DisplayName: req.DisplayName, IsL2: req.IsL2,
		Address: req.IP + ":" + port, AdminAddress: req.IP + ":" + adminPort, Token: req.Token,
		MaxObjectBytes: req.MaxObjectBytes, MaxTotalBytes: req.MaxTotalBytes}
	if err := s.store.CreateNode(r.Context(), n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 新节点创建后立即触发一次轮询，让面板很快显示真实状态。
	go s.pollNodesOnce(context.Background())
	writeJSON(w, http.StatusCreated, n)
}
