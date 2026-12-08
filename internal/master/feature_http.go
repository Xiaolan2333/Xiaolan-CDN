package master

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func (s *Server) acmeChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	response, err := s.store.GetChallenge(r.Context(), token)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(response))
}

func (s *Server) getMyACME(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	cfg, err := s.store.GetACMEConfig(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg.AccountKey = ""
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) putMyACME(w http.ResponseWriter, r *http.Request) {
	u := mustUser(r)
	// 内置管理员（admin_token 登录，ID=0）同样保存「我的 CA 凭据」：
	// 该凭据只用于未归属（owner_id=0）的站点，见 SaveACMEConfig。
	var cfg ACMEConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveACMEConfig(r.Context(), u.ID, cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) getUserACME(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, err := s.store.GetACMEConfig(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) putUserACME(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var cfg ACMEConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveACMEConfig(r.Context(), id, cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// resolveDomain 解析请求中的域名（名称或 ID）并校验归属。
func (s *Server) resolveDomain(w http.ResponseWriter, r *http.Request, raw string) (model.Domain, bool) {
	var domain model.Domain
	var err error
	if id, convErr := strconv.ParseInt(raw, 10, 64); convErr == nil {
		domain, err = s.store.GetDomain(r.Context(), id)
	} else {
		domain, err = s.store.GetDomainByName(r.Context(), strings.ToLower(raw))
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return domain, false
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return domain, false
	}
	if !s.canAccessDomain(r, domain.ID) {
		forbidden(w)
		return domain, false
	}
	return domain, true
}

func (s *Server) issueCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain      string `json:"domain"`
		Synchronous bool   `json:"synchronous"` // 兼容脚本/测试，仍然同步等待
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain, ok := s.resolveDomain(w, r, req.Domain)
	if !ok {
		return
	}
	// ACME 只支持 HTTP-01，无法校验通配符域名（需要 DNS-01）；通配符证书必须手动上传。
	if strings.HasPrefix(domain.Name, "*.") {
		writeErr(w, http.StatusBadRequest,
			"通配符域名无法通过 HTTP-01 自动签发，请使用 DNS 验证方式申请证书后在「自定义 HTTPS 证书」中上传")
		return
	}
	// 记录签发前的证书来源，用于告知前端是否替换了自定义证书。
	hadCustom := false
	if info, _, _, err := s.store.GetCertificateInfo(r.Context(), domain.ID); err == nil {
		hadCustom = info.Source == model.CertIssuerCustom
	}
	// 未归属（owner_id=0）的站点按约定属于管理员（创建表单里 0=管理员）。
	// 管理员对其发起签发时自动把站点归属到当前管理员账号：
	// 「我的 CA 凭据」与后续自动续签都归于同一账号，避免
	// 「归属用户未配置 CA」的困扰，也不需要手工迁移归属。
	// 只对 owner_id=0 生效，不会碰已归属给其它用户的站点。
	u := mustUser(r)
	if domain.OwnerID == 0 && u.IsAdmin() && u.ID > 0 {
		if err := s.store.AdoptDomain(r.Context(), domain.ID, u.ID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		domain.OwnerID = u.ID
		s.log.Printf("[acme] 站点 %s 无归属（owner_id=0），已自动归属到执行签发的管理员 %s（用户 #%d）",
			domain.Name, u.Username, u.ID)
	}
	if req.Synchronous {
		if err := s.issueCertificate(r.Context(), domain); err != nil {
			s.log.Printf("签发证书 %s 失败: %v", domain.Name, err)
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		cfg, _ := s.store.GetACMEConfig(r.Context(), domain.OwnerID)
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "issued", "domain": domain.Name,
			"key_type": NormalizeCertKeyType(cfg.KeyType), "replaced": hadCustom,
		})
		return
	}
	// 默认异步：同一域名已有进行中的任务时直接复用，避免重复下单。
	if id, ok := s.issueJobs.activeForDomain(domain.ID); ok {
		if job, found := s.issueJobs.get(id); found {
			writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "reused": true})
			return
		}
	}
	job := s.startIssueJob(domain, hadCustom)
	// 202 表示已受理、尚未完成。前端据此改为轮询任务状态。
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

// getIssueJob 返回单个签发任务的状态，供前端轮询。
func (s *Server) getIssueJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, ok := s.issueJobs.get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "签发任务不存在或已过期")
		return
	}
	// 任务属于某个站点，必须校验该站点的访问权限。
	if !s.canAccessDomain(r, job.DomainID) {
		forbidden(w)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// listIssueJobs 返回当前用户可见的最近签发任务。
func (s *Server) listIssueJobs(w http.ResponseWriter, r *http.Request) {
	domainID := int64(0)
	if raw := r.URL.Query().Get("domain_id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "domain_id 无效")
			return
		}
		if !s.canAccessDomain(r, id) {
			forbidden(w)
			return
		}
		domainID = id
	}
	jobs := s.issueJobs.list(domainID, 20)
	if domainID == 0 {
		// 未指定站点时按权限过滤，普通用户只能看到自己站点的任务。
		// 管理员返回 nil，表示不限制。
		ids, err := s.ownedDomainIDs(r.Context(), mustUser(r))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ids != nil {
			allowed := make(map[int64]bool, len(ids))
			for _, id := range ids {
				allowed[id] = true
			}
			filtered := make([]IssueJob, 0, len(jobs))
			for _, j := range jobs {
				if allowed[j.DomainID] {
					filtered = append(filtered, j)
				}
			}
			jobs = filtered
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

// parseCustomCertificate 校验证书与私钥是否匹配、是否在有效期内。
//
// 不再校验证书域名与站点是否一致：用户可能为该站点上传通配符证书、
// 多域名证书，或先用占位域名签发的证书。域名是否真正匹配由浏览器在
// TLS 握手时判定，这里强制匹配反而会阻止合法用法。
func parseCustomCertificate(certPEM, keyPEM, domain string) (time.Time, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return time.Time{}, errors.New("证书 PEM 与私钥 PEM 均不能为空")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return time.Time{}, fmt.Errorf("证书与私钥不匹配或格式无效: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("解析证书失败: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore.Add(-time.Minute)) || now.After(leaf.NotAfter) {
		return time.Time{}, fmt.Errorf("证书不在有效期内（%s ~ %s）",
			leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	_ = domain // 保留参数以便记录日志，但不再做域名匹配校验
	return leaf.NotAfter, nil
}

// saveCustomCert 上传自定义证书，覆盖该域名的 ACME 证书并立即下发到节点。
func (s *Server) saveCustomCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain  string `json:"domain"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain, ok := s.resolveDomain(w, r, req.Domain)
	if !ok {
		return
	}
	expires, err := parseCustomCertificate(req.CertPEM, req.KeyPEM, domain.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveCertificate(r.Context(), domain.ID, domain.Name, req.CertPEM, req.KeyPEM,
		model.CertIssuerCustom, expires); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := s.store.BumpConfigVersion(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "domain": domain.Name, "source": "custom", "expires_at": expires,
	})
}

// deleteCert 删除域名当前证书（含自定义证书），节点将在下次同步后不再提供该证书。
func (s *Server) deleteCert(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	if _, _, err := s.store.GetCertificate(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "该域名没有证书")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.DeleteCertificate(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := s.store.BumpConfigVersion(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "deleted": id})
}

func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	certs, err := s.store.ListCertificates(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	allowed, err := s.ownedDomainNames(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := mustUser(r)
	out := make([]model.CertInfo, 0, len(certs))
	for _, c := range certs {
		if !u.IsAdmin() && !allowed[c.Domain] {
			continue
		}
		out = append(out, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

// getCertificate 返回单张证书的解析详情，供控制台「查看」使用。
// 站点归属校验（canAccessDomain）决定可见性：能访问该站点的用户即可查看
// 完整 PEM 与私钥，用于自助部署或迁移；不能访问该站点的用户返回 403。
func (s *Server) getCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	info, certPEM, keyPEM, err := s.store.GetCertificateInfo(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "该站点没有证书")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	detail, err := describeCertificate(info, certPEM)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	detail.HasKey = keyPEM != ""
	detail.CertPEM = certPEM
	detail.KeyPEM = keyPEM
	// 续签信息：自定义证书不自动续签；其余使用站点归属用户配置的阈值。
	// 用户没有 CA 配置时不参与自动续签（续签任务会直接跳过）。
	if info.Source != model.CertIssuerCustom {
		days := defaultACMERenewDays
		detail.AutoRenew = false
		if domain, err := s.store.GetDomain(r.Context(), id); err == nil {
			if cfg, err := s.store.GetACMEConfig(r.Context(), domain.OwnerID); err == nil && cfg.Provider != "" {
				detail.AutoRenew = true
				days = NormalizeRenewDays(cfg.RenewDays)
			}
		}
		detail.RenewDays = days
	}
	writeJSON(w, http.StatusOK, detail)
}

// describeCertificate 解析 PEM 链，填充展示用字段。
// 支持包含中间证书的完整链：链长、签发者取自叶子证书与后续块。
func describeCertificate(info model.CertInfo, certPEM string) (model.CertificateDetail, error) {
	d := model.CertificateDetail{CertInfo: info}
	rest := []byte(certPEM)
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return d, fmt.Errorf("解析证书失败: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return d, errors.New("证书内容为空或格式不正确")
	}
	leaf := certs[0]
	d.ChainLength = len(certs)
	d.Subject = leaf.Subject.String()
	d.CommonName = leaf.Subject.CommonName
	d.IssuerName = leaf.Issuer.String()
	d.SerialNumber = leaf.SerialNumber.Text(16)
	d.SignatureAlg = leaf.SignatureAlgorithm.String()
	d.IsCA = leaf.IsCA
	d.SelfSigned = leaf.Issuer.String() == leaf.Subject.String()
	d.DNSNames = append([]string{}, leaf.DNSNames...)
	d.OCSPServers = append([]string{}, leaf.OCSPServer...)
	d.CRLDistribution = append([]string{}, leaf.CRLDistributionPoints...)
	d.FingerprintSHA1 = fingerprint(leaf.Raw, crypto.SHA1)
	d.Fingerprint256 = fingerprint(leaf.Raw, crypto.SHA256)
	d.IssuedAt = leaf.NotBefore
	d.ExpiresAtUnix = leaf.NotAfter.Unix()
	d.DaysRemaining = int(time.Until(leaf.NotAfter).Hours() / 24)
	d.KeyType, d.KeyBits = keyDescription(leaf.PublicKey)
	if d.ExpiresAt.IsZero() {
		d.ExpiresAt = leaf.NotAfter
	}
	return d, nil
}

// fingerprint 返回冒号分隔的大写十六进制指纹，便于与浏览器/openssl 对照。
func fingerprint(raw []byte, h crypto.Hash) string {
	hasher := h.New()
	hasher.Write(raw)
	digest := hasher.Sum(nil)
	parts := make([]string, 0, len(digest))
	for _, b := range digest {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(parts, ":")
}

// keyDescription 返回公钥算法与位数。
func keyDescription(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA (" + k.Curve.Params().Name + ")", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return fmt.Sprintf("%T", pub), 0
	}
}

func (s *Server) createPrefetch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string   `json:"domain"`
		Paths  []string `json:"paths"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain, ok := s.resolveDomain(w, r, req.Domain)
	if !ok {
		return
	}
	if len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, "paths 不能为空")
		return
	}
	id, err := s.store.CreatePrefetch(r.Context(), domain.ID, req.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": id, "domain": domain.Name, "status": "pending"})
}

func (s *Server) listPrefetch(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.store.ListPrefetch(r.Context(), 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	allowed, err := s.ownedDomainNames(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := mustUser(r)
	if !u.IsAdmin() {
		filtered := make([]model.PurgeTask, 0, len(tasks))
		for _, t := range tasks {
			if allowed[t.Domain] {
				filtered = append(filtered, t)
			}
		}
		tasks = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListTraffic(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	allowed, err := s.ownedDomainNames(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := mustUser(r)
	out := make([]model.TrafficInfo, 0, len(all))
	for _, it := range all {
		if !u.IsAdmin() && !allowed[it.Domain] {
			continue
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"traffic": out})
}

func (s *Server) getLogRetention(w http.ResponseWriter, r *http.Request) {
	days, err := s.store.LogRetentionDays(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": days, "options": LogRetentionOptions})
}

func (s *Server) putLogRetention(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Days int `json:"days"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !ValidLogRetention(req.Days) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("保留天数必须为 %v 之一", LogRetentionOptions))
		return
	}
	if err := s.store.SetLogRetention(r.Context(), req.Days); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": req.Days})
}

func (s *Server) cleanupLogs(w http.ResponseWriter, r *http.Request) {
	if err := s.store.CleanupLogs(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

const gatePaused = `<!doctype html><html><head><meta charset="utf-8"><title>站点已暂停</title></head><body><h1>站点已暂停</h1><p>该站点已被管理员暂停，请稍后再访问。</p></body></html>`
const gateQuota = `<!doctype html><html><head><meta charset="utf-8"><title>流量不足</title></head><body><h1>流量不足</h1><p>该站点流量已用尽，请联系站点管理员。</p></body></html>`

// gate 是主控数据面入口：超限直接返回页面，正常则 302 到健康节点。
func (s *Server) gate(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(r.URL.Query().Get("domain"))
	if name == "" {
		http.Error(w, "domain required", http.StatusBadRequest)
		return
	}
	domain, err := s.store.GetDomainByName(r.Context(), name)
	if err != nil {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	st, err := s.store.GetSettings(r.Context(), domain.ID)
	if err != nil {
		http.Error(w, "settings error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if st.Paused {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(gatePaused))
		return
	}
	used, _ := s.store.TrafficByDomain(r.Context(), domain.ID)
	if st.TrafficLimitBytes > 0 && used >= st.TrafficLimitBytes {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(gateQuota))
		return
	}
	// 未超限时把流量调度到在线节点：轮询选择，避免所有请求都压到第一个节点。
	nodes, _ := s.store.ListNodes(r.Context(), true)
	healthy := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if n.Address != "" {
			healthy = append(healthy, n)
		}
	}
	if len(healthy) == 0 {
		http.Error(w, "no healthy node", http.StatusServiceUnavailable)
		return
	}
	seq := s.gateSeq.Add(1)
	target := healthy[int(seq%uint64(len(healthy)))]
	targetPath := r.URL.Query().Get("path")
	if targetPath == "" || !strings.HasPrefix(targetPath, "/") {
		targetPath = "/"
	}
	// 与来访请求保持同一 scheme：节点只开 HTTPS 时不能把用户调度到 http。
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	if v, err := s.store.GetMeta(r.Context(), "gate_https"); err == nil && v == "1" {
		scheme = "https"
	}
	http.Redirect(w, r, scheme+"://"+target.Address+targetPath, http.StatusFound)
}
