package master

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func caDirectory(provider string) string {
	switch strings.ToLower(provider) {
	case "zerossl":
		return "https://acme.zerossl.com/v2/DV90"
	case "google":
		return "https://dv.acme-v02.api.pki.goog/directory"
	default:
		return acme.LetsEncryptURL
	}
}

func parseAccountKey(raw string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("账户密钥 PEM 无效")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("不支持的账户密钥类型")
	}
	return signer, nil
}

func generateAccountKey() (crypto.Signer, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

func decodeEAB(value string) []byte {
	if raw, err := base64.RawURLEncoding.DecodeString(value); err == nil {
		return raw
	}
	if raw, err := base64.URLEncoding.DecodeString(value); err == nil {
		return raw
	}
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil {
		return raw
	}
	return []byte(value)
}

// generateDomainKey 按指定算法生成证书私钥，返回签名器与 PEM 编码。
// 支持 ECC256 / ECC384 / RSA2048 / RSA4096，未知值回落 RSA2048。
func generateDomainKey(keyType string) (crypto.Signer, string, error) {
	switch NormalizeCertKeyType(keyType) {
	case CertKeyECC384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, "", err
		}
		return key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
	case CertKeyRSA2048:
		return generateRSAKey(2048)
	case CertKeyRSA4096:
		return generateRSAKey(4096)
	case CertKeyECC256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, "", err
		}
		return key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
	default:
		return generateRSAKey(2048)
	}
}

// generateRSAKey 生成 RSA 私钥并编码为 PKCS#8 PEM（兼容性最好）。
func generateRSAKey(bits int) (crypto.Signer, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// issueCertificate 使用指定用户的 CA 凭据为域名签发证书（HTTP-01）。
//
// 关键保证：只有 CA 完整签发成功（拿到证书链）后才会写入数据库，
// 因此站点已有的自定义证书在整个签发过程中始终有效；签名失败、
// 校验超时或 CA 拒绝时旧证书保持不变，不会出现「证书被清空」的窗口。
func (s *Server) issueCertificate(ctx context.Context, domain model.Domain) error {
	cfg, err := s.store.GetACMEConfig(ctx, domain.OwnerID)
	if err != nil {
		return err
	}
	// 没有管理员全局默认 CA：域名所属用户必须先保存自己的 CA 凭据。
	// 之前会静默回落到管理员全局账户，导致「改了 CA 配置不生效」、
	// 签发用了别人的账户/邮箱/EAB，排查起来非常困难。
	if strings.TrimSpace(cfg.Provider) == "" {
		if domain.OwnerID == 0 {
			return fmt.Errorf("站点 %s 未归属任何用户（owner_id=0），其 CA 凭据归属内置管理员账号："+
				"请用管理令牌（admin_token）调用 PUT /api/v1/users/me/acme 保存，"+
				"或在「站点管理」把该站点归属到已配置 CA 的用户", domain.Name)
		}
		owner := fmt.Sprintf("#%d", domain.OwnerID)
		if ou, uerr := s.store.GetUserByID(ctx, domain.OwnerID); uerr == nil && strings.TrimSpace(ou.Username) != "" {
			owner = fmt.Sprintf("#%d（%s）", domain.OwnerID, ou.Username)
		}
		return fmt.Errorf("站点 %s 的归属用户 %s 尚未配置 CA 凭据；"+
			"请该用户在「证书与 CA → 我的 CA 凭据」保存（服务商/邮箱/EAB），"+
			"或由管理员在「用户管理」中为其配置（PUT /api/v1/users/{id}/acme）后再签发", domain.Name, owner)
	}
	saveAccountCfg := func(c ACMEConfig) error {
		return s.store.SaveACMEConfig(ctx, domain.OwnerID, c)
	}
	var accountKey crypto.Signer
	if cfg.AccountKey != "" {
		accountKey, err = parseAccountKey(cfg.AccountKey)
		if err != nil {
			return err
		}
	} else {
		accountKey, cfg.AccountKey, err = generateAccountKey()
		if err != nil {
			return err
		}
		if err := saveAccountCfg(cfg); err != nil {
			return err
		}
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: caDirectory(cfg.Provider)}
	acct := &acme.Account{}
	if cfg.Email != "" {
		acct.Contact = []string{"mailto:" + cfg.Email}
	}
	if cfg.EABKID != "" && cfg.EABHMAC != "" {
		acct.ExternalAccountBinding = &acme.ExternalAccountBinding{
			KID: cfg.EABKID, Key: decodeEAB(cfg.EABHMAC),
		}
	}
	// 账户密钥已持久化：先查询该密钥对应的账户是否已存在。
	// 直接调用 Register 在账户已注册时会被 CA 拒绝
	// （Let's Encrypt 返回 "account already exists"），导致续签永久失败。
	registered, err := client.GetReg(ctx, "")
	if err == nil && registered != nil {
		// 已存在：直接复用，按配置更新联系邮箱（失败不影响签发）。
		client.KID = acme.KeyID(registered.URI)
		acct.URI = registered.URI
		if cfg.Email != "" {
			updated, uerr := client.UpdateReg(ctx, acct)
			if uerr == nil && updated != nil && updated.URI != "" {
				client.KID = acme.KeyID(updated.URI)
			}
		}
	} else {
		// 不存在（或查询失败）：走注册流程。
		registered, err = client.Register(ctx, acct, func(tos string) bool { return true })
		if err != nil && registered == nil {
			// 并发场景下另一个请求可能刚刚注册成功，再查一次避免误报。
			if again, gerr := client.GetReg(ctx, ""); gerr == nil && again != nil {
				registered = again
			} else {
				return fmt.Errorf("ACME 注册失败: %w", err)
			}
		}
		if registered != nil && registered.URI != "" {
			client.KID = acme.KeyID(registered.URI)
		}
	}

	order, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: domain.Name}})
	if err != nil {
		return fmt.Errorf("创建 ACME 订单失败: %w", err)
	}
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if authz.Status == acme.StatusInvalid {
			return fmt.Errorf("域名 %s 的授权已被 CA 标记无效（可能是域名未解析到本节点或 80 端口不可达）", domain.Name)
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return fmt.Errorf("CA 未提供 http-01 校验方式")
		}
		response, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		// 挑战应答必须立刻下发到节点，否则 CA 来校验时节点上还没有这个 token，
		// 校验会直接失败（表现为 Let's Encrypt 订单 invalid、ZeroSSL 一直等待）。
		// 挑战保存与配置版本递增必须在同一事务内完成，否则可能出现
		// 挑战已入库但节点收不到新快照的窗口。
		if err := s.store.SaveChallengeAndBumpConfigVersion(ctx, chal.Token, response, 30*time.Minute); err != nil {
			return fmt.Errorf("下发 ACME 挑战失败: %w", err)
		}
		if err := s.waitChallengeReachable(ctx, domain.Name, chal.Token, response); err != nil {
			return err
		}
		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("接受校验失败: %w", err)
		}
	}
	// 订单等待必须有单独的超时：acme 库的 WaitOrder 是无限循环，
	// CA 一直返回 pending 时（ZeroSSL 偶发）会挂到整个请求超时为止，
	// 前端表现为「一直等待」。这里限制在 4 分钟，留出重试余地。
	orderCtx, orderCancel := context.WithTimeout(ctx, 4*time.Minute)
	defer orderCancel()
	if _, err := client.WaitOrder(orderCtx, order.URI); err != nil {
		return fmt.Errorf("等待签发失败: %s%s",
			describeACMEError(err), s.authzDiagnosis(ctx, client, order.AuthzURLs, domain.Name))
	}

	domainKey, keyPEM, err := generateDomainKey(cfg.KeyType)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domain.Name}, DNSNames: []string{domain.Name},
	}, domainKey)
	if err != nil {
		return err
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("签发证书失败: %w", err)
	}
	// 证书落地前的完整校验：内容完整、域名覆盖、与私钥配对。
	// 只有全部通过才会写入数据库，因此在 CA 完成签发前的任何阶段失败，
	// 站点现有的（可能是自定义的）证书都不会被覆盖或清空。
	certPEM, notAfter, err := validateIssuedCert(der, keyPEM, domain.Name)
	if err != nil {
		return err
	}
	if err := s.store.SaveCertificate(ctx, domain.ID, domain.Name, certPEM, keyPEM,
		cfg.Provider, notAfter); err != nil {
		return err
	}
	_, err = s.store.BumpConfigVersion(ctx)
	return err
}

// validateIssuedCert 校验 CA 返回的证书链并返回 PEM 与到期时间。
//
// 三道校验缺一不可，任何一道失败都保留站点原证书：
//  1. 证书链非空且能解析；
//  2. 叶子证书覆盖目标域名（防止 CA 返回错误域名的证书）；
//  3. 证书与本次生成的私钥配对（防止私钥/证书错配导致 HTTPS 不可用）。
func validateIssuedCert(der [][]byte, keyPEM, domain string) (string, time.Time, error) {
	if len(der) == 0 {
		return "", time.Time{}, errors.New("CA 未返回证书")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return "", time.Time{}, fmt.Errorf("CA 返回的证书无法解析，保留原证书: %w", err)
	}
	if !certCoversDomain(leaf, domain) {
		return "", time.Time{}, fmt.Errorf("CA 返回的证书未覆盖域名 %s，保留原证书", domain)
	}
	var certPEM strings.Builder
	for _, block := range der {
		certPEM.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block}))
	}
	if _, err := tls.X509KeyPair([]byte(certPEM.String()), []byte(keyPEM)); err != nil {
		return "", time.Time{}, fmt.Errorf("CA 返回的证书与新私钥不匹配，保留原证书: %w", err)
	}
	return certPEM.String(), leaf.NotAfter, nil
}

// certCoversDomain 判断证书的 SAN（或 CN）是否覆盖指定域名。
func certCoversDomain(leaf *x509.Certificate, domain string) bool {
	name := strings.ToLower(strings.Trim(strings.TrimSuffix(strings.TrimSpace(domain), "."), " "))
	names := leaf.DNSNames
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	for _, n := range names {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(n), "."), name) {
			return true
		}
	}
	return false
}

// challengeProbeResult 是一次挑战可达性探测的结果。
type challengeProbeResult struct {
	ok          bool  // 正确返回了挑战内容
	unreachable bool  // 连接失败（主控访问不到目标，不能代表 CA 也访问不到）
	notFound    bool  // 404：地址可达但上面没有这个挑战
	unbound     bool  // 418：站点未绑定到该节点
	err         error // 其它失败原因（内容不符、5xx 等）
}

// probeChallenge 向一个挑战地址探测一次是否可访问。
//
// 探测必须与 CA 的 HTTP-01 校验完全一致：URL 决定连到哪台服务器，
// Host 头决定节点按哪个站点路由。公网地址用域名本身（80 端口，Host
// 即域名）；节点直连地址用节点 IP 的 80 端口并显式带上域名 Host。
func probeChallenge(ctx context.Context, client *http.Client, base, domain, token, want string) challengeProbeResult {
	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet,
		strings.TrimRight(base, "/")+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return challengeProbeResult{err: err}
	}
	// 节点按 Host 做虚拟主机路由，不带域名会命中默认站点或直接拒绝。
	req.Host = domain
	resp, err := client.Do(req)
	if err != nil {
		return challengeProbeResult{unreachable: true, err: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == strings.TrimSpace(want):
		return challengeProbeResult{ok: true}
	case resp.StatusCode == http.StatusOK:
		return challengeProbeResult{err: errors.New("返回的挑战内容不符")}
	case resp.StatusCode == http.StatusTeapot:
		return challengeProbeResult{unbound: true, err: errors.New("返回 418，站点未绑定到该节点")}
	case resp.StatusCode == http.StatusNotFound:
		return challengeProbeResult{notFound: true, err: errors.New("返回 404，该地址上没有这个挑战")}
	default:
		return challengeProbeResult{err: fmt.Errorf("返回 %d", resp.StatusCode)}
	}
}

// challengeTarget 是一个可探测的挑战地址。
type challengeTarget struct {
	addr     string // 完整基址（含端口），例如 http://192.0.2.1:80
	name     string // 错误信息中的目标名
	isPublic bool   // true 表示公网挑战地址（CA 校验真正访问的地址）
}

// nodePort80Base 从节点登记地址里取出主机部分，拼出该节点 80 端口的基址。
//
// CA 的 HTTP-01 校验固定走 80 端口；节点登记的数据面/管理面端口与
// 公网入口可能完全不同，因此探测必须显式使用 80，而不是登记端口。
func nodePort80Base(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimRight(addr, "/")
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "" {
		return ""
	}
	// IPv6 字面量在 URL 里必须放在方括号内。
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return "http://" + host + ":80"
}

// checkChallengeTargets 在提交 CA 校验前验证挑战地址已就绪。
//
// 判定以「公网挑战地址」为准（http://域名:80/.well-known/acme-challenge/{token}，
// Host 为域名）——它就是 CA 将要访问的地址：
//   - 返回正确内容 → 挑战已就绪，立即放行；
//   - 返回 404/418/内容不符 → CA 校验会拿到同样的响应，阻断并给出诊断；
//   - 连接失败（超时/拒绝）→ 可能是主控自身网络问题，不据此阻断。
//
// 每个节点再按「节点 IP 的 80 端口 + 域名 Host」各探测一次，仅用于诊断：
// 区分「域名没有解析到节点」和「挑战没有下发到节点」。
func (s *Server) checkChallengeTargets(ctx context.Context, domain, token, want string, targets []challengeTarget) error {
	return s.checkChallengeTargetsWithTimeout(ctx, domain, token, want, targets, nil, 60*time.Second)
}

// checkChallengeTargetsWithTimeout 的 pusher 在每轮探测前主动把含挑战的
// 配置快照推送到节点管理面，返回（成功接收的节点数, 失败原因列表）。
// 传 nil 表示不做主动推送（仅被动探测，用于测试）。
func (s *Server) checkChallengeTargetsWithTimeout(ctx context.Context, domain, token, want string, targets []challengeTarget, pusher func() (int, []string), timeout time.Duration) error {
	if len(targets) == 0 {
		return errors.New("没有可用的边缘节点，无法完成 HTTP-01 校验；请先添加并上线节点")
	}
	var public *challengeTarget
	nodes := make([]challengeTarget, 0, len(targets))
	for i := range targets {
		if targets[i].isPublic {
			public = &targets[i]
		} else {
			nodes = append(nodes, targets[i])
		}
	}
	deadline := time.Now().Add(timeout)
	var (
		lastErr      error
		publicErr    error    // 公网地址最近一次的明确失败（非网络层）
		nodeOK       []string // 80 端口已能正确应答的节点
		nodeFail     []string // 返回明确失败的节点（404/418/内容不符等）
		nodeOKSeen   = map[string]bool{}
		nodeFailSeen = map[string]bool{}
		// 推送结果：挑战只经「主控 → 节点管理面」到达节点，
		// 推送失败是 404 的第一嫌疑，必须优先报告。
		pushedAtLeastOnce bool
		pushFailRounds    int
		lastPushErrs      []string
	)
	for {
		// 0) 主动推送：不等 5 秒的轮询周期，探测期间每轮推一次。
		if pusher != nil {
			okCount, errs := pusher()
			if okCount > 0 {
				pushedAtLeastOnce = true
				pushFailRounds = 0
			} else {
				pushFailRounds++
				lastPushErrs = errs
				// 连续两轮一个节点都推不进去：节点永远拿不到这个新 token，
				// 不必等满 60 秒，直接报告推送链路的真实错误。
				if pushFailRounds >= 2 {
					return pushFailureError(lastPushErrs)
				}
			}
		}
		// 1) 公网挑战地址：权威判定。
		if public != nil {
			res := probeChallenge(ctx, s.client, public.addr, domain, token, want)
			switch {
			case res.ok:
				// CA 将访问的地址已能返回正确挑战，直接提交。
				return nil
			case res.unreachable:
				lastErr = fmt.Errorf("访问公网挑战地址失败: %w", res.err)
			default:
				publicErr = fmt.Errorf("公网挑战地址 http://%s/.well-known/acme-challenge/%s %v",
					domain, token, res.err)
				lastErr = publicErr
			}
		}
		// 2) 逐节点诊断（并行：避免某个不可达节点的 6 秒超时串行拖满一轮）。
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, t := range nodes {
			wg.Add(1)
			go func(t challengeTarget) {
				defer wg.Done()
				res := probeChallenge(ctx, s.client, t.addr, domain, token, want)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case res.ok:
					if !nodeOKSeen[t.name] {
						nodeOKSeen[t.name] = true
						nodeOK = append(nodeOK, t.name)
					}
				case res.unreachable:
					// 连不上节点 80：不能作为阻断依据（主控与节点可能不同网络）。
					lastErr = fmt.Errorf("节点 %s 的 80 端口访问失败: %v", t.name, res.err)
				default:
					if !nodeFailSeen[t.name] {
						nodeFailSeen[t.name] = true
						nodeFail = append(nodeFail, fmt.Sprintf("节点 %s 的 80 端口%v", t.name, res.err))
					}
					lastErr = fmt.Errorf("节点 %s 的 80 端口%v", t.name, res.err)
				}
			}(t)
		}
		wg.Wait()
		if time.Now().After(deadline) {
			if publicErr == nil {
				// 公网地址始终连不上：无法据此判断 CA 也访问不到，放行。
				if s.log != nil {
					if len(nodeOK) > 0 {
						s.log.Printf("[acme] 主控无法访问公网挑战地址（%v），但节点 %s 的 80 端口已能应答挑战，将继续提交 CA 校验: %s",
							lastErr, strings.Join(nodeOK, "、"), domain)
					} else {
						s.log.Printf("[acme] 无法从主控探测挑战地址（%v），将继续提交 CA 校验: %s", lastErr, domain)
					}
				}
				return nil
			}
			// 从未有任何节点成功接收推送：404 的直接原因是推送链路，
			// 而不是域名解析或 80 端口。
			if pusher != nil && !pushedAtLeastOnce {
				return pushFailureError(lastPushErrs)
			}
			// 公网地址返回了明确失败：CA 校验会拿到同样的响应，阻断并诊断。
			hint := "（请确认：域名 A 记录已解析到节点公网 IP、80 端口可从公网访问、站点已绑定到节点）"
			if len(nodeOK) > 0 {
				return fmt.Errorf("%w；节点 %s 的 80 端口已能应答挑战，说明挑战已下发，域名很可能没有解析到该节点%s",
					publicErr, strings.Join(nodeOK, "、"), hint)
			}
			if len(nodeFail) > 0 {
				return fmt.Errorf("%w；节点 80 端口同样失败（%s）%s",
					publicErr, strings.Join(nodeFail, "；"), hint)
			}
			return fmt.Errorf("%w%s", publicErr, hint)
		}
		// 2 秒重试足够快又不会打爆节点（配置推送本身另有 5 秒轮询周期）。
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// pushFailureError 把「挑战从未推送到节点」的失败翻译成可操作的说明。
func pushFailureError(errs []string) error {
	if len(errs) == 0 {
		return errors.New("主控无法把含 ACME 挑战的配置推送到任何节点" +
			"（节点缺少管理面地址或通信令牌）；节点收不到配置时挑战地址永远是 404，" +
			"请先在节点管理里补全管理面地址与通信令牌")
	}
	return fmt.Errorf("主控无法把含 ACME 挑战的配置推送到节点管理面（%s）；"+
		"节点收不到配置时挑战地址永远是 404，请检查主控到节点管理端口的网络、防火墙与安全组放行",
		strings.Join(errs, "；"))
}

// waitChallengeReachable 确认 ACME 挑战应答已能在 CA 将访问的地址上取到。
//
// 这是 HTTP-01 成败的关键：CA 会立刻从公网拉取
// http://{domain}:80/.well-known/acme-challenge/{token}（Host 为域名）。
// 挑战应答只经「主控 → 节点管理面」的配置推送到达节点，所以这里在探测
// 期间每轮主动推送一次（不等 5 秒的轮询周期），推送失败会成为最终错误的
// 直接原因，而不是让用户面对一个看不出线索的 404。
func (s *Server) waitChallengeReachable(ctx context.Context, domain, token, want string) error {
	// 独立超时：即使调用方 Context 没有截止时间，也不能让节点不可达、
	// 数据库查询或管理面推送把整个签发流程无限期挂住。
	probeCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	nodes, err := s.store.ListNodes(probeCtx, false)
	if err != nil {
		return fmt.Errorf("查询节点失败: %w", err)
	}
	if len(nodes) == 0 {
		return errors.New("没有可用的边缘节点，无法完成 HTTP-01 校验；请先添加并上线节点")
	}
	pusher := func() (int, []string) {
		snap, err := s.currentSnapshot(probeCtx)
		if err != nil {
			return 0, []string{"生成配置快照失败: " + err.Error()}
		}
		// 推送前先确认挑战真的在快照里：挑战若被过期/时间过滤，
		// 推送再成功节点上也没有这个 token。
		hasToken := false
		for _, c := range snap.ACMEChallenges {
			if c.Token == token {
				hasToken = true
				break
			}
		}
		if !hasToken {
			return 0, []string{"挑战未进入配置快照（挑战可能已过期或被数据库时间过滤）"}
		}
		okCount := 0
		var errs []string
		for _, n := range nodes {
			addr := pushAddr(n)
			if strings.TrimSpace(addr) == "" || n.Token == "" {
				continue
			}
			if err := s.pushNodeConfig(probeCtx, normalizeNodeAddr(addr), n.Token, snap); err != nil {
				errs = append(errs, fmt.Sprintf("节点 %s（%s）: %v", n.Name, addr, err))
				continue
			}
			okCount++
		}
		return okCount, errs
	}
	targets := []challengeTarget{{
		// 公网挑战地址：与 CA 的 HTTP-01 校验完全一致（80 端口、Host 为域名）。
		addr: "http://" + domain, name: "公网挑战地址", isPublic: true,
	}}
	for _, n := range nodes {
		// 节点诊断地址：节点 IP 的 80 端口。登记的数据面/管理面端口都不是
		// CA 校验入口，不能拿来探测。
		if base := nodePort80Base(n.Address); base != "" {
			targets = append(targets, challengeTarget{addr: base, name: n.Name})
		}
	}
	return s.checkChallengeTargetsWithTimeout(probeCtx, domain, token, want, targets, pusher, 60*time.Second)
}

// describeACMEError 把 ACME 库里含义模糊的错误翻译成可操作的说明。
//
// `acme: order ... status: invalid` 是最常见的报错，但它只说明订单失败，
// 真正的原因（域名不可达、404、DNS 未解析等）在授权对象的 challenges 里。
// 这里结合已知模式补上处置建议，减少用户排查成本。
func describeACMEError(err error) string {
	if err == nil {
		return ""
	}
	var orderErr *acme.OrderError
	if errors.As(err, &orderErr) {
		switch orderErr.Status {
		case acme.StatusInvalid:
			return "CA 判定订单无效，通常是 HTTP-01 校验失败：" +
				"请确认域名已解析到本系统节点、80 端口（含防火墙/安全组）可从公网访问、" +
				"且站点已绑定到至少一个在线节点。原始错误: " + err.Error()
		case acme.StatusPending:
			return "CA 侧订单长时间处于处理中，请稍后重试。原始错误: " + err.Error()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "等待 CA 响应超时（CA 负载较高或网络不稳定），请稍后重试。原始错误: " + err.Error()
	}
	if errors.Is(err, context.Canceled) {
		return "签发被取消。原始错误: " + err.Error()
	}
	return err.Error()
}

// authzDiagnosis 在订单等待失败（超时或被判 invalid）后，向 CA 查询
// 授权对象的实时状态，把 HTTP-01 校验的真实进展/错误带回给用户。
//
// 「等待 CA 响应超时」本身看不出原因——真正的原因在授权的 challenge
// 记录里（DNS 错误、连接超时、5xx 等）。查询失败时静默返回空串，
// 不掩盖原始错误。
func (s *Server) authzDiagnosis(ctx context.Context, client *acme.Client, authzURLs []string, domain string) string {
	if len(authzURLs) == 0 {
		return ""
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	seen := map[string]bool{}
	var parts []string
	for _, u := range authzURLs {
		authz, err := client.GetAuthorization(dctx, u)
		if err != nil {
			continue
		}
		for _, c := range authz.Challenges {
			if c.Type != "http-01" {
				continue
			}
			var msg string
			switch {
			case c.Error != nil:
				var pd *acme.Error
				if errors.As(c.Error, &pd) {
					msg = fmt.Sprintf("CA 校验记录: %s（%s）", pd.ProblemType, pd.Detail)
				} else {
					msg = "CA 校验记录: " + c.Error.Error()
				}
			case authz.Status != acme.StatusValid:
				msg = fmt.Sprintf("CA 侧 HTTP-01 校验未完成（授权状态 %s），CA 会持续访问 "+
					"http://%s/.well-known/acme-challenge/{token}，请确认该地址可从公网 80 端口访问",
					authz.Status, domain)
			default:
				continue
			}
			if !seen[msg] {
				seen[msg] = true
				parts = append(parts, msg)
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "；" + strings.Join(parts, "；")
}

// BumpConfigVersion 递增配置版本（独立事务）。
func (s *Store) BumpConfigVersion(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	v, err := s.bumpConfigVersion(ctx, tx)
	if err != nil {
		return 0, err
	}
	return v, tx.Commit()
}

// renewCertificates 定期续期即将过期的证书。
//
// 续签阈值由每个用户 CA 配置中的「续签时间」（天数，默认 60）决定：
// 证书剩余有效期小于该天数时发起续签；用户未单独配置时继承管理员全局值。
//
// 续期同样走后台任务，避免一轮续期任务里多个域名串行阻塞 ticker，
// 也避免单个域名的 CA 交互卡住整个续期周期。
func (s *Server) renewCertificates(ctx context.Context) {
	pending, err := s.store.ExpiringCertificates(ctx)
	if err != nil {
		s.log.Printf("查询待续期证书失败: %v", err)
		return
	}
	for _, item := range pending {
		d := item.Domain
		// 通配符证书需要 DNS-01 验证，只能手动上传，不能自动续期。
		if strings.HasPrefix(d.Name, "*.") {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		// 已经有一个进行中的签发任务时跳过，避免同域名并发下单。
		if _, running := s.issueJobs.activeForDomain(d.ID); running {
			continue
		}
		// 只对 ACME 来源续期：自定义证书不自动续期，避免覆盖用户上传的证书。
		if info, _, _, err := s.store.GetCertificateInfo(ctx, d.ID); err == nil {
			if info.Source == model.CertIssuerCustom {
				continue
			}
		}
		job := s.startIssueJob(d, false)
		s.log.Printf("证书 %s 即将过期（剩余 %.0f 天，阈值 %d 天），已提交后台续期任务 %s",
			d.Name, time.Until(item.ExpiresAt).Hours()/24, item.RenewDays, job.ID)
	}
}
