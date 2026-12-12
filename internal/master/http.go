package master

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

//go:embed web
var webFS embed.FS

type Server struct {
	cfg          config.Master
	store        *Store
	client       *http.Client
	log          *log.Logger
	settings     atomic.Value // MasterSettings，定期从数据库刷新
	gateSeq      atomic.Uint64
	ocsp         *ocspCache
	pollFailures *pollFailureTracker // 节点连续轮询失败计数，用于离线判定
	lastSnap     atomic.Value        // *model.Snapshot，快照构建失败时的回落
	issueJobs    *issueJobStore      // ACME 后台签发任务
	dnsEvalMu    sync.Mutex          // DNS 容灾检测/切换状态串行化，防止并发评估竞态
}

// NewServer 创建主控 HTTP 服务。
func NewServer(cfg config.Master, store *Store, logger *log.Logger) *Server {
	s := &Server{
		cfg: cfg, store: store,
		// 节点轮询需要推送较大的配置快照，超时过短会在慢网络下误判失败；
		// 单个请求本身还有 8 秒的上下文超时兜底。
		client:       &http.Client{Timeout: 20 * time.Second},
		log:          logger,
		ocsp:         newOCSPCache(),
		pollFailures: newPollFailureTracker(),
		issueJobs:    newIssueJobStore(),
	}
	s.refreshSettings()
	return s
}

func (s *Server) setting() MasterSettings {
	if v := s.settings.Load(); v != nil {
		return v.(MasterSettings)
	}
	return MasterSettings{HeartbeatTimeoutSec: 15, PurgeIntervalSec: 5}
}

// refreshSettings 从数据库重新加载主控参数。
func (s *Server) refreshSettings() {
	settings, err := s.store.LoadMasterSettings(context.Background())
	if err != nil {
		s.log.Printf("加载主控设置失败: %v", err)
		return
	}
	s.settings.Store(settings)
}

// Handler 返回主控的路由处理器。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 节点通信已改为「主控 → 节点」单向：节点不再主动注册、心跳或拉配置。
	// 主控通过节点管理面（/_admin/*）轮询状态并推送配置，详见 node_push.go。
	// 旧的反向接口（register / heartbeat / logs / config）保留仅为向后兼容
	// 已部署的旧节点，新节点不会调用它们。

	// 新功能：证书、预热、流量、主控入口。
	mux.HandleFunc("GET /api/v1/acme/challenge/{token}", s.acmeChallenge)
	mux.HandleFunc("GET /api/v1/users/me/acme", s.authMiddleware(s.getMyACME))
	mux.HandleFunc("PUT /api/v1/users/me/acme", s.authMiddleware(s.putMyACME))
	mux.HandleFunc("GET /api/v1/users/{id}/acme", s.adminOnlyUser(s.getUserACME))
	mux.HandleFunc("PUT /api/v1/users/{id}/acme", s.adminOnlyUser(s.putUserACME))
	mux.HandleFunc("POST /api/v1/certificates/issue", s.authMiddleware(s.issueCert))
	mux.HandleFunc("GET /api/v1/certificates/issue", s.authMiddleware(s.listIssueJobs))
	mux.HandleFunc("GET /api/v1/certificates/issue/{id}", s.authMiddleware(s.getIssueJob))
	mux.HandleFunc("POST /api/v1/certificates/custom", s.authMiddleware(s.saveCustomCert))
	mux.HandleFunc("DELETE /api/v1/certificates/{id}", s.authMiddleware(s.deleteCert))
	mux.HandleFunc("GET /api/v1/certificates", s.authMiddleware(s.listCertificates))
	mux.HandleFunc("GET /api/v1/certificates/{id}", s.authMiddleware(s.getCertificate))
	mux.HandleFunc("GET /api/v1/certificates/ocsp", s.authMiddleware(s.getOCSPStatus))
	mux.HandleFunc("POST /api/v1/prefetch", s.authMiddleware(s.createPrefetch))
	mux.HandleFunc("GET /api/v1/prefetch", s.authMiddleware(s.listPrefetch))
	mux.HandleFunc("GET /api/v1/traffic", s.authMiddleware(s.getTraffic))
	mux.HandleFunc("GET /api/v1/admin/log-retention", s.adminOnlyUser(s.getLogRetention))
	mux.HandleFunc("PUT /api/v1/admin/log-retention", s.adminOnlyUser(s.putLogRetention))
	mux.HandleFunc("POST /api/v1/admin/logs/cleanup", s.adminOnlyUser(s.cleanupLogs))

	// 华为云 DNS 容灾（管理员）。
	mux.HandleFunc("GET /api/v1/admin/dns-failover/credentials", s.adminOnlyUser(s.getDNSCredentials))
	mux.HandleFunc("PUT /api/v1/admin/dns-failover/credentials", s.adminOnlyUser(s.putDNSCredentials))
	mux.HandleFunc("DELETE /api/v1/admin/dns-failover/credentials", s.adminOnlyUser(s.clearDNSCredentials))
	mux.HandleFunc("POST /api/v1/admin/dns-failover/zones/pull", s.adminOnlyUser(s.pullDNSZones))
	mux.HandleFunc("GET /api/v1/admin/dns-failover/zones", s.adminOnlyUser(s.getDNSZones))
	mux.HandleFunc("POST /api/v1/admin/dns-failover/recordsets", s.adminOnlyUser(s.listDNSRecordSets))
	mux.HandleFunc("GET /api/v1/admin/dns-failover/backups", s.adminOnlyUser(s.listDNSBackups))
	mux.HandleFunc("POST /api/v1/admin/dns-failover/backups", s.adminOnlyUser(s.createDNSBackup))
	mux.HandleFunc("DELETE /api/v1/admin/dns-failover/backups/{id}", s.adminOnlyUser(s.deleteDNSBackup))
	mux.HandleFunc("GET /api/v1/admin/dns-failover/configs", s.adminOnlyUser(s.listDNSConfigs))
	mux.HandleFunc("POST /api/v1/admin/dns-failover/configs", s.adminOnlyUser(s.createDNSConfig))
	mux.HandleFunc("PUT /api/v1/admin/dns-failover/configs/{id}", s.adminOnlyUser(s.updateDNSConfig))
	mux.HandleFunc("DELETE /api/v1/admin/dns-failover/configs/{id}", s.adminOnlyUser(s.deleteDNSConfig))
	mux.HandleFunc("POST /api/v1/admin/dns-failover/configs/{id}/check", s.adminOnlyUser(s.checkDNSConfig))
	mux.HandleFunc("GET /api/v1/admin/dns-failover/events", s.adminOnlyUser(s.listDNSEvents))

	mux.HandleFunc("GET /gate", s.gate)

	// 套餐与支付。
	mux.HandleFunc("GET /api/v1/plans", s.authMiddleware(s.listPlans))
	mux.HandleFunc("GET /api/v1/me/plan", s.authMiddleware(s.myPlan))
	mux.HandleFunc("GET /api/v1/admin/plans", s.adminOnlyUser(s.adminListPlans))
	mux.HandleFunc("POST /api/v1/admin/plans", s.adminOnlyUser(s.adminCreatePlan))
	mux.HandleFunc("PUT /api/v1/admin/plans/{id}", s.adminOnlyUser(s.adminUpdatePlan))
	mux.HandleFunc("DELETE /api/v1/admin/plans/{id}", s.adminOnlyUser(s.adminDeletePlan))
	mux.HandleFunc("POST /api/v1/pay/create", s.authMiddleware(s.payCreate))
	mux.HandleFunc("POST /api/v1/pay/recharge", s.authMiddleware(s.payRecharge))
	mux.HandleFunc("GET /api/v1/me/balance", s.authMiddleware(s.myBalance))
	mux.HandleFunc("GET /api/v1/balance/logs", s.authMiddleware(s.balanceLogs))
	mux.HandleFunc("GET /api/v1/pay/notify", s.payNotify)
	mux.HandleFunc("POST /api/v1/pay/notify", s.payNotify)
	mux.HandleFunc("GET /api/v1/pay/return", s.payReturn)
	mux.HandleFunc("GET /api/v1/orders", s.authMiddleware(s.listOrders))
	mux.HandleFunc("POST /api/v1/admin/orders/{trade}/paid", s.adminOnlyUser(s.adminMarkPaid))
	mux.HandleFunc("GET /api/v1/admin/epay", s.adminOnlyUser(s.getEpayConfig))
	mux.HandleFunc("PUT /api/v1/admin/epay", s.adminOnlyUser(s.putEpayConfig))

	// Web 控制台设置（路径 / 端口 / HTTPS），仅管理员。
	mux.HandleFunc("GET /api/v1/admin/panel", s.adminOnlyUser(s.getPanelSettings))
	mux.HandleFunc("PUT /api/v1/admin/panel", s.adminOnlyUser(s.putPanelSettings))
	mux.HandleFunc("PUT /api/v1/admin/favicon", s.adminOnlyUser(s.putFavicon))
	mux.HandleFunc("DELETE /api/v1/admin/favicon", s.adminOnlyUser(s.deleteFavicon))

	// 认证接口。
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.authMiddleware(s.logout))
	mux.HandleFunc("GET /api/v1/auth/me", s.authMiddleware(s.currentUser))
	mux.HandleFunc("POST /api/v1/auth/password", s.authMiddleware(s.changePassword))

	// 用户管理（仅管理员）。
	mux.HandleFunc("GET /api/v1/users", s.adminOnlyUser(s.listUsers))
	mux.HandleFunc("POST /api/v1/users", s.adminOnlyUser(s.createUser))
	mux.HandleFunc("PUT /api/v1/users/{id}/role", s.adminOnlyUser(s.updateUserRole))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.adminOnlyUser(s.updateUserHandler))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.adminOnlyUser(s.deleteUserHandler))
	mux.HandleFunc("PUT /api/v1/users/{id}/plan", s.adminOnlyUser(s.adminSetUserPlan))
	mux.HandleFunc("PUT /api/v1/users/{id}/balance", s.adminOnlyUser(s.adminSetUserBalance))

	// 管理接口（需登录；节点管理与用户管理仅管理员可用）。
	mux.HandleFunc("PUT /api/v1/nodes/{id}", s.adminOnlyUser(s.updateNode))
	mux.HandleFunc("GET /api/v1/nodes", s.adminOnlyUser(s.listNodes))
	mux.HandleFunc("GET /api/v1/nodes/l2", s.authMiddleware(s.listL2Nodes))
	mux.HandleFunc("POST /api/v1/nodes", s.adminOnlyUser(s.addNode))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.adminOnlyUser(s.deleteNode))
	mux.HandleFunc("GET /api/v1/domains", s.authMiddleware(s.listDomains))
	mux.HandleFunc("POST /api/v1/domains", s.authMiddleware(s.createDomain))
	mux.HandleFunc("GET /api/v1/domains/{id}", s.authMiddleware(s.getDomain))
	mux.HandleFunc("PUT /api/v1/domains/{id}", s.authMiddleware(s.updateDomain))
	mux.HandleFunc("DELETE /api/v1/domains/{id}", s.authMiddleware(s.deleteDomain))
	mux.HandleFunc("GET /api/v1/cache-rules", s.authMiddleware(s.listRules))
	mux.HandleFunc("POST /api/v1/cache-rules", s.authMiddleware(s.createRule))
	mux.HandleFunc("DELETE /api/v1/cache-rules/{id}", s.authMiddleware(s.deleteRule))
	mux.HandleFunc("GET /api/v1/domains/{id}/settings", s.authMiddleware(s.getSettings))
	mux.HandleFunc("PUT /api/v1/domains/{id}/settings", s.authMiddleware(s.putSettings))
	mux.HandleFunc("GET /api/v1/domains/{id}/rules", s.authMiddleware(s.ListCdnRules))
	mux.HandleFunc("POST /api/v1/domains/{id}/rules", s.authMiddleware(s.CreateCdnRule))
	mux.HandleFunc("DELETE /api/v1/rules/{id}", s.authMiddleware(s.DeleteCdnRule))
	mux.HandleFunc("GET /api/v1/domains/{id}/origin-routes", s.authMiddleware(s.listOriginRoutes))
	mux.HandleFunc("POST /api/v1/domains/{id}/origin-routes", s.authMiddleware(s.createOriginRoute))
	mux.HandleFunc("DELETE /api/v1/origin-routes/{id}", s.authMiddleware(s.deleteOriginRoute))
	mux.HandleFunc("GET /api/v1/domains/{id}/redirects", s.authMiddleware(s.listRedirectRules))
	mux.HandleFunc("POST /api/v1/domains/{id}/redirects", s.authMiddleware(s.createRedirectRule))
	mux.HandleFunc("DELETE /api/v1/redirects/{id}", s.authMiddleware(s.deleteRedirectRule))
	mux.HandleFunc("GET /api/v1/logs", s.authMiddleware(s.listLogs))
	mux.HandleFunc("GET /api/v1/purge", s.authMiddleware(s.listPurge))
	mux.HandleFunc("POST /api/v1/purge", s.authMiddleware(s.createPurge))
	mux.HandleFunc("GET /api/v1/stats", s.authMiddleware(s.getStats))

	// 调度接口：登录后可用，用户仅能查询自己的域名。
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "role": "master"})
	})

	// Web 管理后台（静态资源内嵌在二进制中）。
	// 面板路径可配置（数据库 sys_meta.admin_path），默认 /admin。
	s.mountPanel(mux)
	return s.logRequest(mux)
}

// mountPanel 注册面板静态路由。既用于主端口，也用于可选的独立面板端口。
func (s *Server) mountPanel(mux *http.ServeMux) {
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		s.log.Printf("加载 Web 资源失败: %v", err)
		return
	}
	fileServer := http.FileServer(http.FS(webRoot))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		adminPath := normalizeAdminPath(s.setting().AdminPath)
		// 网站图标：根路径（浏览器默认请求）与面板路径下都可访问。
		if r.URL.Path == "/favicon.ico" || r.URL.Path == adminPath+"/favicon.ico" {
			s.serveFavicon(w, r)
			return
		}
		// 根路径不再自动跳转到面板路径：
		// 面板路径本身是「安全入口」，根路径跳转会在任何扫描中暴露它。
		// 根路径保持 404，与未绑定路径一致，不泄露面板位置。
		// 面板根路径自动补齐尾斜杠，保证相对资源路径正确。
		if r.URL.Path == adminPath {
			http.Redirect(w, r, adminPath+"/", http.StatusFound)
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, adminPath+"/"); ok {
			// 面板首页统一由 overview 渲染，避免 index.html 内硬编码 /admin 跳转。
			if rest == "" || rest == "index.html" {
				http.Redirect(w, r, adminPath+"/overview.html", http.StatusFound)
				return
			}
			// 改写静态页面里的 /admin/ 前缀，让自定义路径下的 CSS/JS/链接可用。
			if strings.HasSuffix(rest, ".html") {
				s.servePanelPage(w, r, webRoot, rest, adminPath)
				return
			}
			clone := r.Clone(r.Context())
			clone.URL.Path = "/" + rest
			clone.URL.RawPath = ""
			fileServer.ServeHTTP(w, clone)
			return
		}
		http.NotFound(w, r)
	})
}

// servePanelPage 输出面板 HTML，并把内嵌的 /admin/ 前缀替换为当前面板路径。
func (s *Server) servePanelPage(w http.ResponseWriter, r *http.Request, webRoot fs.FS, page, adminPath string) {
	raw, err := fs.ReadFile(webRoot, strings.TrimPrefix(page, "/"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	out := string(raw)
	if adminPath != defaultAdminPath {
		out = strings.ReplaceAll(out, `"/admin/`, `"`+adminPath+`/`)
		out = strings.ReplaceAll(out, `'/admin/`, `'`+adminPath+`/`)
	}
	out = s.applyBranding(out)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(out))
}

// applyBranding 把页面中的品牌占位符替换为管理员配置的字样。
//
// 页面里用 <!--BRAND_TEXT--> 与 <!--BRAND_BADGE--> 两个注释占位，
// 由服务端替换。这样不依赖 DOM 结构、无需额外 API 请求（登录前即可显示），
// 且插入前统一做 HTML 转义，避免 XSS。
func (s *Server) applyBranding(page string) string {
	set := s.setting()
	text := html.EscapeString(set.BrandTextOrDefault())
	badge := html.EscapeString(set.BrandBadgeOrDefault())
	badgeHTML := ""
	if badge != "" {
		badgeHTML = `<span class="badge">` + badge + `</span>`
	}
	page = strings.ReplaceAll(page, "<!--BRAND_TEXT-->", text)
	page = strings.ReplaceAll(page, "<!--BRAND_BADGE-->", badgeHTML)
	page = strings.ReplaceAll(page, "<!--FAVICON_VERSION-->", html.EscapeString(s.faviconVersion()))
	return page
}

func equalSecret(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// nodeOnly 按节点 ID 校验各自独立的通信令牌。
// 同时要求路径中的节点 ID 与认证头一致，防止拿 A 的令牌冒充 B。
func (s *Server) nodeOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Node-ID")
		token := r.Header.Get("X-Node-Token")
		if id == "" || token == "" {
			writeErr(w, http.StatusUnauthorized, "missing node credentials")
			return
		}
		// 路径里的 ID 必须与认证身份一致，避免跨节点伪造心跳/日志。
		if pid := r.PathValue("id"); pid != "" && pid != id {
			writeErr(w, http.StatusForbidden, "node id mismatch")
			return
		}
		expected, err := s.store.GetNodeToken(r.Context(), id)
		if err != nil || !equalSecret(token, expected) {
			writeErr(w, http.StatusUnauthorized, "invalid node token")
			return
		}
		next(w, r)
	}
}

// registerAuth 校验节点注册请求。
//
// 只做令牌校验：节点必须先由管理员在「节点控制」中创建（生成独立令牌），
// 注册时携带的 X-Node-Token 必须与库中记录一致。
//
// 不接受"自报 ID + 任意字符串"的注册，否则攻击者可以创建节点，
// 再通过 /api/v1/config 拉走全部站点的证书私钥。
//
// 无论节点不存在、缺少凭据还是令牌不匹配，都返回同一条 401，
// 避免攻击者通过枚举节点 ID 判断哪些节点已注册。
func (s *Server) registerAuth(next http.HandlerFunc) http.HandlerFunc {
	const invalidCredentials = "节点凭据无效"
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Node-ID")
		token := r.Header.Get("X-Node-Token")
		if id == "" || token == "" {
			writeErr(w, http.StatusUnauthorized, invalidCredentials)
			return
		}
		expected, err := s.store.GetNodeToken(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusUnauthorized, invalidCredentials)
			return
		}
		if err != nil {
			s.log.Printf("读取节点 %s 令牌失败: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "读取节点信息失败")
			return
		}
		if !equalSecret(token, expected) {
			writeErr(w, http.StatusUnauthorized, invalidCredentials)
			return
		}
		next(w, r)
	}
}

// validateCacheLimits 校验节点缓存上限：非负，且单文件不超过总容量。
func validateCacheLimits(maxObjectBytes, maxTotalBytes int64) error {
	if maxObjectBytes < 0 || maxTotalBytes < 0 {
		return errors.New("缓存上限不能为负数")
	}
	if maxObjectBytes > 0 && maxTotalBytes > 0 && maxObjectBytes > maxTotalBytes {
		return errors.New("单文件上限不能大于缓存总上限")
	}
	return nil
}

// validNodeID 校验节点 ID 的字符集。
//
// 节点 ID 会直接出现在 /api/v1/nodes/{id}/heartbeat 这类路径里，
// 心跳与日志接口还会校验「路径 ID 必须等于认证头 ID」。若允许 `/`、空格、
// `?`、`#` 等字符，节点拼出的 URL 会与认证头不一致而永久 403，
// 因此只接受 ASCII 字母、数字、点、下划线与连字符。
func validNodeID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name           string `json:"name"`
		DisplayName    string `json:"display_name"`
		IP             string `json:"ip"`
		Port           string `json:"port"`
		AdminPort      string `json:"admin_port"`
		Token          string `json:"token"`
		IsL2           bool   `json:"is_l2"`
		MaxObjectBytes int64  `json:"max_object_bytes"`
		MaxTotalBytes  int64  `json:"max_total_bytes"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.IP == "" {
		writeErr(w, http.StatusBadRequest, "IP 必填")
		return
	}
	if err := validateCacheLimits(req.MaxObjectBytes, req.MaxTotalBytes); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// HTTP 数据面端口不在面板设置：默认 80（HTTPS 默认 443）。
	// 编辑已有节点且未提交端口时保持其原端口（跟随 IP 变更），
	// 需要修改端口的节点在节点配置文件的 port / https_port 中设置后重新注册。
	cur, curErr := s.store.GetNode(r.Context(), id)
	port := strings.TrimPrefix(strings.TrimSpace(req.Port), ":")
	if port == "" {
		port = "80"
		if curErr == nil && strings.TrimSpace(cur.Address) != "" {
			if _, curPort, splitErr := net.SplitHostPort(cur.Address); splitErr == nil && curPort != "" {
				port = curPort
			} else {
				port = strings.TrimPrefix(cur.Address, ":")
			}
		}
	}
	// 管理端口是独立端口（如 8000），不占用 HTTP/HTTPS 数据面端口。
	// 显式传 admin_port 时按 IP+admin_port 重建；留空则保留原有管理端口
	//（跟随 IP 变更），未配置过时回落到 IP+HTTP 端口。
	// 不能用「留空就重置为 HTTP 端口」——那样只改 IP 会把独立管理端口抹掉，
	// 导致主控轮询打到数据面端口而误判节点离线。
	adminAddr := ""
	if p := strings.TrimPrefix(strings.TrimSpace(req.AdminPort), ":"); p != "" {
		adminAddr = req.IP + ":" + p
	} else if curErr == nil {
		if cur.AdminAddress != "" {
			_, curPort, splitErr := net.SplitHostPort(cur.AdminAddress)
			if splitErr != nil {
				curPort = strings.TrimPrefix(cur.AdminAddress, ":")
			}
			if curPort == "" {
				adminAddr = req.IP + ":" + port
			} else {
				adminAddr = req.IP + ":" + curPort
			}
		} else {
			adminAddr = req.IP + ":" + port
		}
	} else {
		adminAddr = req.IP + ":" + port
	}
	u := NodeUpdate{Name: req.Name, DisplayName: req.DisplayName, IsL2: req.IsL2,
		Address: req.IP + ":" + port, AdminAddress: adminAddr,
		Token:          req.Token,
		MaxObjectBytes: req.MaxObjectBytes, MaxTotalBytes: req.MaxTotalBytes}
	if err := s.store.UpdateNode(r.Context(), id, u); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 修改后立即触发一次轮询，无需等到下一个 tick。
	go s.pollNodesOnce(context.Background())
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// adminOnlyUser 在登录校验基础上要求管理员角色。
func (s *Server) adminOnlyUser(next http.HandlerFunc) http.HandlerFunc {
	return s.authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		u, ok := userFrom(r)
		if !ok || !u.IsAdmin() {
			forbidden(w)
			return
		}
		next(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.status >= 500 {
			s.log.Printf("%s %s %d %s", r.Method, r.URL.RequestURI(), sw.status, time.Since(start))
		}
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// isDuplicateErr 判断是否为 MySQL 唯一键冲突（错误码 1062）。
// 用它把"已存在"映射成 409，而不是把原始 SQL 错误 500 抛给前端。
func isDuplicateErr(err error) bool {
	if err == nil {
		return false
	}
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me.Number == 1062
	}
	return strings.Contains(strings.ToLower(err.Error()), "duplicate")
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("请求体无效: %w", err)
	}
	return nil
}

func parseID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("无效的 ID")
	}
	return id, nil
}

func (s *Server) registerNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Address      string `json:"address"`
		AdminAddress string `json:"admin_address"`
		Region       string `json:"region"`
		Version      string `json:"version"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !validNodeID(req.ID) {
		writeErr(w, http.StatusBadRequest, "节点 ID 只能包含字母、数字、点、下划线与连字符，长度不超过 64")
		return
	}
	// 注册身份必须与认证身份一致：registerAuth 用 X-Node-ID 的令牌做了校验，
	// 若允许请求体里的 id 与认证头不同，就能拿 A 的令牌去改 B 的地址/状态，
	// 主控之后会把 B 的节点令牌推送到攻击者地址，等同于越权拿到集群密钥。
	if req.ID != r.Header.Get("X-Node-ID") {
		writeErr(w, http.StatusForbidden, "node id mismatch")
		return
	}
	n := model.Node{ID: req.ID, Name: req.Name, Address: req.Address,
		AdminAddress: req.AdminAddress, Region: req.Region, Version: req.Version,
		Token: r.Header.Get("X-Node-Token")}
	if err := s.store.UpsertNode(r.Context(), &n); err != nil {
		s.log.Printf("注册节点失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "注册失败")
		return
	}
	version, _ := s.store.ConfigVersion(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": n.ID, "config_version": version, "server_time": time.Now(),
	})
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req model.HeartbeatRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdateHeartbeat(r.Context(), id, req.Version, req.ConfigVersion, req.Stats); err != nil {
		s.log.Printf("更新心跳失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "心跳失败")
		return
	}
	if err := s.store.SaveUsage(r.Context(), req.Usage); err != nil {
		s.log.Printf("保存域名用量失败: %v", err)
	}
	version, err := s.store.ConfigVersion(r.Context())
	if err != nil {
		version = req.ConfigVersion
	}
	// 下发该节点的缓存限制（0 表示由节点使用本地默认值）。
	limits := model.NodeCacheLimits{}
	if node, err := s.store.GetNode(r.Context(), id); err == nil {
		limits.MaxObjectBytes = node.MaxObjectBytes
		limits.MaxTotalBytes = node.MaxTotalBytes
	}
	writeJSON(w, http.StatusOK, model.HeartbeatResponse{
		ConfigVersion: version, ServerTime: time.Now(), Cache: limits,
	})
}

// getConfig 返回配置快照。客户端版本一致时直接 304，避免每次心跳后
// 都全量构建域名/设置/规则/证书快照（大配置下这是最重的一次查询）。
func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	clientVersion, _ := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	version, err := s.store.ConfigVersion(r.Context())
	if err != nil {
		s.log.Printf("读取配置版本失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "获取配置失败")
		return
	}
	w.Header().Set("X-CDN-Config-Version", strconv.FormatInt(version, 10))
	if clientVersion == version && version > 0 {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	snap, err := s.buildSnapshot(r.Context())
	if err != nil {
		s.log.Printf("生成配置快照失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "获取配置失败")
		return
	}
	if clientVersion == snap.Version && snap.Version > 0 {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// buildSnapshot 生成完整配置快照，供节点拉取与主控主动推送共用。
func (s *Server) buildSnapshot(ctx context.Context) (*model.Snapshot, error) {
	snap, err := s.store.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	snap.ShieldPage = s.setting().ShieldPage
	snap.ShieldKey = s.setting().ShieldKey
	// 默认回源 Host 重写：站点未单独设置时使用全局默认值（strict SNI 源站
	// 只需配置一次，无需逐站点填写；站点自己的 host_rewrite 优先）。
	applyDefaultHostRewrite(snap, s.setting().DefaultHostRewrite)
	challenges, chalErr := s.store.PendingChallenges(ctx)
	if chalErr != nil {
		// 挑战读不出来时必须留痕：否则节点 404 而日志里毫无线索。
		s.log.Printf("[acme] 读取待下发挑战失败（本轮快照不含挑战，CA 校验会失败）: %v", chalErr)
	}
	snap.ACMEChallenges = challenges
	s.attachOCSPStaples(ctx, snap)
	return snap, nil
}

// applyDefaultHostRewrite 给未单独设置 Host 重写的站点填充全局默认值。
// 填充发生在配置快照上：节点侧重写 Host 头与 TLS SNI、预热与 WebSocket
// 都直接读取站点设置，因此一处生效、全链路一致。
func applyDefaultHostRewrite(snap *model.Snapshot, def string) {
	def = strings.TrimSpace(def)
	if snap == nil || def == "" {
		return
	}
	for i := range snap.Domains {
		if strings.TrimSpace(snap.Domains[i].Settings.HostRewrite) == "" {
			snap.Domains[i].Settings.HostRewrite = def
		}
	}
}

// attachOCSPStaples 为开启 OCSP 装订的域名准备装订响应。
//
// 装订失败时保持静默：本次快照不下发装订响应（OCSPStaple 留空，节点侧
// 自然不装订），失败状态可在「证书与 CA → OCSP 状态」接口查询，不在
// 主控控制台刷屏。失败不阻塞配置下发。
func (s *Server) attachOCSPStaples(ctx context.Context, snap *model.Snapshot) {
	for i := range snap.Domains {
		d := &snap.Domains[i]
		if !d.Settings.OCSPStapling || d.CertPEM == "" {
			continue
		}
		raw, err := s.ocsp.staple(ctx, d.Name, d.CertPEM, "")
		if err != nil {
			// 静默跳过：不装订，状态由 getOCSPStatus 查询。
			continue
		}
		d.OCSPStaple = base64.StdEncoding.EncodeToString(raw)
	}
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context(), r.URL.Query().Get("online") == "1")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

// listL2Nodes 返回供管理员与普通用户共用的 L2 节点选择器数据，不暴露令牌。
func (s *Server) listL2Nodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListL2Nodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteNode(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")})
}

type domainInput struct {
	OwnerID    *int64  `json:"owner_id"`
	Name       *string `json:"name"`
	Origin     *string `json:"origin"`
	DefaultTTL *int    `json:"default_ttl"`
	Enabled    *bool   `json:"enabled"`
}

func validateOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("源站必须是 http:// 或 https:// 开头的合法 URL")
	}
	return nil
}

func (s *Server) createDomain(w http.ResponseWriter, r *http.Request) {
	var in domainInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Name == nil || *in.Name == "" || in.Origin == nil {
		writeErr(w, http.StatusBadRequest, "name 和 origin 必填")
		return
	}
	if err := validateOrigin(*in.Origin); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.checkQuota(w, r, "domain") {
		return
	}
	u, _ := userFrom(r)
	ownerID := u.ID
	if u.IsAdmin() && in.OwnerID != nil {
		ownerID = *in.OwnerID
	}
	d := model.Domain{OwnerID: ownerID, Name: strings.ToLower(*in.Name), Origin: *in.Origin, DefaultTTL: 15, Enabled: true}
	if in.DefaultTTL != nil {
		d.DefaultTTL = *in.DefaultTTL
	}
	if in.Enabled != nil {
		d.Enabled = *in.Enabled
	}
	if err := s.store.CreateDomain(r.Context(), &d); err != nil {
		if isDuplicateErr(err) {
			writeErr(w, http.StatusConflict, "域名已存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) getDomain(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	d, err := s.store.GetDomain(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) listDomains(w http.ResponseWriter, r *http.Request) {
	u, _ := userFrom(r)
	domains, err := s.store.ListDomainsForUser(r.Context(), u.ID, u.IsAdmin())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cname, _ := s.store.GetMeta(r.Context(), "default_cname")
	if strings.TrimSpace(cname) == "" {
		cname = DefaultCNAMEAccess
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": domains, "cname": cname})
}

// ownedDomainNames 返回当前用户可见的域名名称集合。
func (s *Server) ownedDomainNames(r *http.Request) (map[string]bool, error) {
	u, _ := userFrom(r)
	domains, err := s.store.ListDomainsForUser(r.Context(), u.ID, u.IsAdmin())
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(domains))
	for _, d := range domains {
		out[d.Name] = true
	}
	return out, nil
}

func (s *Server) updateDomain(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	d, err := s.store.GetDomain(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var in domainInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Name != nil {
		d.Name = strings.ToLower(*in.Name)
	}
	if in.Origin != nil {
		if err := validateOrigin(*in.Origin); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		d.Origin = *in.Origin
	}
	if in.DefaultTTL != nil {
		d.DefaultTTL = *in.DefaultTTL
	}
	if in.Enabled != nil {
		d.Enabled = *in.Enabled
	}
	if in.OwnerID != nil {
		u, _ := userFrom(r)
		if u.IsAdmin() {
			d.OwnerID = *in.OwnerID
		}
	}
	if err := s.store.UpdateDomain(r.Context(), &d); err != nil {
		if isDuplicateErr(err) {
			writeErr(w, http.StatusConflict, "域名已存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) deleteDomain(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	if err := s.store.DeleteDomain(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DomainID int64  `json:"domain_id"`
		Type     string `json:"type"`
		Pattern  string `json:"pattern"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.DomainID <= 0 {
		writeErr(w, http.StatusBadRequest, "domain_id 必填")
		return
	}
	if !model.ValidCacheMatchType(in.Type) {
		writeErr(w, http.StatusBadRequest, "无效的匹配类型")
		return
	}
	if err := validateCacheRule(in.Type, in.Pattern); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, in.DomainID) {
		forbidden(w)
		return
	}
	if !s.checkQuota(w, r, "rule") {
		return
	}
	if _, err := s.store.GetDomain(r.Context(), in.DomainID); err != nil {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return
	}
	rule := model.CacheRule{DomainID: in.DomainID, Type: in.Type, Pattern: in.Pattern,
		TTL: in.TTL, Priority: in.Priority, Enabled: true}
	if in.Enabled != nil {
		rule.Enabled = *in.Enabled
	}
	if err := s.store.CreateRule(r.Context(), &rule); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

// validateCacheRule 按匹配类型校验 pattern 的格式。
func validateCacheRule(matchType, pattern string) error {
	pattern = strings.TrimSpace(pattern)
	switch matchType {
	case model.CacheMatchAll, model.CacheMatchHome:
		return nil // 无参数
	case model.CacheMatchSuffix:
		if pattern == "" {
			return errors.New("请填写文件扩展名，例如 js 或 .css")
		}
		for _, part := range strings.Split(pattern, ",") {
			if strings.TrimSpace(part) == "" {
				return errors.New("文件扩展名不能为空")
			}
		}
		return nil
	case model.CacheMatchPrefix:
		if !strings.HasPrefix(pattern, "/") {
			return errors.New("目录前缀必须以 / 开头")
		}
	case model.CacheMatchExact:
		if !strings.HasPrefix(pattern, "/") {
			return errors.New("完整路径必须以 / 开头")
		}
	case model.CacheMatchGlob:
		if pattern == "" {
			return errors.New("请填写通配符，例如 *.jpg 或 /img/*")
		}
	case model.CacheMatchRegex:
		if pattern == "" {
			return errors.New("请填写正则表达式")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("正则表达式无效: %v", err)
		}
	case model.CacheMatchParam:
		if pattern == "" {
			return errors.New("请填写参数条件，例如 id=1 或 debug")
		}
	default:
		// 旧数据无 type：按 pattern 语法推断，不额外校验。
		return nil
	}
	return nil
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	var domainID int64
	if raw := r.URL.Query().Get("domain_id"); raw != "" {
		var err error
		domainID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || domainID <= 0 {
			writeErr(w, http.StatusBadRequest, "无效的 domain_id")
			return
		}
	}
	if domainID > 0 && !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	rules, err := s.store.ListRules(r.Context(), domainID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if domainID == 0 {
		u := mustUser(r)
		// 必须按角色判断，而不是按 allowed 是否为 nil：
		// ListOwnedDomainIDs 在用户没有任何域名时返回 nil，
		// 若用 nil 表示"不过滤"，无域名用户会看到全站规则。
		allowed, err := s.ownedDomainIDs(r.Context(), u)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !u.IsAdmin() {
			set := make(map[int64]bool, len(allowed))
			for _, id := range allowed {
				set[id] = true
			}
			filtered := make([]model.CacheRule, 0, len(rules))
			for _, rule := range rules {
				if set[rule.DomainID] {
					filtered = append(filtered, rule)
				}
			}
			rules = filtered
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domainID, err := s.store.GetRuleDomainID(r.Context(), id)
	if err != nil || !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	if err := s.store.DeleteRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) createPurge(w http.ResponseWriter, r *http.Request) {
	var in model.PurgeRequest
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Domain == "" {
		writeErr(w, http.StatusBadRequest, "domain 必填")
		return
	}
	var domain model.Domain
	var err error
	if id, convErr := strconv.ParseInt(in.Domain, 10, 64); convErr == nil {
		domain, err = s.store.GetDomain(r.Context(), id)
	} else {
		domain, err = s.store.GetDomainByName(r.Context(), strings.ToLower(in.Domain))
	}
	if err != nil {
		writeErr(w, http.StatusNotFound, "域名不存在")
		return
	}
	if !s.canAccessDomain(r, domain.ID) {
		forbidden(w)
		return
	}
	path := in.Path
	if in.All {
		path = ""
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	id, err := s.store.CreatePurge(r.Context(), domain.Name, path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"task_id": id, "domain": domain.Name, "path": path, "status": "pending",
	})
}

func (s *Server) listPurge(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.store.ListPurge(r.Context(), 200)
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

func (s *Server) getStats(w http.ResponseWriter, r *http.Request) {
	to := time.Now()
	from := to.Add(-time.Hour)
	if raw := r.URL.Query().Get("from"); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			from = t
		}
	}
	if raw := r.URL.Query().Get("to"); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			to = t
		}
	}
	u := mustUser(r)
	var stats model.NodeStats
	var sites []SiteOverview
	var err error
	if u.IsAdmin() {
		// 管理员概览 = 所有站点的总览：按访问日志汇总（口径与普通用户
		// 概览一致），覆盖全部站点，而不是单一站点/节点的数据。
		stats, err = s.store.AggregateStatsFromLogs(r.Context(), from, to)
		if err == nil {
			// 回源流量访问日志没有记录，从节点心跳增量聚合补充。
			nodeStats, nodeErr := s.store.AggregateStats(r.Context(), from, to)
			if nodeErr == nil {
				stats.OriginBytes = nodeStats.OriginBytes
			}
			sites, err = s.store.AggregateStatsPerDomain(r.Context(), from, to, 20)
		}
	} else {
		var ids []int64
		ids, err = s.ownedDomainIDs(r.Context(), u)
		if err == nil {
			stats, err = s.store.AggregateStatsByDomains(r.Context(), ids, from, to)
		}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hitRate := 0.0
	if stats.Requests > 0 {
		hitRate = float64(stats.Hits) / float64(stats.Requests)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from": from, "to": to, "stats": stats, "hit_rate": hitRate, "sites": sites,
	})
}
