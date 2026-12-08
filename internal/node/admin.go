package node

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// AdminHandler 是节点管理面（仅限内网访问）。
type AdminHandler struct {
	cfg     config.Node
	nodeID  string
	cache   *Cache
	configs *ConfigClient
	stats   *Stats
	logs    *LogCollector
	usage   *UsageTracker
	log     *log.Logger
}

// NewAdminHandler 创建管理面处理器。
func NewAdminHandler(cfg config.Node, nodeID string, cache *Cache, configs *ConfigClient, stats *Stats,
	logs *LogCollector, usage *UsageTracker, logger *log.Logger) *AdminHandler {
	return &AdminHandler{
		cfg: cfg, nodeID: nodeID, cache: cache, configs: configs,
		stats: stats, logs: logs, usage: usage, log: logger,
	}
}

// Handler 返回管理面路由。
// 所有接口（含 /config、/stats）都要求节点令牌：管理面与数据面同端口，
// 一旦漏鉴权即可通过公网拉走全部站点证书私钥。
func (a *AdminHandler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkToken(w, r) {
			return
		}
		writeNodeJSON(w, http.StatusOK, map[string]string{"status": "ok", "role": "node", "id": a.nodeID})
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkToken(w, r) {
			return
		}
		writeNodeJSON(w, http.StatusOK, map[string]any{
			"stats":            a.stats.Snapshot(a.cache),
			"max_object_bytes": a.cache.MaxObjectBytes(),
			"max_total_bytes":  a.cache.MaxTotalBytes(),
		})
	})
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) {
		if !a.checkToken(w, r) {
			return
		}
		snap := a.configs.Snapshot()
		if snap == nil {
			writeNodeJSON(w, http.StatusOK, map[string]any{"version": 0, "domains": []any{}})
			return
		}
		writeNodeJSON(w, http.StatusOK, snap)
	})
	// 主控单向控制面：轮询状态 + 推送配置/限制/任务。
	mux.HandleFunc("GET /state", a.handleState)
	mux.HandleFunc("POST /config", a.handleConfigPush)
	mux.HandleFunc("POST /limits", a.handleLimitsPush)
	mux.HandleFunc("POST /purge", a.purge)
	mux.HandleFunc("POST /prefetch", a.handlePrefetch)
	return mux
}

func writeNodeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *AdminHandler) checkToken(w http.ResponseWriter, r *http.Request) bool {
	if a.cfg.Token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Node-Token")), []byte(a.cfg.Token)) != 1 {
		writeNodeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid node token"})
		return false
	}
	return true
}

func (a *AdminHandler) purge(w http.ResponseWriter, r *http.Request) {
	if !a.checkToken(w, r) {
		return
	}
	var req model.PurgeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeNodeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	idx := a.configs.index()
	if idx == nil {
		writeNodeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "config not ready"})
		return
	}
	var domainID string
	// 支持按域名（精确/通配符）或域名 ID 刷新。
	name := strings.ToLower(strings.TrimSpace(req.Domain))
	if d := idx.lookup(name); d != nil {
		domainID = strconv.FormatInt(d.ID, 10)
	} else {
		for _, d := range idx.exact {
			if strconv.FormatInt(d.ID, 10) == req.Domain {
				domainID = strconv.FormatInt(d.ID, 10)
				break
			}
		}
	}
	if domainID == "" {
		// 域名可能已被删除，无需再清理，直接跳过避免主控反复重试。
		writeNodeJSON(w, http.StatusOK, map[string]any{"status": "skipped", "domain": req.Domain})
		return
	}
	if req.All {
		req.Path = ""
	}
	if err := a.cache.PurgePath(domainID, req.Path); err != nil {
		a.log.Printf("清理缓存失败: %v", err)
		writeNodeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeNodeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "domain": req.Domain, "path": req.Path,
	})
}
