package master

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// validateOriginRouteInput 校验分路径回源规则。
//
// 回源地址必须与主源站同规则（http:// 或 https:// 开头）：节点侧是
// 直接「回源地址 + 请求路径」拼出回源 URL 的，不带协议的地址会在
// http.NewRequest 处报错，命中该规则的所有路径都 502——
// 而 "/" 走主源站正常，表现出来就是"除了 / 其它都不正常"。
func validateOriginRouteInput(route *model.OriginRoute) error {
	route.PathPattern = strings.TrimSpace(route.PathPattern)
	if route.PathPattern == "" {
		return errors.New("路径匹配不能为空")
	}
	if strings.HasPrefix(route.PathPattern, "regex:") {
		if _, err := regexp.Compile(strings.TrimPrefix(route.PathPattern, "regex:")); err != nil {
			return errors.New("路径正则表达式无效: " + err.Error())
		}
	} else if !strings.HasPrefix(route.PathPattern, "/") {
		return errors.New("前缀匹配必须从 / 开始")
	}
	route.PathRewrite = strings.TrimSpace(route.PathRewrite)
	if route.PathRewrite != "" && !strings.Contains(route.PathRewrite, "{path}") && !strings.HasPrefix(route.PathRewrite, "/") {
		route.PathRewrite = "/" + route.PathRewrite
	}
	route.Origin = strings.TrimSpace(route.Origin)
	if route.Origin != "" {
		if err := validateOrigin(route.Origin); err != nil {
			return errors.New("回源地址" + err.Error())
		}
		u, _ := url.Parse(route.Origin)
		if u != nil && ((u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "") {
			return errors.New("回源地址只填写 scheme://host[:port]，路径请配置到回源路径前缀")
		}
	}
	route.HostRewrite = strings.TrimSpace(route.HostRewrite)
	if route.HostRewrite != "" {
		if strings.Contains(route.HostRewrite, "://") || strings.ContainsAny(route.HostRewrite, "/ \t") {
			return errors.New("回源 Host 只能是主机名或 IP[:端口]，不能带协议或路径")
		}
	}
	return nil
}

func (s *Server) listOriginRoutes(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	routes, err := s.store.ListOriginRoutes(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
}

func (s *Server) createOriginRoute(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canAccessDomain(r, id) {
		forbidden(w)
		return
	}
	var route model.OriginRoute
	if err := decodeJSON(w, r, &route); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateOriginRouteInput(&route); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	route.DomainID = id
	route.Enabled = true
	if err := s.store.CreateOriginRoute(r.Context(), &route); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, route)
}

func (s *Server) deleteOriginRoute(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domainID, err := s.store.GetOriginRouteDomainID(r.Context(), id)
	if err != nil || !s.canAccessDomain(r, domainID) {
		forbidden(w)
		return
	}
	if err := s.store.DeleteOriginRoute(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
