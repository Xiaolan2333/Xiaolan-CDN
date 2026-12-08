package master

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// faviconAssetKey 是自定义网站图标在 panel_assets 表中的键名。
const faviconAssetKey = "favicon"

// maxFaviconBytes 限制上传图标大小，避免把大图塞进数据库。
const maxFaviconBytes = 512 << 10 // 512KB

// faviconVersion 返回用于缓存失效的版本号；未自定义时用 "default"。
func (s *Server) faviconVersion() string {
	set := s.setting()
	if set.FaviconCustom && set.FaviconVersion != "" {
		return set.FaviconVersion
	}
	return "default"
}

// serveFavicon 输出网站图标：优先使用管理员上传的自定义图标，
// 否则回落到内嵌的默认图标。
func (s *Server) serveFavicon(w http.ResponseWriter, r *http.Request) {
	set := s.setting()
	if set.FaviconCustom {
		contentType, data, err := s.store.GetPanelAsset(r.Context(), faviconAssetKey)
		if err == nil && len(data) > 0 {
			writeFavicon(w, r, contentType, data, true)
			return
		}
		// 数据库异常时不要 500，继续回落到内嵌图标。
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			s.log.Printf("读取自定义 favicon 失败: %v", err)
		}
	}
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(webRoot, "favicon.ico")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeFavicon(w, r, "image/x-icon", data, false)
}

// writeFavicon 输出图标内容，并设置缓存策略。
// 自定义图标可长期缓存（URL 带版本号）；默认图标短缓存，便于恢复后及时生效。
func writeFavicon(w http.ResponseWriter, r *http.Request, contentType string, data []byte, custom bool) {
	if contentType == "" {
		contentType = "image/x-icon"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if custom {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	http.ServeContent(w, r, "favicon.ico", time.Time{}, bytes.NewReader(data))
}

// faviconInfo 返回网站图标的展示信息（用于设置页与面板接口）。
func (s *Server) faviconInfo() map[string]any {
	set := s.setting()
	return map[string]any{
		"favicon_custom":  set.FaviconCustom,
		"favicon_type":    set.FaviconType,
		"favicon_size":    set.FaviconSize,
		"favicon_version": s.faviconVersion(),
	}
}

// putFavicon 保存自定义网站图标。请求体为 {data: "base64 或 dataURL"}。
func (s *Server) putFavicon(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Data string `json:"data"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := decodeBase64Lenient(in.Data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "图标内容不是有效的 Base64")
		return
	}
	if len(data) == 0 {
		writeErr(w, http.StatusBadRequest, "图标内容为空")
		return
	}
	if len(data) > maxFaviconBytes {
		writeErr(w, http.StatusBadRequest, "图标不能超过 512KB")
		return
	}
	contentType, ok := sniffFavicon(data)
	if !ok {
		writeErr(w, http.StatusBadRequest, "仅支持 ICO 或 PNG 格式的图标")
		return
	}
	if err := s.store.PutPanelAsset(r.Context(), faviconAssetKey, contentType, data); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 版本号用于 URL 上的 ?v=，让浏览器在替换图标后立即刷新。
	version := strconv.FormatInt(time.Now().UnixNano()/int64(time.Millisecond), 36)
	metas := []struct{ key, value string }{
		{"panel_favicon_type", contentType},
		{"panel_favicon_size", strconv.Itoa(len(data))},
		{"panel_favicon_version", version},
	}
	for _, m := range metas {
		if err := s.store.SetMeta(r.Context(), m.key, m.value); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.refreshSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "version": version, "type": contentType, "size": len(data),
	})
}

// deleteFavicon 删除自定义图标，恢复内嵌默认图标。
func (s *Server) deleteFavicon(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeletePanelAsset(r.Context(), faviconAssetKey); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, key := range []string{"panel_favicon_type", "panel_favicon_size", "panel_favicon_version"} {
		if err := s.store.SetMeta(r.Context(), key, ""); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.refreshSettings()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// sniffFavicon 校验图标格式并返回对应的 Content-Type。
// ICO 文件头固定为 00 00 01 00；PNG 为 89 50 4E 47 0D 0A 1A 0A。
func sniffFavicon(data []byte) (string, bool) {
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x00, 0x00, 0x01, 0x00}):
		return "image/x-icon", true
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}):
		return "image/png", true
	default:
		return "", false
	}
}

// decodeBase64Lenient 解码标准或 URL-safe 的 Base64，并兼容前端 dataURL 前缀。
func decodeBase64Lenient(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty")
	}
	if i := strings.Index(s, ","); i >= 0 && strings.HasPrefix(s, "data:") {
		s = s[i+1:]
	}
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', ' ', '\t':
			return -1
		}
		return r
	}, s)
	if data, err := base64.StdEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	// 兼容 URL-safe 变体。
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
