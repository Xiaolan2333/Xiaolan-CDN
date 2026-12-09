package master

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// getPanelSettings 返回当前面板设置（不含证书私钥）。
func (s *Server) getPanelSettings(w http.ResponseWriter, r *http.Request) {
	set := s.setting()
	pc := panelConfig(set)
	writeJSON(w, http.StatusOK, map[string]any{
		"path":           pc.Path,
		"port":           strings.TrimPrefix(pc.Addr, ":"),
		"https":          pc.HTTPS,
		"has_cert":       set.AdminCertPEM != "",
		"cert_domain":    panelCertDomain(set.AdminCertPEM),
		"title":          set.PanelTitle,
		"brand_text":     set.BrandTextOrDefault(),
		"brand_badge":    set.BrandBadgeOrDefault(),
		"shield_page":    set.ShieldPage,
		"force_https301": set.ForceHTTPS301,
		"favicon":        s.faviconInfo(),
		// 默认回源 Host 重写（站点未单独设置时生效，同时作为 TLS SNI）。
		"default_host_rewrite": set.DefaultHostRewrite,
	})
}

// putPanelSettings 保存面板设置；修改路径/端口后需要重启主控生效。
func (s *Server) putPanelSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path       *string `json:"path"`
		Port       *string `json:"port"`
		HTTPS      *bool   `json:"https"`
		CertPEM    *string `json:"cert_pem"`
		KeyPEM     *string `json:"key_pem"`
		Title      *string `json:"title"`
		BrandText  *string `json:"brand_text"`
		BrandBadge *string `json:"brand_badge"`
		ShieldPage *string `json:"shield_page"`
		Force301   *bool   `json:"force_https_default_301"`
		// DefaultHostRewrite 是默认回源 Host 重写（站点未单独设置时生效）。
		DefaultHostRewrite *string `json:"default_host_rewrite"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	current := s.setting()
	shieldChanged := false
	rewriteChanged := false

	if in.Path != nil {
		p := normalizeAdminPath(*in.Path)
		if err := s.store.SetMeta(r.Context(), "admin_path", p); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.Port != nil {
		port := strings.TrimSpace(*in.Port)
		if port != "" {
			if _, err := strconv.Atoi(strings.TrimPrefix(port, ":")); err != nil {
				writeErr(w, http.StatusBadRequest, "端口必须是数字")
				return
			}
			if _, err := net.ResolveTCPAddr("tcp", ":"+strings.TrimPrefix(port, ":")); err != nil {
				writeErr(w, http.StatusBadRequest, "端口无效")
				return
			}
		}
		if err := s.store.SetMeta(r.Context(), "admin_port", strings.TrimPrefix(port, ":")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.Title != nil {
		if err := s.store.SetMeta(r.Context(), "panel_title", strings.TrimSpace(*in.Title)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// 品牌字样：限制长度并去掉控制字符，避免破坏页面布局或注入。
	if in.BrandText != nil {
		if err := s.store.SetMeta(r.Context(), "brand_text", sanitizeBrand(*in.BrandText, 40)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.BrandBadge != nil {
		if err := s.store.SetMeta(r.Context(), "brand_badge", sanitizeBrand(*in.BrandBadge, 16)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.ShieldPage != nil {
		// 盾页面随配置快照下发到节点。旧实现只写库不提升配置版本，
		// 节点会一直认为配置未变，导致新页面永远不生效。
		if err := s.store.SetMeta(r.Context(), "shield_page", *in.ShieldPage); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		shieldChanged = true
	}
	if in.Force301 != nil {
		v := "0"
		if *in.Force301 {
			v = "1"
		}
		if err := s.store.SetMeta(r.Context(), "force_https_default_301", v); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.DefaultHostRewrite != nil {
		v := strings.TrimSpace(*in.DefaultHostRewrite)
		// 只接受裸主机名 / IP[:端口]：不能带协议或路径，避免把设置项
		// 当成完整 URL 使用（节点会把它直接写入 Host 头与 TLS SNI）。
		if v != "" && (strings.Contains(v, "://") || strings.ContainsAny(v, "/ \t")) {
			writeErr(w, http.StatusBadRequest, "默认回源 Host 重写只能是主机名或 IP[:端口]，不能带协议或路径")
			return
		}
		if v != current.DefaultHostRewrite {
			rewriteChanged = true
		}
		if err := s.store.SetMeta(r.Context(), "default_host_rewrite", v); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.CertPEM != nil || in.KeyPEM != nil {
		certPEM, keyPEM := current.AdminCertPEM, current.AdminKeyPEM
		if in.CertPEM != nil {
			certPEM = *in.CertPEM
		}
		if in.KeyPEM != nil {
			keyPEM = *in.KeyPEM
		}
		if strings.TrimSpace(certPEM) != "" || strings.TrimSpace(keyPEM) != "" {
			if err := validatePanelCert(certPEM, keyPEM); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			// 证书有效期校验：过期证书直接拒绝，避免面板只能用一次。
			if err := panelCertExpired(certPEM); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if err := s.store.SetMeta(r.Context(), "admin_cert_pem", certPEM); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.store.SetMeta(r.Context(), "admin_key_pem", keyPEM); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if in.HTTPS != nil {
		v := "0"
		if *in.HTTPS {
			v = "1"
		}
		// 开启 HTTPS 前必须有可用证书。
		if *in.HTTPS && (current.AdminCertPEM == "" && (in.CertPEM == nil || *in.CertPEM == "")) {
			writeErr(w, http.StatusBadRequest, "请先上传面板证书与私钥")
			return
		}
		if err := s.store.SetMeta(r.Context(), "admin_https", v); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// 立即刷新内存设置，面板路径对当前进程生效（端口/HTTPS 需重启）。
	s.refreshSettings()
	if shieldChanged || rewriteChanged {
		// 先刷新内存设置再提升版本号：避免节点在两者之间拉到"新版本 + 旧配置"的快照。
		if _, err := s.store.BumpConfigVersion(r.Context()); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	pc := panelConfig(s.setting())
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "path": pc.Path, "port": strings.TrimPrefix(pc.Addr, ":"),
		"https": pc.HTTPS, "restart_required": true,
	})
}

// panelCertDomain 返回面板证书的域名（用于展示）。
func panelCertDomain(certPEM string) string {
	domains := certDomains(certPEM)
	if len(domains) == 0 {
		return ""
	}
	return domains[0]
}

// certDomains 解析证书 PEM 中的域名列表。
func certDomains(certPEM string) []string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames
	}
	if c.Subject.CommonName != "" {
		return []string{c.Subject.CommonName}
	}
	return nil
}

// panelCertExpired 校验证书是否在有效期内（含未来生效证书）。
func panelCertExpired(certPEM string) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return errors.New("证书 PEM 无效")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("解析证书失败: %w", err)
	}
	now := time.Now()
	if now.Before(c.NotBefore.Add(-time.Minute)) {
		return fmt.Errorf("证书尚未生效（生效时间 %s）", c.NotBefore.Format(time.RFC3339))
	}
	if now.After(c.NotAfter) {
		return fmt.Errorf("证书已过期（到期时间 %s）", c.NotAfter.Format(time.RFC3339))
	}
	return nil
}
