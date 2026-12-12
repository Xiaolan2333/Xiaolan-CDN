package master

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// PanelConfig 是 Web 控制台的监听配置（来自数据库设置）。
type PanelConfig struct {
	Path  string
	Addr  string // 空表示与主控同端口
	HTTPS bool
	Cert  []byte // 证书 PEM
	Key   []byte // 私钥 PEM
	Title string
}

// panelConfig 从数据库设置推导面板监听配置。
func panelConfig(set MasterSettings) PanelConfig {
	addr := strings.TrimSpace(set.AdminPort)
	if addr != "" && !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	return PanelConfig{
		Path:  normalizeAdminPath(set.AdminPath),
		Addr:  addr,
		HTTPS: set.AdminHTTPS && set.AdminCertPEM != "" && set.AdminKeyPEM != "",
		Cert:  []byte(set.AdminCertPEM),
		Key:   []byte(set.AdminKeyPEM),
		Title: set.PanelTitle,
	}
}

// validatePanelCert 校验面板证书与私钥是否匹配、是否在有效期内。
func validatePanelCert(certPEM, keyPEM string) error {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return errors.New("证书与私钥 PEM 均不能为空")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("证书与私钥不匹配或格式无效: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("解析证书失败: %w", err)
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return errors.New("证书 PEM 无效")
	}
	if leaf.NotAfter.Before(leaf.NotBefore) {
		return errors.New("证书有效期异常")
	}
	return nil
}

// StartPanel 在面板配置了独立端口时启动，返回可关闭的 server；否则返回 nil。
func (s *Server) StartPanel() (*http.Server, error) {
	return s.startPanelServer()
}

// startPanelServer 在独立端口启动面板（可选 HTTPS）。
// 返回的 server 用于优雅关闭；配置不完整时返回 nil。
func (s *Server) startPanelServer() (*http.Server, error) {
	pc := panelConfig(s.setting())
	if pc.Addr == "" {
		return nil, nil // 与主控共用端口，由主 Handler 提供
	}
	mux := http.NewServeMux()
	s.mountPanel(mux)
	srv := &http.Server{
		Addr:              pc.Addr,
		Handler:           s.logRequest(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", pc.Addr)
	if err != nil {
		return nil, fmt.Errorf("面板端口 %s 监听失败: %w", pc.Addr, err)
	}
	if pc.HTTPS {
		cert, err := tls.X509KeyPair(pc.Cert, pc.Key)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("面板证书无效: %w", err)
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	go func() {
		// Serve/ServeTLS 返回后统一关闭监听器；包括 TLS 握手配置错误等异常退出路径。
		defer ln.Close()
		var err error
		if srv.TLSConfig != nil {
			s.log.Printf("Web 控制台已启动（HTTPS）: https://%s%s/", pc.Addr, pc.Path)
			err = srv.ServeTLS(ln, "", "")
		} else {
			s.log.Printf("Web 控制台已启动: http://%s%s/", pc.Addr, pc.Path)
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Printf("面板服务异常: %v", err)
		}
	}()
	return srv, nil
}
