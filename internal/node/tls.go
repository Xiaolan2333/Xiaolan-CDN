package node

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// CertLoader 根据 SNI 从主控下发的配置动态选择证书，支持 ACME 自动续期后热更新。
type CertLoader struct {
	configs  *ConfigClient
	fallback *tls.Certificate
	mu       sync.Mutex
	cache    map[string]*tls.Certificate
	version  int64 // 缓存对应的配置版本；版本变化时清空，避免证书轮换后无限增长
}

// NewCertLoader 创建证书加载器；可指定静态证书作为兜底。
func NewCertLoader(configs *ConfigClient, certFile, keyFile string) (*CertLoader, error) {
	l := &CertLoader{configs: configs, cache: map[string]*tls.Certificate{}}
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		l.fallback = &cert
	}
	return l, nil
}

// cached 按证书内容缓存解析结果；配置版本变化后旧证书不再需要。
// 同一域名开启 OCSP 装订后，证书与装订数据一起缓存。
func (l *CertLoader) cached(version int64, certPEM, keyPEM, stapleB64 string) (*tls.Certificate, error) {
	key := certPEM + "\n" + keyPEM + "\n" + stapleB64
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.version != version {
		l.cache = make(map[string]*tls.Certificate, len(l.cache))
		l.version = version
	}
	if cert, ok := l.cache[key]; ok {
		return cert, nil
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	// OCSP 装订：把主控拉取的 OCSP 响应挂到叶子证书上，握手时随 Certificate 消息下发。
	if stapleB64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(stapleB64); err == nil {
			cert.OCSPStaple = raw
		}
	}
	l.cache[key] = &cert
	return &cert, nil
}

// certFor 在快照索引中查找域名的证书。
func (l *CertLoader) certFor(hello *tls.ClientHelloInfo) (*tls.Certificate, *model.DomainConfig, error) {
	idx := l.configs.index()
	if idx != nil {
		if d := idx.lookup(hostOnly(hello.ServerName)); d != nil && d.CertPEM != "" && d.KeyPEM != "" {
			staple := ""
			if d.Settings.OCSPStapling {
				staple = d.OCSPStaple
			}
			cert, err := l.cached(idx.snap.Version, d.CertPEM, d.KeyPEM, staple)
			return cert, d, err
		}
	}
	if l.fallback != nil {
		return l.fallback, nil, nil
	}
	return nil, nil, fmt.Errorf("no certificate for %s", hello.ServerName)
}

func (l *CertLoader) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, _, err := l.certFor(hello)
	return cert, err
}

func parseTLSVersions(raw string) []uint16 {
	out := []uint16{}
	for _, part := range strings.Split(raw, ",") {
		switch strings.TrimSpace(part) {
		case "1.0":
			out = append(out, tls.VersionTLS10)
		case "1.1":
			out = append(out, tls.VersionTLS11)
		case "1.2":
			out = append(out, tls.VersionTLS12)
		case "1.3":
			out = append(out, tls.VersionTLS13)
		}
	}
	return out
}

// GetConfigForClient 根据 SNI 选择证书，并按域名设置控制 HTTP/2 与 TLS 版本。
func (l *CertLoader) GetConfigForClient(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	cert, domain, err := l.certFor(hello)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	if domain == nil {
		return cfg, nil
	}
	if !domain.Settings.HTTP2 {
		cfg.NextProtos = []string{"http/1.1"}
	}
	// 勾选的 TLS 版本取最小/最大形成允许范围。
	versions := parseTLSVersions(domain.Settings.TLSVersions)
	if len(versions) > 0 {
		cfg.MinVersion = versions[0]
		cfg.MaxVersion = versions[len(versions)-1]
	}
	return cfg, nil
}

// SnapshotCert 查找当前快照中指定域名的证书。
func SnapshotCert(snap *model.Snapshot, name string) (string, string, bool) {
	if snap == nil {
		return "", "", false
	}
	return buildSnapshotIndex(snap).lookupCert(name)
}
