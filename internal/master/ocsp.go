package master

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// ocspCache 缓存每个域名证书的 OCSP 响应，避免每次配置下发都请求 CA。
type ocspCache struct {
	mu      sync.Mutex
	entries map[string]ocspEntry
	client  *http.Client
}

type ocspEntry struct {
	response  []byte
	fetchedAt time.Time
	expiresAt time.Time
	err       string // 最近一次失败原因（便于前端提示）
}

func newOCSPCache() *ocspCache {
	return &ocspCache{
		entries: map[string]ocspEntry{},
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

// stale 判断缓存是否仍需刷新（有效期过半或已过期）。
func (e ocspEntry) stale(now time.Time) bool {
	if e.expiresAt.IsZero() {
		return true
	}
	// 在有效期过半时刷新，避免临界失效。
	return now.After(e.expiresAt.Add(-time.Until(e.expiresAt) / 2))
}

// staple 返回域名的 OCSP 装订响应；缓存命中直接返回。
func (c *ocspCache) staple(ctx context.Context, name, certPEM, issuerPEM string) ([]byte, error) {
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.entries[name]; ok && len(e.response) > 0 && !e.stale(now) {
		c.mu.Unlock()
		return e.response, nil
	}
	c.mu.Unlock()

	leaf, issuer, err := parsePair(certPEM, issuerPEM)
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	if len(leaf.OCSPServer) == 0 {
		err := fmt.Errorf("证书未声明 OCSP 地址")
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	reqDER, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	url := leaf.OCSPServer[0]
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqDER))
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")
	resp, err := c.client.Do(req)
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("OCSP 响应状态 %s", resp.Status)
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	parsed, err := ocsp.ParseResponseForCert(raw, leaf, issuer)
	if err != nil {
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	if parsed.Status != ocsp.Good {
		err := fmt.Errorf("OCSP 状态非 good: %d", parsed.Status)
		c.record(name, ocspEntry{err: err.Error()})
		return nil, err
	}
	next := parsed.NextUpdate
	if next.IsZero() {
		next = now.Add(4 * time.Hour)
	}
	c.mu.Lock()
	c.entries[name] = ocspEntry{response: raw, fetchedAt: now, expiresAt: next}
	c.mu.Unlock()
	return raw, nil
}

func (c *ocspCache) record(name string, e ocspEntry) {
	c.mu.Lock()
	c.entries[name] = e
	c.mu.Unlock()
}

// status 返回域名 OCSP 装订的最近状态。
func (c *ocspCache) status(name string) (ok bool, expiresAt time.Time, errMsg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, exists := c.entries[name]
	if !exists {
		return false, time.Time{}, ""
	}
	return len(e.response) > 0, e.expiresAt, e.err
}

// ocspURLOf 从证书 PEM 中提取 OCSP 地址（仅用于前端展示与排查）。
func ocspURLOf(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || len(c.OCSPServer) == 0 {
		return ""
	}
	return c.OCSPServer[0]
}

// parsePair 解析证书链与签发者（优先使用证书链中的第二张，否则自签名）。
func parsePair(certPEM, issuerPEM string) (*x509.Certificate, *x509.Certificate, error) {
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
			return nil, nil, fmt.Errorf("解析证书失败: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("未找到证书")
	}
	leaf := certs[0]
	issuer := leaf
	if len(certs) > 1 {
		issuer = certs[1]
	} else if issuerPEM != "" {
		block, _ := pem.Decode([]byte(issuerPEM))
		if block == nil {
			return nil, nil, fmt.Errorf("签发者证书 PEM 无效")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		issuer = c
	} else if leaf.Issuer.String() != leaf.Subject.String() {
		// 缺中间证书时 OCSP 请求会失败，给出更明确的提示。
		return nil, nil, fmt.Errorf("缺少签发者证书，无法生成 OCSP 请求")
	}
	return leaf, issuer, nil
}
