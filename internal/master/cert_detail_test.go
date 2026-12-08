package master

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// makeTestCertPEM 生成一张测试用自签证书，可选附带一张"中间证书"来验证链长解析。
func makeTestCertPEM(t *testing.T, cn string, dns []string, withChain bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(123456789),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dns,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		OCSPServer:            []string{"http://ocsp.example.test"},
		CRLDistributionPoints: []string{"http://crl.example.test/root.crl"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if withChain {
		// 第二张证书只需能被解析，用于验证链长。
		der2, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der2})...)
	}
	return string(out)
}

// TestDescribeCertificate 校验证书详情解析出的关键字段。
func TestDescribeCertificate(t *testing.T) {
	certPEM := makeTestCertPEM(t, "view.example.com", []string{"view.example.com", "www.view.example.com"}, true)
	info := model.CertInfo{ID: 1, DomainID: 7, Domain: "view.example.com", Source: "custom"}
	d, err := describeCertificate(info, certPEM)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	if d.CommonName != "view.example.com" {
		t.Errorf("通用名错误: %q", d.CommonName)
	}
	if len(d.DNSNames) != 2 {
		t.Errorf("SAN 数量错误: %v", d.DNSNames)
	}
	if d.ChainLength != 2 {
		t.Errorf("链长应为 2，实际 %d", d.ChainLength)
	}
	if d.SignatureAlg != "ECDSA-SHA256" {
		t.Errorf("签名算法错误: %q", d.SignatureAlg)
	}
	if d.KeyType != "ECDSA (P-256)" || d.KeyBits != 256 {
		t.Errorf("公钥信息错误: %q/%d", d.KeyType, d.KeyBits)
	}
	if !strings.Contains(d.Fingerprint256, ":") || len(d.FingerprintSHA1) == 0 {
		t.Error("指纹未生成")
	}
	if len(d.OCSPServers) != 1 {
		t.Errorf("OCSP 地址解析错误: %v", d.OCSPServers)
	}
	if len(d.CRLDistribution) != 1 {
		t.Errorf("CRL 分发点解析错误: %v", d.CRLDistribution)
	}
	if d.DaysRemaining < 80 || d.DaysRemaining > 91 {
		t.Errorf("剩余天数异常: %d", d.DaysRemaining)
	}
	if d.SelfSigned {
		// 自签证书的 issuer 与 subject 相同，这里应当是 true。
		if d.IssuerName != d.Subject {
			t.Error("自签证书的 subject/issuer 不一致")
		}
	}
}

// TestDescribeCertificateRejectsGarbage 校验损坏 PEM 不会导致 panic。
func TestDescribeCertificateRejectsGarbage(t *testing.T) {
	if _, err := describeCertificate(model.CertInfo{}, "not a pem"); err == nil {
		t.Fatal("非法 PEM 应返回错误")
	}
	if _, err := describeCertificate(model.CertInfo{}, ""); err == nil {
		t.Fatal("空 PEM 应返回错误")
	}
}
