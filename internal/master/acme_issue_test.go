package master

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// makeCert 生成一张自签证书 DER，返回 DER 与私钥 PEM。
func makeCert(t *testing.T, domain string, keyType string) ([][]byte, string) {
	t.Helper()
	signer, keyPEM, err := generateDomainKey(keyType)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatalf("签发证书失败: %v", err)
	}
	return [][]byte{der}, keyPEM
}

// TestValidateIssuedCertAcceptsAllKeyTypes 校验四种算法的证书都能通过校验。
func TestValidateIssuedCertAcceptsAllKeyTypes(t *testing.T) {
	for _, kt := range CertKeyTypes {
		t.Run(kt, func(t *testing.T) {
			der, keyPEM := makeCert(t, "ok.local", kt)
			certPEM, notAfter, err := validateIssuedCert(der, keyPEM, "ok.local")
			if err != nil {
				t.Fatalf("校验应通过: %v", err)
			}
			if certPEM == "" || !strings.Contains(certPEM, "BEGIN CERTIFICATE") {
				t.Fatal("返回的 PEM 无效")
			}
			if time.Until(notAfter) < 80*24*time.Hour {
				t.Fatalf("到期时间异常: %v", notAfter)
			}
		})
	}
}

// TestValidateIssuedCertRejectsIncomplete 校验空证书链被拒绝（不会覆盖旧证书）。
func TestValidateIssuedCertRejectsIncomplete(t *testing.T) {
	_, keyPEM := makeCert(t, "a.local", CertKeyECC256)
	if _, _, err := validateIssuedCert(nil, keyPEM, "a.local"); err == nil {
		t.Fatal("空证书链必须报错")
	}
	if _, _, err := validateIssuedCert([][]byte{}, keyPEM, "a.local"); err == nil {
		t.Fatal("空证书链必须报错")
	}
}

// TestValidateIssuedCertRejectsWrongDomain 校验域名的证书被拒绝。
func TestValidateIssuedCertRejectsWrongDomain(t *testing.T) {
	der, keyPEM := makeCert(t, "right.local", CertKeyECC256)
	if _, _, err := validateIssuedCert(der, keyPEM, "wrong.local"); err == nil {
		t.Fatal("域名不匹配必须报错，否则会用错误证书覆盖站点原证书")
	}
	if _, _, err := validateIssuedCert(der, keyPEM, "right.local"); err != nil {
		t.Fatalf("匹配域名应通过: %v", err)
	}
}

// TestValidateIssuedCertRejectsKeyMismatch 校验证书与私钥不配对时被拒绝。
func TestValidateIssuedCertRejectsKeyMismatch(t *testing.T) {
	der, _ := makeCert(t, "mismatch.local", CertKeyECC256)
	// 用另一把私钥
	_, otherKeyPEM := makeCert(t, "mismatch.local", CertKeyECC256)
	if _, _, err := validateIssuedCert(der, otherKeyPEM, "mismatch.local"); err == nil {
		t.Fatal("证书与私钥不配对必须报错")
	}
	// 非 PEM 内容
	if _, _, err := validateIssuedCert(der, "not a key", "mismatch.local"); err == nil {
		t.Fatal("非法私钥必须报错")
	}
}

// TestValidateIssuedCertRejectsCorruptDER 校验无法解析的证书数据被拒绝。
func TestValidateIssuedCertRejectsCorruptDER(t *testing.T) {
	_, keyPEM := makeCert(t, "corrupt.local", CertKeyECC256)
	if _, _, err := validateIssuedCert([][]byte{{0x01, 0x02, 0x03}}, keyPEM, "corrupt.local"); err == nil {
		t.Fatal("损坏的证书必须报错")
	}
}

// TestIssuePrefersRSADefault 确认未配置时默认算法为 RSA2048（与界面默认一致）。
func TestIssuePrefersRSADefault(t *testing.T) {
	cfg := ACMEConfig{}
	if got := NormalizeCertKeyType(cfg.KeyType); got != CertKeyRSA2048 {
		t.Fatalf("默认算法应为 RSA2048，实际 %s", got)
	}
	signer, keyPEM, err := generateDomainKey(cfg.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ok := signer.(*rsa.PrivateKey)
	if !ok || rsaKey.N.BitLen() != 2048 {
		t.Fatal("默认应生成 RSA2048 私钥")
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatal("默认私钥应为 PKCS#8 PRIVATE KEY PEM")
	}
}
