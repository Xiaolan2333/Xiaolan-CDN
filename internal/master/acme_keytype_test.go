package master

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestNormalizeCertKeyType 校验私钥算法归一化：未知值与空值回落 RSA2048。
func TestNormalizeCertKeyType(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", CertKeyRSA2048},
		{"ECC256", CertKeyECC256},
		{"ecc256", CertKeyECC256},
		{" ECC384 ", CertKeyECC384},
		{"RSA2048", CertKeyRSA2048},
		{"rsa4096", CertKeyRSA4096},
		{"DSA1024", CertKeyRSA2048},
		{"garbage", CertKeyRSA2048},
	}
	for _, c := range cases {
		if got := NormalizeCertKeyType(c.in); got != c.want {
			t.Errorf("NormalizeCertKeyType(%q)=%q, want %q", c.in, got, c.want)
		}
	}
}

// TestGenerateDomainKeyAllTypes 校验四种私钥算法都能生成正确类型与位的密钥，
// 且生成的私钥能与用同一密钥签出的证书配对（模拟 CA 签发后的校验）。
func TestGenerateDomainKeyAllTypes(t *testing.T) {
	cases := []struct {
		keyType   string
		wantEC    elliptic.Curve
		wantRSAB  int
		wantPKCS8 bool
	}{
		{CertKeyECC256, elliptic.P256(), 0, false},
		{CertKeyECC384, elliptic.P384(), 0, false},
		{CertKeyRSA2048, nil, 2048, true},
		{CertKeyRSA4096, nil, 4096, true},
	}
	for _, c := range cases {
		t.Run(c.keyType, func(t *testing.T) {
			signer, keyPEM, err := generateDomainKey(c.keyType)
			if err != nil {
				t.Fatalf("生成 %s 私钥失败: %v", c.keyType, err)
			}
			block, _ := pem.Decode([]byte(keyPEM))
			if block == nil {
				t.Fatal("私钥不是有效 PEM")
			}
			switch {
			case c.wantEC != nil:
				if block.Type != "EC PRIVATE KEY" {
					t.Fatalf("EC 私钥 PEM 类型错误: %s", block.Type)
				}
				key, err := x509.ParseECPrivateKey(block.Bytes)
				if err != nil {
					t.Fatalf("解析 EC 私钥失败: %v", err)
				}
				if key.Curve != c.wantEC {
					t.Fatalf("曲线不匹配: want %v", c.wantEC.Params().Name)
				}
			default:
				if block.Type != "PRIVATE KEY" {
					t.Fatalf("RSA 私钥应为 PKCS#8，实际 %s", block.Type)
				}
				parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
				if err != nil {
					t.Fatalf("解析 PKCS#8 失败: %v", err)
				}
				rsaKey, ok := parsed.(*rsa.PrivateKey)
				if !ok {
					t.Fatal("PKCS#8 内容不是 RSA 私钥")
				}
				if rsaKey.N.BitLen() != c.wantRSAB {
					t.Fatalf("RSA 位数错误: want %d, got %d", c.wantRSAB, rsaKey.N.BitLen())
				}
			}
			// 用同一密钥签一张自签证书，确认证书与私钥配对（与 CA 返回后的校验一致）。
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "test.local"},
				DNSNames:     []string{"test.local"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(24 * time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
			if err != nil {
				t.Fatalf("签发测试证书失败: %v", err)
			}
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			if _, err := tls.X509KeyPair(certPEM, []byte(keyPEM)); err != nil {
				t.Fatalf("证书与私钥不配对: %v", err)
			}
		})
	}
}

// TestGenerateDomainKeyRejectsUnknown 校验未知算法按 RSA2048 处理而不是报错。
func TestGenerateDomainKeyRejectsUnknown(t *testing.T) {
	signer, _, err := generateDomainKey("UNKNOWN")
	if err != nil {
		t.Fatalf("未知算法不应报错: %v", err)
	}
	rsaKey, ok := signer.(*rsa.PrivateKey)
	if !ok || rsaKey.N.BitLen() != 2048 {
		t.Fatal("未知算法应回落 RSA2048")
	}
}

// TestCertCoversDomain 校验 CA 返回的证书域名覆盖判定。
func TestCertCoversDomain(t *testing.T) {
	mk := func(dns []string, cn string) *x509.Certificate {
		return &x509.Certificate{DNSNames: dns, Subject: pkix.Name{CommonName: cn}}
	}
	if !certCoversDomain(mk([]string{"a.local", "b.local"}, ""), "b.local") {
		t.Fatal("SAN 覆盖时应通过")
	}
	if !certCoversDomain(mk(nil, "cn-only.local"), "cn-only.local") {
		t.Fatal("无 SAN 时应回退 CN")
	}
	if certCoversDomain(mk([]string{"other.local"}, ""), "a.local") {
		t.Fatal("不覆盖时必须拒绝")
	}
	if !certCoversDomain(mk([]string{"A.Local"}, ""), "a.local") {
		t.Fatal("域名比较应忽略大小写")
	}
	if !certCoversDomain(mk([]string{"a.local."}, ""), "a.local") {
		t.Fatal("应忽略末尾的点")
	}
}

// TestKeyTypeStringsAreStable 确保前端/数据库使用的字符串没有变。
func TestKeyTypeStringsAreStable(t *testing.T) {
	want := []string{"ECC256", "ECC384", "RSA2048", "RSA4096"}
	if len(CertKeyTypes) != len(want) {
		t.Fatalf("算法数量错误: %v", CertKeyTypes)
	}
	for i, w := range want {
		if CertKeyTypes[i] != w {
			t.Fatalf("算法顺序/取值变化: got %s want %s", CertKeyTypes[i], w)
		}
	}
	if !strings.Contains(strings.Join(CertKeyTypes, ","), "RSA4096") {
		t.Fatal("缺少 RSA4096")
	}
}
