package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// UpstreamMeta 是回源证书里可安全复用的展示性字段。
//
// 注意：这里不复制上游证书本身，也不复制上游私钥/签发者。叶证书仍由本地
// CA 签发；只把 CN/SAN/Organization/CRL/OCSP 等“客户端可见元数据”对齐，
// 避免把一条由其它 CA 签发的链混进本地 CA 的验证链。
type UpstreamMeta struct {
	CommonName            string
	DNSNames              []string
	Organization          []string
	OrganizationalUnit    []string
	CRLDistributionPoints []string
	OCSPServer            []string
	IssuingCertificateURL []string
}

// UpstreamMetaFunc 按 SNI 返回上游证书元数据；nil 表示该主机不做回源嗅探。
type UpstreamMetaFunc func(host string) *UpstreamMeta

// Authority 持有本地根 CA，并按 SNI 动态签发叶证书。
//
// 密钥策略：根 CA 为 ECDSA P-384；叶证书按客户端 signature_algorithms
// 选择 ECDSA P-256 或 RSA-2048。同类叶证书复用同一把私钥（证书唯一），
// 避免每次握手都生成 RSA 密钥。
type Authority struct {
	dir      string
	cert     *x509.Certificate
	key      crypto.Signer
	caDER    []byte
	leafTTL  time.Duration
	algo     string
	upstream UpstreamMetaFunc

	ecKey   *ecdsa.PrivateKey
	rsaKey  *rsa.PrivateKey
	rsaOnce sync.Once
	rsaErr  error

	mu    sync.Mutex
	cache map[string]*tls.Certificate
	order []string
	max   int
	// cacheAt/cacheTTL 让叶证书缓存随上游证书元数据的 TTL 刷新；否则
	// 上游 SAN 变化后旧叶证书会一直留在内存里。
	cacheAt  map[string]time.Time
	cacheTTL time.Duration

	hits   uint64
	misses uint64
}

// LoadOrCreate 加载或生成根 CA。目录权限 0700，私钥 0600。
func LoadOrCreate(dir string, cacheSize int, leafTTL time.Duration, algo string) (*Authority, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	a := &Authority{
		dir:     dir,
		leafTTL: leafTTL,
		algo:    algo,
		cache:   map[string]*tls.Certificate{},
		cacheAt: map[string]time.Time{},
		max:     cacheSize,
	}
	if a.max <= 0 {
		a.max = 4096
	}
	if a.leafTTL <= 0 {
		a.leafTTL = 7 * 24 * time.Hour
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	a.ecKey = ecKey

	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if _, err := os.Stat(certPath); err == nil {
		if err := a.load(certPath, keyPath); err != nil {
			return nil, err
		}
		return a, nil
	}
	if err := a.generate(certPath, keyPath); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Authority) generate(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randSerial()
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "NetSanitizer Local CA", Organization: []string{"NetSanitizer"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return err
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	a.cert = parsed
	a.key = key
	a.caDER = der
	return nil
}

func (a *Authority) load(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("bad ca.crt")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("bad ca.key")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return err
	}
	signer, ok := keyAny.(crypto.Signer)
	if !ok {
		return fmt.Errorf("ca.key is not a signer")
	}
	a.cert = cert
	a.key = signer
	a.caDER = certBlock.Bytes
	return nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// SetUpstreamMeta 挂上回源证书元数据提供者；必须在开始服务前调用。
// callback 不应阻塞过久，调用方需要自己做超时、缓存和失败回退。
func (a *Authority) SetUpstreamMeta(f UpstreamMetaFunc) { a.upstream = f }

// SetCacheTTL 设置叶证书缓存的有效期；0 表示不按时间淘汰，只按容量淘汰。
func (a *Authority) SetCacheTTL(d time.Duration) { a.cacheTTL = d }

// Meta 返回当前命中的回源元数据；供测试和诊断使用。
func (a *Authority) Meta(host string) *UpstreamMeta {
	if a == nil || a.upstream == nil {
		return nil
	}
	return a.upstream(strings.ToLower(strings.TrimSuffix(host, ".")))
}

// GetCertificate 供 tls.Config 使用。
func (a *Authority) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if host == "" {
		return nil, fmt.Errorf("empty SNI")
	}
	alg := a.pickAlg(hello.SignatureSchemes)
	key := host + "|" + alg

	a.mu.Lock()
	if a.cacheAt == nil {
		a.cacheAt = map[string]time.Time{}
	}
	if c, ok := a.cache[key]; ok {
		if a.cacheTTL > 0 {
			if at, ok := a.cacheAt[key]; !ok || time.Since(at) > a.cacheTTL {
				delete(a.cache, key)
				delete(a.cacheAt, key)
				a.mu.Unlock()
				return a.issueAndStore(host, alg, key)
			}
		}
		a.hits++
		a.mu.Unlock()
		return c, nil
	}
	a.misses++
	a.mu.Unlock()

	var meta *UpstreamMeta
	if a.upstream != nil {
		meta = a.upstream(host)
	}
	c, err := a.issue(host, alg, meta)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.cache[key] = c
	a.cacheAt[key] = time.Now()
	a.order = append(a.order, key)
	if len(a.order) > a.max {
		old := a.order[0]
		a.order = a.order[1:]
		delete(a.cache, old)
		delete(a.cacheAt, old)
	}
	a.mu.Unlock()
	return c, nil
}

// issueAndStore 用于缓存过期后的重建，避免在持有锁时做证书签发。
func (a *Authority) issueAndStore(host, alg, key string) (*tls.Certificate, error) {
	var meta *UpstreamMeta
	if a.upstream != nil {
		meta = a.upstream(host)
	}
	c, err := a.issue(host, alg, meta)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.cache[key] = c
	a.cacheAt[key] = time.Now()
	a.mu.Unlock()
	return c, nil
}

func (a *Authority) pickAlg(schemes []tls.SignatureScheme) string {
	if a.algo == "ecdsa" || a.algo == "rsa" {
		return a.algo
	}
	for _, s := range schemes {
		if s == tls.ECDSAWithP256AndSHA256 || s == tls.ECDSAWithP384AndSHA384 {
			return "ecdsa"
		}
	}
	return "rsa"
}

func (a *Authority) issue(host, alg string, meta *UpstreamMeta) (*tls.Certificate, error) {
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cn := host
	dnsNames := []string{host}
	var org, ou []string
	var crl, ocsp, issuing []string
	if meta != nil {
		if meta.CommonName != "" {
			cn = meta.CommonName
		}
		if len(meta.DNSNames) > 0 {
			dnsNames = append([]string(nil), meta.DNSNames...)
			// 上游 SAN 有时只覆盖证书主域名；客户端实际校验的是当前 SNI，
			// 必须保证当前 SNI 一定在叶证书 SAN 里，否则会被浏览器拒绝。
			if !containsString(dnsNames, host) {
				dnsNames = append(dnsNames, host)
			}
		}
		org = append([]string(nil), meta.Organization...)
		ou = append([]string(nil), meta.OrganizationalUnit...)
		crl = append([]string(nil), meta.CRLDistributionPoints...)
		ocsp = append([]string(nil), meta.OCSPServer...)
		issuing = append([]string(nil), meta.IssuingCertificateURL...)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: org, OrganizationalUnit: ou},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(a.leafTTL),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: crl,
		OCSPServer:            ocsp,
		IssuingCertificateURL: issuing,
	}

	for _, name := range dnsNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, name)
		}
	}
	if ip := net.ParseIP(host); ip != nil && len(tmpl.IPAddresses) == 0 {
		tmpl.IPAddresses = []net.IP{ip}
	}
	if net.ParseIP(host) == nil && len(tmpl.DNSNames) == 0 {
		tmpl.DNSNames = []string{host}
	}

	var pub any
	var priv crypto.Signer
	switch alg {
	case "ecdsa":
		pub = &a.ecKey.PublicKey
		priv = a.ecKey
	default:
		rsaKey, err := a.rsaLeafKey()
		if err != nil {
			return nil, err
		}
		pub = &rsaKey.PublicKey
		priv = rsaKey
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, pub, a.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, a.caDER},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), want) {
			return true
		}
	}
	return false
}

func (a *Authority) rsaLeafKey() (*rsa.PrivateKey, error) {
	a.rsaOnce.Do(func() {
		a.rsaKey, a.rsaErr = rsa.GenerateKey(rand.Reader, 2048)
	})
	return a.rsaKey, a.rsaErr
}

// CertPEM 返回根证书 PEM，供下载。
func (a *Authority) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.caDER})
}

// CACert 返回根证书对象。
func (a *Authority) CACert() *x509.Certificate { return a.cert }

// Stats 返回缓存命中率与缓存量。
func (a *Authority) Stats() (hits, misses uint64, size int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hits, a.misses, len(a.cache)
}
