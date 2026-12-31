package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// mtlsStore 加载上游客户端证书。目录约定：
//
//	<host>.pem        证书链 + 私钥放在同一个 PEM
//	<host>.crt + <host>.key
//
// host 可以写成 example.com，也可以写成 *.example.com。文件名里的 host
// 不做端口处理；调用方传 SNI 即可。
type mtlsStore struct {
	dir    string
	mu     sync.RWMutex
	byHost map[string][]tls.Certificate
	all    []tls.Certificate
}

func newMTLSStore(dir string) *mtlsStore {
	m := &mtlsStore{dir: dir, byHost: map[string][]tls.Certificate{}}
	if strings.TrimSpace(dir) == "" {
		return m
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return m
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		var certFile, keyFile, host string
		switch {
		case strings.HasSuffix(lower, ".pem"):
			host = strings.TrimSuffix(name, filepath.Ext(name))
			certFile, keyFile = filepath.Join(dir, name), filepath.Join(dir, name)
		case strings.HasSuffix(lower, ".crt"):
			host = strings.TrimSuffix(name, filepath.Ext(name))
			certFile = filepath.Join(dir, name)
			keyFile = filepath.Join(dir, host+".key")
		default:
			continue
		}
		host = normalizeCertHost(host)
		if host == "" {
			continue
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			continue
		}
		if cert.Leaf == nil && len(cert.Certificate) > 0 {
			if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
				cert.Leaf = leaf
			}
		}
		m.byHost[host] = append(m.byHost[host], cert)
		m.all = append(m.all, cert)
	}
	return m
}

func normalizeCertHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	// 支持 example.com_443.pem 这种写法；端口不参与匹配。
	if i := strings.LastIndex(host, "_"); i > 0 {
		if strings.HasSuffix(host[i+1:], "443") {
			host = host[:i]
		}
	}
	return host
}

func (m *mtlsStore) ForHost(host string) []tls.Certificate {
	if m == nil {
		return nil
	}
	host = normalizeCertHost(host)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if certs, ok := m.byHost[host]; ok {
		return append([]tls.Certificate(nil), certs...)
	}
	// 简单通配：*.example.com 匹配 foo.example.com。
	for pattern, certs := range m.byHost {
		if !strings.Contains(pattern, "*") {
			continue
		}
		suffix := strings.TrimPrefix(pattern, "*")
		if strings.HasSuffix(host, suffix) && host != strings.TrimPrefix(suffix, ".") {
			return append([]tls.Certificate(nil), certs...)
		}
	}
	return nil
}

func (m *mtlsStore) All() []tls.Certificate {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]tls.Certificate(nil), m.all...)
}
