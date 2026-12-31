package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/ca"
	utls "github.com/refraction-networking/utls"
)

// upstreamCertCache 缓存“回源证书元数据”。它不是证书缓存：只保存
// CN/SAN/Organization/CRL/OCSP 等展示字段，实际叶证书仍由本地 CA 签发。
//
// 设计目标：
//   - 首次 host 最多等 UpstreamCertTimeout，失败立即回退 SNI-only 证书；
//   - 负缓存 5 分钟，避免对不可达/需要 mTLS 的站点反复回源；
//   - 单 host 只允许一个嗅探在途，避免并发握手风暴。
type upstreamCertCache struct {
	srv *Server

	mu       sync.Mutex
	entries  map[string]upstreamCertEntry
	inflight map[string]*upstreamCertCall
}

type upstreamCertEntry struct {
	meta    *ca.UpstreamMeta
	expires time.Time
}

type upstreamCertCall struct {
	done chan struct{}
	meta *ca.UpstreamMeta
}

func newUpstreamCertCache(s *Server) *upstreamCertCache {
	return &upstreamCertCache{
		srv:      s,
		entries:  map[string]upstreamCertEntry{},
		inflight: map[string]*upstreamCertCall{},
	}
}

// Get 是 ca.Authority.SetUpstreamMeta 的回调。
func (c *upstreamCertCache) Get(host string) *ca.UpstreamMeta {
	if c == nil || c.srv == nil || c.srv.cfg == nil || !c.srv.cfg.UpstreamCert {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil
	}

	now := time.Now()
	c.mu.Lock()
	if e, ok := c.entries[host]; ok && now.Before(e.expires) {
		c.srv.stats.CertSniffHits.Add(1)
		meta := e.meta
		c.mu.Unlock()
		return meta
	}
	if call, ok := c.inflight[host]; ok {
		c.mu.Unlock()
		<-call.done
		return call.meta
	}
	call := &upstreamCertCall{done: make(chan struct{})}
	c.inflight[host] = call
	c.mu.Unlock()

	meta, err := c.fetch(host)
	if err != nil {
		c.srv.stats.CertSniffFails.Add(1)
		if c.srv.cfg.Verbose {
			c.srv.log.Printf("upstream cert sniff failed for %s: %v", host, err)
		}
		// 负缓存短一些；源站恢复后不必等完整 TTL。
		c.store(host, nil, 5*time.Minute)
	} else {
		ttl := c.srv.cfg.UpstreamCertTTL
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		c.store(host, meta, ttl)
	}
	c.srv.stats.CertSniffMisses.Add(1)

	c.mu.Lock()
	if old := c.inflight[host]; old == call {
		delete(c.inflight, host)
	}
	c.mu.Unlock()
	call.meta = meta
	close(call.done)
	return meta
}

func (c *upstreamCertCache) store(host string, meta *ca.UpstreamMeta, ttl time.Duration) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	c.mu.Lock()
	c.entries[host] = upstreamCertEntry{meta: meta, expires: time.Now().Add(ttl)}
	// 简单上限：避免被随机 SNI 打爆内存。超过 4096 个时清掉过期项；
	// 仍有大量有效项时丢弃最早写入的 1/4。
	if len(c.entries) > 4096 {
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) > 4096 {
			for k := range c.entries {
				delete(c.entries, k)
				if len(c.entries) <= 3072 {
					break
				}
			}
		}
	}
	c.mu.Unlock()
}

func (c *upstreamCertCache) fetch(host string) (*ca.UpstreamMeta, error) {
	timeout := c.srv.cfg.UpstreamCertTimeout
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addr := net.JoinHostPort(host, "443")
	raw, err := dialUpstream(ctx, c.srv.cfg, "tcp", addr, c.srv.route)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // 仅嗅探，不用于回源校验
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if certs := c.srv.mtls.ForHost(host); len(certs) > 0 {
		cfg.Certificates = certs
	}
	var peerCerts []*x509.Certificate
	if c.srv.cfg.UpstreamUTLS {
		ucfg := &utls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		}
		if certs := c.srv.mtls.ForHost(host); len(certs) > 0 {
			ucfg.Certificates = toUTLSCertificates(certs)
		}
		uc := utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		if err := uc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		peerCerts = uc.ConnectionState().PeerCertificates
		uc.Close()
	} else {
		conn := tls.Client(raw, cfg)
		if err := conn.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		peerCerts = conn.ConnectionState().PeerCertificates
		conn.Close()
	}
	if len(peerCerts) == 0 || peerCerts[0] == nil {
		return nil, fmt.Errorf("no peer certificate")
	}
	leaf := peerCerts[0]
	meta := &ca.UpstreamMeta{
		CommonName:            leaf.Subject.CommonName,
		DNSNames:              append([]string(nil), leaf.DNSNames...),
		Organization:          append([]string(nil), leaf.Subject.Organization...),
		OrganizationalUnit:    append([]string(nil), leaf.Subject.OrganizationalUnit...),
		CRLDistributionPoints: append([]string(nil), leaf.CRLDistributionPoints...),
		OCSPServer:            append([]string(nil), leaf.OCSPServer...),
		IssuingCertificateURL: append([]string(nil), leaf.IssuingCertificateURL...),
	}
	for _, ip := range leaf.IPAddresses {
		if ip != nil {
			meta.DNSNames = append(meta.DNSNames, ip.String())
		}
	}
	if meta.CommonName == "" {
		meta.CommonName = host
	}
	return meta, nil
}
