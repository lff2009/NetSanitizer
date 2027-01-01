package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// newUTLSTransport 用 uTLS 模拟浏览器 ClientHello，主要解决部分源站按 TLS
// 指纹返回 403/握手失败的问题。HTTP/2 仍由 x/net/http2 承载，这里只替换
// 传输层握手；h2=false 时用 http.Transport 强制 HTTP/1.1。
//
// 该模式只对直连源站生效：带 upstream_proxy 时仍走标准 Transport，避免
// CONNECT 隧道与自定义 DialTLS 的边界问题；启用 hostRouter 后，国内域名
// 直连、国外域名仍先 CONNECT 再握手。
func newUTLSTransport(cfg *config.Runtime, h2 bool, mtls *mtlsStore, route *hostRouter) http.RoundTripper {
	roots := upstreamRoots(cfg)
	cache := utls.NewLRUClientSessionCache(512)

	dialTLS := func(ctx context.Context, network, addr string, nextProtos []string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		// Chrome 预设里自带 ALPN 扩展，会覆盖 Config.NextProtos；这里复制
		// 一份 spec 并改写 ALPN，确保 h1/h2 Transport 拿到匹配的协议。
		spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
		if err != nil {
			return nil, err
		}
		for _, ext := range spec.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = append([]string(nil), nextProtos...)
			}
		}
		paths := upstreamPathOrder(ctx, cfg, host, addr, route)
		fb := cfg.UpstreamFallback
		var lastErr error
		for i, p := range paths {
			// 与 dialUpstream 同口径：后面还有另一条出口可试时必须用短超时，
			// 否则首个出口不可达就把请求拖满 15s（实测 github 就是 14~16s）。
			important := fb || i < len(paths)-1
			actx, cancel := withAttemptTimeout(ctx, important, addr)
			raw, derr := dialUpstreamPath(actx, cfg, network, addr, p)
			cancel()
			if derr != nil {
				if route != nil {
					route.recordPath(p, derr)
					if p == pathDirect {
						// 直连拨号失败：记入直连事故窗口，后续 10 分钟同 host
						// 直接优先代理，不再每个请求先等一次直连超时。
						route.noteDirectDown(host)
					}
				}
				lastErr = derr
				continue
			}
			hctx, hcancel := context.WithTimeout(ctx, upstreamHandshakeTimeout)
			uc, herr := handshakeUTLS(hctx, raw, host, nextProtos, &spec, cfg, mtls, cache, roots)
			hcancel()
			if herr != nil {
				raw.Close()
				if route != nil {
					route.recordPath(p, herr)
				}
				lastErr = herr
				continue
			}
			if route != nil {
				route.recordPath(p, nil)
				if i > 0 {
					route.noteFallback(host, paths[0], p, lastErr)
				}
			}
			if len(nextProtos) == 1 && nextProtos[0] == "h2" {
				if got := uc.ConnectionState().NegotiatedProtocol; got != "h2" {
					uc.Close()
					return nil, fmt.Errorf("utls: %s negotiated %q, want h2", host, got)
				}
			}
			return uc, nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("utls: no upstream path for %s", addr)
		}
		return nil, lastErr
	}

	if h2 {
		fingerprint := ""
		if cfg.H2Fingerprint {
			fingerprint = "chrome"
		}
		h2t := &http2.Transport{
			Fingerprint: fingerprint,
			// 上游空闲 h2 连接常被源站/中间设备静默回收，只有等请求复用时才
			// 发现死连接（status 里的 upstream_pool_stale）。定期 PING 能提前
			// 淘汰死连接，把「首个请求吃一次 EOF/超时」变成重连。
			ReadIdleTimeout: 20 * time.Second,
			PingTimeout:     5 * time.Second,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return dialTLS(ctx, network, addr, []string{"h2"})
			},
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: cfg.Insecure,
				NextProtos:         []string{"h2"},
			},
		}
		// 部分源站（如 snssdk/qznovel 的 CDN 边缘）在 ClientHello 只带 h2 时
		// 直接不返回 ALPN，握手成功但协议为空。这类站点无法用 h2 承载，正确
		// 做法是就地回退 HTTP/1.1，而不是把整条请求判失败（全量解密后这类
		// 主机很多，判失败会表现为客户端 502/白屏）。
		return &alpnFallbackTransport{
			primary:  h2t,
			fallback: newUTLSTransport(cfg, false, mtls, route),
			logf:     log.Printf,
		}
	}

	return &http.Transport{
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialTLS(ctx, network, addr, []string{"http/1.1"})
		},
	}
}

// alpnFallbackTransport：h2 强制 ALPN 握手后源站没有协商出 h2 时，按主机记住
// 该站点只支持 h1，退到 HTTP/1.1 重试。缓存避免同一主机每次都先试 h2 再失败。
type alpnFallbackTransport struct {
	primary  http.RoundTripper
	fallback http.RoundTripper
	h1Only   sync.Map // host -> struct{}
	logf     func(string, ...any)
}

func (t *alpnFallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	if _, ok := t.h1Only.Load(host); ok {
		return t.fallback.RoundTrip(req)
	}
	resp, err := t.primary.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	// 只处理“强制 h2 但源站未返回 ALPN”这一类确定性失败；取消/超时/业务错误
	// 不重试，避免把本应失败的请求放大成两次回源。
	if !isH2ALPNMismatch(err) {
		return resp, err
	}
	t.h1Only.Store(host, struct{}{})
	if t.logf != nil {
		t.logf("upstream alp: %s has no h2 ALPN, fallback to http/1.1", host)
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		// 请求体可能已被消费，当前请求无法安全重放；但上面已经记住
		// h1Only，后续 POST 不会再重复走 h2 失败。小型请求体由
		// prepareUTLSReplay 提前补齐 GetBody，可在本次请求内直接恢复。
		return resp, err
	}
	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		if body, berr := req.GetBody(); berr == nil {
			retry.Body = body
		}
	}
	return t.fallback.RoundTrip(retry)
}

// prepareUTLSReplay 给已知长度的小请求体补 GetBody，使 ALPN 降级能在
// 当前 POST/PUT 内完成，而不是要求客户端先失败一次。大请求和 chunked
// 请求仍保持流式发送；alpnFallbackTransport 会用 h1Only 保护后续请求。
func prepareUTLSReplay(req *http.Request, max int64) error {
	if req == nil || req.Body == nil || req.Body == http.NoBody || req.GetBody != nil ||
		max <= 0 || req.ContentLength <= 0 || req.ContentLength > max {
		return nil
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}
	_ = req.Body.Close()
	if int64(len(body)) != req.ContentLength {
		return io.ErrUnexpectedEOF
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return nil
}

func isH2ALPNMismatch(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "negotiated") && strings.Contains(msg, "want h2") {
		return true
	}
	// 只带 h2 的 ALPN 被源站以 TLS alert 拒绝（no_application_protocol）时，
	// 同样是“该站只支持 http/1.1”，退 h1 才有结果。
	return strings.Contains(msg, "no application protocol")
}

func toUTLSCertificates(certs []tls.Certificate) []utls.Certificate {
	out := make([]utls.Certificate, 0, len(certs))
	for _, c := range certs {
		out = append(out, utls.Certificate{
			Certificate:                 c.Certificate,
			PrivateKey:                  c.PrivateKey,
			OCSPStaple:                  c.OCSPStaple,
			SignedCertificateTimestamps: c.SignedCertificateTimestamps,
			Leaf:                        c.Leaf,
		})
	}
	return out
}

// handshakeUTLS 在已建立的 TCP/CONNECT 隧道上完成 uTLS 握手；失败时
// 由调用方关闭连接并换另一条出口重试。
func handshakeUTLS(ctx context.Context, raw net.Conn, host string, nextProtos []string, spec *utls.ClientHelloSpec, cfg *config.Runtime, mtls *mtlsStore, cache utls.ClientSessionCache, roots *x509.CertPool) (*utls.UConn, error) {
	ucfg := &utls.Config{
		ServerName:         host,
		RootCAs:            roots,
		InsecureSkipVerify: cfg.Insecure,
		NextProtos:         nextProtos,
		ClientSessionCache: cache,
		// HelloCustom 的 Chrome spec 没有 pre_shared_key 扩展；如果允许
		// 从 cache 恢复，uTLS 会在 initPskExt 里 panic。这里显式跳过
		// 无扩展的 resumption，而不是让整个进程崩掉。
		PreferSkipResumptionOnNilExtension: true,
	}
	if certs := mtls.ForHost(host); len(certs) > 0 {
		ucfg.Certificates = toUTLSCertificates(certs)
	}
	uc := utls.UClient(raw, ucfg, utls.HelloCustom)
	if err := uc.ApplyPreset(spec); err != nil {
		return nil, err
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uc, nil
}

func upstreamRoots(cfg *config.Runtime) *x509.CertPool {
	if cfg.UpstreamCA == "" {
		return nil
	}
	pem, err := os.ReadFile(cfg.UpstreamCA)
	if err != nil {
		return nil
	}
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil
	}
	return pool
}
