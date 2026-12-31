package mitm

import (
	"crypto/tls"
	"net/http"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// newUpstreamH3Transport 构造「客户端 H3 -> NetSanitizer -> 源站 H3」的回源传输。
//
// 限制：
//   - HTTP/3 走 UDP，无法穿过当前支持的 http:// CONNECT 代理。启用
//     upstream_ip_route 时，只允许国内直连 host 使用这个 transport；国外
//     host 由 serveHTTP 继续走 H2/H1 代理，避免 H3 回源失败。
//   - uTLS 不覆盖 QUIC，H3 回源使用 Go crypto/tls 的 TLS 1.3 指纹。
//   - 只对客户端本身是 H3 的请求尝试；失败由 serveHTTP 回退 H2/H1。
func newUpstreamH3Transport(cfg *config.Runtime, route *hostRouter) http.RoundTripper {
	if cfg == nil || !cfg.UpstreamH3 {
		return nil
	}
	if cfg.ProxyURL() != "" && route == nil {
		return nil
	}
	return &http3.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			RootCAs:            upstreamRoots(cfg),
			InsecureSkipVerify: cfg.Insecure,
		},
		QUICConfig: &quic.Config{
			// 2 秒足够覆盖正常 RTT；源站不支持 H3 时尽快失败并回退 TCP，
			// 不再让客户端 H3 请求等完整的 5 秒握手超时。
			HandshakeIdleTimeout: 2 * time.Second,
			MaxIdleTimeout:       30 * time.Second,
			KeepAlivePeriod:      10 * time.Second,
		},
		DisableCompression: true,
	}
}
