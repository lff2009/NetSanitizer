package mitm

import (
	"crypto/tls"
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

func nextProtos() []string { return []string{"h2", "http/1.1"} }

// 完整构建支持 br/zstd 原生解码，不需要降级协商。
const liteBuild = false

func (s *Server) serveH2(conn net.Conn, host, clientIP string, port int, allowRewrite bool) {
	// ServeConn 同样不会回填 r.TLS，这里按连接取一次 TLS 状态注入到每个
	// stream，保证 serveHTTP 判定 scheme=https 而不是明文 http。
	var connState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		connState = &st
	}
	h2 := &http2.Server{}
	h2.ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil && connState != nil {
				r.TLS = connState
			}
			// H2 允许连接复用/coalescing：同一条 TLS 连接上的 :authority
			// 可能已经不是握手时的 SNI（例如 cm.bilibili.com 连接上发来
			// www.bilibili.com 请求）。必须按每个 stream 的 Host 选上游，
			// 否则会把 www 的请求转发到 cm，浏览器 URL 仍是 www 但拿到
			// cm 的响应。
			s.serveHTTP(w, r, requestHost(r, host), clientIP, port, allowRewrite)
		}),
	})
}
