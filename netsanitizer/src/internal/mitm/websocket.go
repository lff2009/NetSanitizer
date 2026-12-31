package mitm

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func headerHasToken(v, token string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// tunnelWebSocket 把 H1 的 101 Switching Protocols 变成双向隧道。
//
// Go 的 http.Transport 在 101 时返回的 Body 是 io.ReadWriteCloser；客户端
// 侧必须是 H1 且支持 Hijack。H2 extended CONNECT 标准库不支持，直接返回
// false，让上层走普通响应路径（或由配置关闭 WebSocket 特殊处理）。
func (s *Server) tunnelWebSocket(w http.ResponseWriter, resp *http.Response, host, clientIP string) bool {
	hj, ok := w.(http.Hijacker)
	if !ok {
		s.stats.WebSocketFails.Add(1)
		if s.cfg.Verbose {
			s.log.Printf("websocket: no hijacker for %s", host)
		}
		return false
	}
	up, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		s.stats.WebSocketFails.Add(1)
		if s.cfg.Verbose {
			s.log.Printf("websocket: upstream body is %T, not ReadWriteCloser for %s", resp.Body, host)
		}
		return false
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		s.stats.WebSocketFails.Add(1)
		if s.cfg.Verbose {
			s.log.Printf("websocket: hijack failed for %s: %v", host, err)
		}
		return false
	}

	// 101 没有响应体；这里必须原样保留 Upgrade/Connection/Sec-WebSocket-*，
	// 不能走普通响应路径的 hop-by-hop 过滤。
	_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\n")
	for k, vv := range resp.Header {
		for _, v := range vv {
			_, _ = fmt.Fprintf(brw, "%s: %s\r\n", k, v)
		}
	}
	_, _ = fmt.Fprintf(brw, "\r\n")
	if err := brw.Flush(); err != nil {
		up.Close()
		conn.Close()
		s.stats.WebSocketFails.Add(1)
		return true
	}

	s.stats.WebSocketTunnels.Add(1)
	if s.cfg.Verbose {
		s.log.Printf("websocket tunnel host=%s client=%s", host, clientIP)
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, brw.Reader) // 客户端 -> 上游；brw.Reader 含握手后已缓冲字节
		_ = up.Close()
		_ = conn.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, up) // 上游 -> 客户端，直接写 net.Conn 避免 bufio 延迟
		_ = up.Close()
		_ = conn.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return true
}
