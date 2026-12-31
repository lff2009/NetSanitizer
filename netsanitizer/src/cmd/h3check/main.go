// h3check 是 H3 MITM 链路的独立自测客户端。
//
// 它直接向路由器的 quic_port 发起 QUIC 握手，SNI 使用目标站点域名，
// 从而绕过浏览器 Alt-Svc 缓存和 DoH 干扰，验证：
//  1. 握手是否被准入（而非 passthrough/block）；
//  2. h3_requests 是否会随实际请求增长；
//  3. 终结 H3 后回源 TCP 是否能拿到正常响应。
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18443", "router QUIC listener")
	hostFlag := flag.String("host", "www.bilibili.com", "target host (SNI + :authority)")
	path := flag.String("path", "/", "request path")
	timeout := flag.Duration("timeout", 15*time.Second, "overall timeout")
	flag.Parse()

	host := strings.TrimSpace(*hostFlag)
	if host == "" {
		fmt.Fprintln(os.Stderr, "empty host")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	tlsConf := &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	}
	start := time.Now()
	conn, err := quic.DialAddr(ctx, *addr, tlsConf, &quic.Config{
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 5 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "quic dial failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.CloseWithError(0, "done")
	fmt.Printf("quic handshake ok in %s, alpn=%q remote=%s\n", time.Since(start).Round(time.Millisecond), conn.ConnectionState().TLS.NegotiatedProtocol, conn.RemoteAddr())

	tr := &http3.Transport{}
	cc := tr.NewClientConn(conn)
	_ = cc

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+*path, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("User-Agent", "netsanitizer-h3check/1.0")
	req.Header.Set("Accept", "*/*")

	reqStart := time.Now()
	resp, err := cc.RoundTrip(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "http3 request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	fmt.Printf("http3 response %d proto=%s bytes=%d in %s\n", resp.StatusCode, resp.Proto, n, time.Since(reqStart).Round(time.Millisecond))
}
