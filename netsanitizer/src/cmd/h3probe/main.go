package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: h3probe <sni>\n")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, "127.0.0.1:18443", &tls.Config{
		ServerName:         os.Args[1],
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}, &quic.Config{HandshakeIdleTimeout: 5 * time.Second})
	if err != nil {
		fmt.Printf("FAIL %s: %v\n", os.Args[1], err)
		return
	}
	fmt.Printf("OK %s alpn=%s\n", os.Args[1], conn.ConnectionState().TLS.NegotiatedProtocol)
	_ = conn.CloseWithError(0, "")
}
