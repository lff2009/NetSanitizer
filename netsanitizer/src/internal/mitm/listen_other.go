//go:build !linux

package mitm

import "net"

// 非 Linux 仅用于开发机上的显式代理调试。
func listenTransparent(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

func listenTransparentOpt(addr string, reusePort bool) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
