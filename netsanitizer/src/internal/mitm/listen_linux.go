//go:build linux

package mitm

import (
	"context"
	"net"
	"strings"
	"syscall"
)

const (
	ipTransparent   = 19
	ipv6Transparent = 75
	soReusePort     = 0xf
)

// listenTransparent 打开 IP_TRANSPARENT，接收 nft tproxy 重定向的连接。
func listenTransparent(addr string) (net.Listener, error) {
	return listenTransparentOpt(addr, false)
}

// listenTransparentOpt 在需要时额外打开 SO_REUSEPORT，允许同进程/多进程共享监听端口。
//
// IPv4 与 IPv6 必须使用各自独立的透明监听 socket：
//   - IPv4 TPROXY 只在设置了 IP_TRANSPARENT 的 IPv4 socket 上才能被内核匹配；
//   - IPv6 TPROXY 需要 IPV6_TRANSPARENT，并且必须 V6ONLY=1，避免和 IPv4
//     listener 抢同一个端口。
//
// 双栈 socket 虽然能接受普通 IPv4 连接，但接收不到 IPv4 TPROXY 重定向连接，
// 会造成“nft 计数增长、客户端 TCP 超时”的断网现象。因此 [::] 的拆分在
// ListenAndServeMulti 中完成，这里只负责单个地址族的透明属性。
func listenTransparentOpt(addr string, reusePort bool) (net.Listener, error) {
	is6 := strings.HasPrefix(addr, "[")
	network := "tcp4"
	if is6 {
		network = "tcp6"
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				if is6 {
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6Transparent, 1); err != nil {
						setErr = err
						return
					}
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
						setErr = err
						return
					}
				} else {
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipTransparent, 1); err != nil {
						setErr = err
						return
					}
				}
				if reusePort {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1); err != nil {
						setErr = err
					}
				}
			}); err != nil {
				return err
			}
			return setErr
		},
	}
	return lc.Listen(context.Background(), network, addr)
}
