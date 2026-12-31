package mitm

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

// 出站解析器（outbound resolver）
//
// 背景：netsanitizerd 直连回源时的域名解析如果走系统 resolver，而系统 resolver 就是
// 本机 dnsmasq（-> netsanitizer 自己的 DNS 前置阻断），那么任何被 DNS 层拦掉的域名
// 在直连时必然解析失败：日志表现为 `passthrough failed ... lookup ... on
// 127.0.0.1:53: no such host`，同时 DNS 层还在刷 `DNS-BLOCK client=127.0.0.1`，
// 客户端不断重试，形成自己拦自己的死循环。
//
// 这里给直连路径单独一个 resolver，直接向 dns_upstream 里的服务器查询，绕开
// 本机的 DNS 拦截层。DNS 前置阻断只约束局域网客户端的解析行为，netsanitizerd 自己
// 的出站解析不应该被自己的拦截策略影响。

var (
	outboundResolverKey atomic.Value // string
	outboundResolverVal atomic.Value // *net.Resolver
)

// outboundResolver 返回按 dns_upstream 构造的直连解析器；未配置上游时退回系统
// 默认解析器（此时 DNS 层不接管，也就不会自拦）。
func outboundResolver(cfg *config.Runtime) *net.Resolver {
	if cfg == nil {
		return net.DefaultResolver
	}
	servers := config.ParseDNSUpstreams(cfg.DNSUpstream)
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	key := strings.Join(servers, ",")
	if k, _ := outboundResolverKey.Load().(string); k == key {
		if r, _ := outboundResolverVal.Load().(*net.Resolver); r != nil {
			return r
		}
	}
	list := servers
	r := &net.Resolver{
		// PreferGo=true 强制走内置解析器，从而让 Dial 生效；否则 cgo 解析器
		// 会直接调用 libc 的 getaddrinfo，等于又回到系统 resolver。
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range list {
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = &net.AddrError{Err: "no dns upstream configured", Addr: ""}
			}
			return nil, lastErr
		},
	}
	outboundResolverKey.Store(key)
	outboundResolverVal.Store(r)
	return r
}
