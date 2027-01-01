package mitm

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/dnsstrip"
)

// bufferedConn 把 CONNECT 响应后可能残留的缓冲字节接回连接。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// upstreamPath 是回源出口的两条路径。国内直连、境外走上游代理，任一方向
// 失败都允许用另一条路径重试一次（由 upstream_fallback 控制）。
type upstreamPath int

const (
	pathDirect upstreamPath = iota
	pathProxy
)

func (p upstreamPath) String() string {
	if p == pathDirect {
		return "direct"
	}
	return "proxy"
}

const (
	// dialAttemptTimeout 是单条路径的建连上限。首跳失败要尽快切到另一条路径，
	// 不能让一个坏代理把整条请求拖到客户端超时。
	dialAttemptTimeout = 6 * time.Second
	// dialCandidateTimeout 是单个候选 IP 的建连上限。DNS 可能给出多个地址，
	// 其中一个不可达时不该让整条请求陪着等满 dialAttemptTimeout。
	dialCandidateTimeout = 3 * time.Second
	// upstreamHandshakeTimeout 是单条路径的 TLS 握手上限（含 CONNECT 后的
	// 远端握手）。代理节点“CONNECT 200 但握不上手”是最常见的假故障。
	upstreamHandshakeTimeout = 8 * time.Second
)

// dialResolved 按「先 IPv4 后 IPv6」逐个候选地址拨号，并把失败的 IP 回报给
// DNS 层。这样既能对多 A 记录 / 换族做回退，也能让 DNS 下次避开坏答案。
func dialResolved(ctx context.Context, cfg *config.Runtime, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// 没有端口的调用方按原语义交给标准 dialer 处理。
		d := net.Dialer{Timeout: dialAttemptTimeout, KeepAlive: 30 * time.Second, Resolver: outboundResolver(cfg)}
		return d.DialContext(ctx, network, addr)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		// 字面 IP：没有可替换的候选，交给标准 dialer（它自带超时）。
		d := net.Dialer{Timeout: dialAttemptTimeout, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	res := outboundResolver(cfg)
	ips, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		// 自建解析器不可用时退回系统 dialer，保持原有可用性。
		d := net.Dialer{Timeout: dialAttemptTimeout, KeepAlive: 30 * time.Second, Resolver: res}
		return d.DialContext(ctx, network, addr)
	}
	bad := dnsstrip.BadIPsFor(host)
	// IPv4 优先：实测本机 IPv6 出口对部分境外站点（github/googleapis）
	// 完全不可达，先试 v6 只会白等 3 秒。
	sorted := make([]netip.Addr, 0, len(ips))
	var v6 []netip.Addr
	for _, ip := range ips {
		if bad[ip.String()] {
			continue
		}
		if ip.Is4() || ip.Is4In6() {
			sorted = append(sorted, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	sorted = append(sorted, v6...)
	if len(sorted) == 0 {
		// 全部候选都被证伪过：照旧尝试，避免域名永久不可用。
		sorted = append(sorted, ips...)
	}
	var lastErr error
	for _, ip := range sorted {
		d := net.Dialer{Timeout: dialCandidateTimeout, KeepAlive: 30 * time.Second}
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
		dnsstrip.NoteDialFail(host, ip.String())
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no dial candidate for %s", addr)
	}
	return nil, lastErr
}

// upstreamPathOrder 决定回源尝试顺序。
//
//	国内 host：直连 → 代理（代理可兜住“源站只对海外出口放行/本地路由坏掉”）
//	境外 host：代理 → 直连（代理节点故障时仍能访问对国内开放的站点）
//	IPv6 目标：直连 → 代理（本地 http CONNECT 代理普遍不支持 IPv6，代理优先
//	          会让每个只发布 AAAA 的站点都在 TLS 阶段 EOF，与 Rust 边缘同口径）
//
// 代理连续失败会触发短时熔断，熔断期内境外 host 直接走直连，避免每个请求
// 都先吃一次代理超时。可用 upstream_fallback=0 关闭整个回退逻辑。
func upstreamPathOrder(ctx context.Context, cfg *config.Runtime, host, addr string, route *hostRouter) []upstreamPath {
	if cfg == nil || cfg.ProxyURL() == "" {
		return []upstreamPath{pathDirect}
	}
	if targetIsIPv6(addr) {
		if cfg.UpstreamFallback {
			return []upstreamPath{pathDirect, pathProxy}
		}
		return []upstreamPath{pathDirect}
	}
	if route == nil {
		return []upstreamPath{pathProxy}
	}
	info := route.lookupInfo(ctx, host)
	if !cfg.UpstreamFallback {
		if !info.direct {
			return []upstreamPath{pathProxy}
		}
		if route.directUnusable(host, time.Now()) {
			// 直连刚失败过：这次直接给代理，直连只作兜底。
			return []upstreamPath{pathProxy, pathDirect}
		}
		// 关闭 upstream_fallback 时仍保留「直连 → 代理」这一条单向事故兜底：
		// 出口到源站不通（实测 github 的两个可用 IP 全部连不上）时代理是唯一
		// 出路，没有这条兜底，用户只会看到 30s 后那一页“上游连接失败”。
		return []upstreamPath{pathDirect, pathProxy}
	}
	proxyReady := route.proxyAllowed(time.Now())
	switch {
	case info.direct:
		return []upstreamPath{pathDirect, pathProxy}
	case !proxyReady:
		// 代理熔断中：境内混合解析或纯境外都先直连，等熔断窗口结束再试代理。
		return []upstreamPath{pathDirect}
	case info.anyCN:
		return []upstreamPath{pathProxy, pathDirect}
	default:
		return []upstreamPath{pathProxy, pathDirect}
	}
}

// targetIsIPv6 判断 dial 目标（host:port）是否是 IPv6 字面地址。
func targetIsIPv6(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.To4() == nil
}

// dialUpstream 按 upstream_proxy 建立到目标 host:port 的 TCP 隧道，并在首选
// 出口失败时按 upstreamPathOrder 换另一条路径重试。
func dialUpstream(ctx context.Context, cfg *config.Runtime, network, addr string, route *hostRouter) (net.Conn, error) {
	host := hostOnly(addr)
	paths := upstreamPathOrder(ctx, cfg, host, addr, route)
	fallback := cfg != nil && cfg.UpstreamFallback
	var lastErr error
	for i, p := range paths {
		// 后面还有另一条出口可试时必须用短超时（dialAttemptTimeout）：否则首个
		// 出口不可达就把整个请求拖到 upstream_header_timeout，用户看到的就是
		// “转很久然后上游连接失败”。
		short := fallback || i < len(paths)-1
		actx, cancel := withAttemptTimeout(ctx, short, addr)
		conn, err := dialUpstreamPath(actx, cfg, network, addr, p)
		cancel()
		if route != nil {
			route.recordPath(p, err)
		}
		if err == nil {
			if i > 0 && route != nil {
				route.noteFallback(host, paths[0], p, lastErr)
			}
			return conn, nil
		}
		if p == pathDirect && route != nil {
			// 直连拨号失败（超时/拒绝/不可达）：记入直连事故窗口，后续 10 分钟
			// 同 host 直接优先代理，不再每个请求先等一次直连超时。
			route.noteDirectDown(host)
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream path for %s", addr)
	}
	return nil, lastErr
}

// dialUpstreamPath 只走指定出口，不做回退。调用方负责超时与计数。
func dialUpstreamPath(ctx context.Context, cfg *config.Runtime, network, addr string, p upstreamPath) (net.Conn, error) {
	// 直连用自己的 resolver：系统 resolver 通常指向本机 dnsmasq，而 dnsmasq
	// 上游就是 netsanitizer 的 DNS 前置阻断，走它等于让本机的拦截策略拦自己。
	// 代理路径同样需要解析（代理地址可能是域名），所以两者共用这个 resolver；
	// 纯 IP 地址时 resolver 不会被调用，开销为零。
	to := dialAttemptTimeout
	if targetIsIPv6(addr) {
		to = 15 * time.Second
	}
	d := net.Dialer{Timeout: to, KeepAlive: 30 * time.Second, Resolver: outboundResolver(cfg)}
	if p == pathDirect {
		// 直连走候选地址逐个尝试：坏 IP / 断掉的 IPv6 段不再吃满整条超时，
		// 失败的 IP 会回报 DNS 层，下次解析就避开它。
		return dialResolved(ctx, cfg, network, addr)
	}
	if cfg == nil || cfg.ProxyURL() == "" {
		return nil, fmt.Errorf("upstream proxy not configured")
	}
	u, err := url.Parse(cfg.ProxyURL())
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("upstream_proxy scheme %q not supported for direct dial", u.Scheme)
	}
	proxyAddr := u.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr += ":80"
	}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n", addr, addr)
	if u.User != nil {
		pass, _ := u.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", auth)
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %s", addr, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// withAttemptTimeout 给单次尝试加上限；调用方已有更短的 deadline 时保持原样。
//
// IPv6 目标不再走 6s 短超时：境外 AAAA-only 站点常见 300ms+ RTT 与丢包，
// SYN 重传在 1s/3s/7s，6s 会砍掉本可建连的会话（实测表现为“时好时坏 502”）。
func withAttemptTimeout(ctx context.Context, fallback bool, addr string) (context.Context, context.CancelFunc) {
	// v6 目标给 15s：SYN 重传在 1s/3s/7s，境外丢包链路上 10s 仍可能砍掉可建连会话。
	limit := 15 * time.Second
	if fallback && !targetIsIPv6(addr) {
		limit = dialAttemptTimeout
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < limit {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, limit)
}
