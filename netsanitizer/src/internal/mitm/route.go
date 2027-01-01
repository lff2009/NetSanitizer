package mitm

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

// ipRange 是闭区间 [lo, hi]，用于把大量 CIDR 合并成有序区间后做二分查找。
type ipRange struct {
	lo netip.Addr
	hi netip.Addr
}

type cnIPSet struct {
	v4    []ipRange
	v6    []ipRange
	total int
}

func loadCNIPSet(path string) (*cnIPSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var v4, v6 []ipRange
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if i := strings.IndexByte(line, ','); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Bits() == 0 {
			continue
		}
		r := ipRange{lo: p.Addr(), hi: prefixLast(p)}
		if p.Addr().Is4() {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	v4 = mergeRanges(v4)
	v6 = mergeRanges(v6)
	total := len(v4) + len(v6)
	if total == 0 {
		return nil, fmt.Errorf("no valid prefixes in %s", path)
	}
	return &cnIPSet{v4: v4, v6: v6, total: total}, nil
}

func mergeRanges(rr []ipRange) []ipRange {
	if len(rr) < 2 {
		return rr
	}
	sort.Slice(rr, func(i, j int) bool {
		return rr[i].lo.Compare(rr[j].lo) < 0
	})
	out := rr[:0]
	for _, r := range rr {
		if len(out) == 0 {
			out = append(out, r)
			continue
		}
		last := &out[len(out)-1]
		if r.lo.Compare(last.hi) <= 0 || last.hi.Next() == r.lo {
			if r.hi.Compare(last.hi) > 0 {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// prefixLast 计算前缀覆盖的最后一个地址。netip 没有直接提供该操作，
// 这里按主机位从低位到高位填充。
func prefixLast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	bits := p.Bits()
	if a.Is4() {
		b := a.As4()
		for i := 0; i < 32-bits; i++ {
			b[3-i/8] |= 1 << uint(i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := 0; i < 128-bits; i++ {
		b[15-i/8] |= 1 << uint(i%8)
	}
	return netip.AddrFrom16(b)
}

func (s *cnIPSet) contains(a netip.Addr) bool {
	if s == nil || !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.Is4() {
		return rangeContains(s.v4, a)
	}
	return rangeContains(s.v6, a)
}

func rangeContains(rr []ipRange, a netip.Addr) bool {
	i := sort.Search(len(rr), func(i int) bool {
		return rr[i].hi.Compare(a) >= 0
	})
	return i < len(rr) && rr[i].lo.Compare(a) <= 0
}

type routeEntry struct {
	direct  bool
	anyCN   bool
	expires time.Time
}

// hostRouter 把“域名 -> 是否国内直连”解析结果缓存起来。路由判断放在
// 回源拨号之前，而不是在 HTTP 层改 URL，保证 TLS SNI、Host 和证书校验
// 仍然使用原始域名。
type hostRouter struct {
	set      *cnIPSet
	proxy    string
	ttl      time.Duration
	max      int
	resolver func(context.Context, string) ([]netip.Addr, error)
	now      func() time.Time

	mu    sync.Mutex
	cache map[string]routeEntry

	cnHits      atomic.Uint64
	proxyHits   atomic.Uint64
	cacheHits   atomic.Uint64
	lookupFails atomic.Uint64

	// 上游代理熔断：连续失败达到阈值后在 openUntil 内不再优先尝试代理，
	// 避免代理节点故障时每个请求都先等一次超时（表现为“网站被拦截”）。
	breakerMu       sync.Mutex
	proxyFailStreak int
	proxyOpenUntil  time.Time

	fbDirectToProxy atomic.Uint64
	fbProxyToDirect atomic.Uint64
	directFails     atomic.Uint64
	proxyFails      atomic.Uint64
	proxyOks        atomic.Uint64

	// 直连事故窗口：某 host 直连拨号刚失败过（超时/拒绝/不可达），
	// 短时间内直接优先代理，避免每个请求先吃一次直连超时。
	// 与代理熔断对称：那边防“代理坏了每个请求先等超时”，这边防“直连坏了
	// 每个请求先等超时”。
	directDownMu    sync.Mutex
	directDownUntil map[string]time.Time

	fbLogMu   sync.Mutex
	fbLogSeen map[string]time.Time
}

func newHostRouter(cfg *config.Runtime) (*hostRouter, error) {
	if cfg == nil || !cfg.UpstreamIPRoute || cfg.ProxyURL() == "" {
		return nil, nil
	}
	path := strings.TrimSpace(cfg.UpstreamCNFile)
	if path == "" {
		path = "/etc/netsanitizer/cn_ip.txt"
	}
	set, err := loadCNIPSet(path)
	if err != nil {
		return nil, err
	}
	// 解析同样走自己的 resolver：系统 resolver 就是本机 dnsmasq，被 DNS 层
	// 拦掉的域名会解析失败而被判成境外、无谓地绕到代理上。
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return outboundResolver(cfg).LookupNetIP(ctx, "ip", host)
	}
	return &hostRouter{
		set:      set,
		proxy:    cfg.ProxyURL(),
		ttl:      5 * time.Minute,
		max:      4096,
		resolver: lookup,
		now:      time.Now,
		cache:    map[string]routeEntry{},
	}, nil
}

func defaultLookupNetIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (r *hostRouter) prefixes() int {
	if r == nil || r.set == nil {
		return 0
	}
	return r.set.total
}

// lookupInfo 解析 host 并缓存两类结论：direct 表示全部解析结果都在国内
// （可绕过上游代理直连），anyCN 表示至少有一个解析结果在国内（代理失败时
// 仍值得试一次直连）。解析失败按“境外/走代理”处理，但只缓存 1 分钟。
func (r *hostRouter) lookupInfo(ctx context.Context, host string) routeEntry {
	if r == nil {
		return routeEntry{}
	}
	h := strings.ToLower(hostOnly(host))
	if h == "" {
		return routeEntry{}
	}

	if ip, err := netip.ParseAddr(h); err == nil {
		direct := r.set.contains(ip) || isAlwaysDirect(ip)
		r.count(direct)
		return routeEntry{direct: direct, anyCN: direct}
	}

	now := r.now()
	r.mu.Lock()
	if e, ok := r.cache[h]; ok && now.Before(e.expires) {
		r.mu.Unlock()
		r.cacheHits.Add(1)
		r.count(e.direct)
		return e
	}
	r.mu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, err := r.resolver(lookupCtx, h)
	cancel()
	info := routeEntry{direct: err == nil && len(ips) > 0}
	if info.direct {
		for _, ip := range ips {
			if r.set.contains(ip) || isAlwaysDirect(ip) {
				info.anyCN = true
				continue
			}
			info.direct = false
		}
	}
	ttl := r.ttl
	if err != nil || len(ips) == 0 {
		ttl = time.Minute
		r.lookupFails.Add(1)
	} else if !info.direct {
		ttl = 10 * time.Minute
	}
	info.expires = now.Add(ttl)

	r.mu.Lock()
	if len(r.cache) >= r.max {
		// 简单清理：过半过期项先删；仍超限则清空，缓存可以从 DNS 重建。
		for k, e := range r.cache {
			if now.After(e.expires) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.max {
			r.cache = map[string]routeEntry{}
		}
	}
	r.cache[h] = info
	r.mu.Unlock()

	r.count(info.direct)
	return info
}

// isDirect 返回 true 表示该 host 的所有解析结果都在中国大陆（或本机/私网），
// 应绕过上游代理直连。任一解析结果为境外或解析失败时返回 false，继续走
// 上游代理，保持“未知流量不裸奔”的原有出口策略。
func (r *hostRouter) isDirect(ctx context.Context, host string) bool {
	if r == nil {
		return false
	}
	return r.lookupInfo(ctx, host).direct
}

const (
	// proxyFailThreshold 是判定“代理不可用”的连续失败次数；达到后熔断
	// proxyOpenWindow，期间境外请求直接走直连，避免每个请求都等一次超时。
	proxyFailThreshold = 3
	proxyOpenWindow    = 60 * time.Second

	// directDownWindow 是「直连对该 host 不可用」的观察窗口。窗口内把该 host
	// 优先交给上游代理；到期自动重新给直连机会，线路恢复后回到直连。
	directDownWindow = 10 * time.Minute
)

// noteDirectDown 记录 host 直连拨号失败，在 directDownWindow 内优先走代理。
func (r *hostRouter) noteDirectDown(host string) {
	if r == nil || host == "" {
		return
	}
	r.directDownMu.Lock()
	if r.directDownUntil == nil || len(r.directDownUntil) > 2048 {
		r.directDownUntil = map[string]time.Time{}
	}
	_, existed := r.directDownUntil[host]
	r.directDownUntil[host] = r.now().Add(directDownWindow)
	r.directDownMu.Unlock()
	if !existed {
		log.Printf("upstream direct down for %s, prefer proxy for %s", host, directDownWindow)
	}
}

// directUnusable 判断 host 是否处于「直连刚失败」窗口内。
func (r *hostRouter) directUnusable(host string, now time.Time) bool {
	if r == nil || host == "" {
		return false
	}
	r.directDownMu.Lock()
	exp, ok := r.directDownUntil[host]
	if ok && !now.Before(exp) {
		delete(r.directDownUntil, host)
		ok = false
	}
	r.directDownMu.Unlock()
	return ok
}

// proxyAllowed 返回代理当前是否可优先尝试（熔断窗口内返回 false）。
func (r *hostRouter) proxyAllowed(now time.Time) bool {
	if r == nil {
		return false
	}
	r.breakerMu.Lock()
	defer r.breakerMu.Unlock()
	return r.proxyOpenUntil.IsZero() || !now.Before(r.proxyOpenUntil)
}

// recordPath 记录单条路径的结果，并维护代理熔断状态。
func (r *hostRouter) recordPath(p upstreamPath, err error) {
	if r == nil {
		return
	}
	if p == pathDirect {
		if err != nil {
			r.directFails.Add(1)
		}
		return
	}
	if err != nil {
		r.proxyFails.Add(1)
		r.breakerMu.Lock()
		r.proxyFailStreak++
		if r.proxyFailStreak >= proxyFailThreshold {
			r.proxyOpenUntil = time.Now().Add(proxyOpenWindow)
			r.proxyFailStreak = 0
		}
		r.breakerMu.Unlock()
		return
	}
	r.proxyOks.Add(1)
	r.breakerMu.Lock()
	r.proxyFailStreak = 0
	r.proxyOpenUntil = time.Time{}
	r.breakerMu.Unlock()
}

// noteFallback 统计并限流打印回退事件（同一 host 5 分钟内只打一条）。
func (r *hostRouter) noteFallback(host string, from, to upstreamPath, cause error) {
	if r == nil {
		return
	}
	if to == pathProxy {
		r.fbDirectToProxy.Add(1)
	} else {
		r.fbProxyToDirect.Add(1)
	}
	now := time.Now()
	r.fbLogMu.Lock()
	if r.fbLogSeen == nil || len(r.fbLogSeen) > 256 {
		r.fbLogSeen = map[string]time.Time{}
	}
	last, ok := r.fbLogSeen[host]
	emit := !ok || now.Sub(last) > 5*time.Minute
	if emit {
		r.fbLogSeen[host] = now
	}
	r.fbLogMu.Unlock()
	if emit {
		log.Printf("upstream fallback %s->%s for %s: %v", from, to, host, cause)
	}
}

func (r *hostRouter) count(direct bool) {
	if direct {
		r.cnHits.Add(1)
	} else {
		r.proxyHits.Add(1)
	}
}

func isAlwaysDirect(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
