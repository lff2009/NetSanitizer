// Package dnsstrip 是一个本地 DNS 转发器：转发查询的同时剥离 HTTPS/SVCB 记录里的 ech 参数。
// 目的是让客户端拿不到 ECHConfig，从而只能走明文 SNI 的普通 TLS 握手，MITM 才能看到真实域名。
package dnsstrip

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

const (
	typeA     = 1
	typeAAAA  = 28
	typeSVCB  = 64
	typeHTTPS = 65
	keyALPN   = 1 // SvcParamKey alpn
	typeCNAME = 5
	keyECH    = 5 // SvcParamKey ech
	// staticHostTTL 是 hosts 列表应答的 TTL：短一点，改完地址客户端能尽快换过来。
	staticHostTTL = 60
)

var errMalformed = errors.New("malformed dns message")

// Metrics 供状态接口展示。
type Metrics struct {
	Queries         atomic.Uint64
	Stripped        atomic.Uint64 // ech + h3 alpn 合并计数（兼容旧字段）
	AltSvcStripped  atomic.Uint64
	DoHBlocked      atomic.Uint64
	DomainBlocked   atomic.Uint64
	CanaryUnblocked atomic.Uint64
	CacheHits       atomic.Uint64
	CacheMisses     atomic.Uint64
	CacheCoalesced  atomic.Uint64
	CacheEnabled    atomic.Bool
	CacheEntries    atomic.Int64
	SecurityBlocked atomic.Uint64
	RaceQueries     atomic.Uint64
	// StaticHits 是命中设置页 hosts 列表、由本地直接应答的次数。
	StaticHits atomic.Uint64
}

// Server 是极简 DNS 转发器（UDP + TCP），只做一件额外的事：剥掉 ech。
type Server struct {
	upstreams []string
	log       *log.Logger
	m         *Metrics
	echInfo   *ECHInfo
	probeMu   sync.Mutex
	probing   map[string]chan struct{}
	// DoH 端点封锁：命中这些主机名时直接返回 NXDOMAIN，迫使客户端回落到系统 DNS。
	dohBlock atomic.Bool
	dohHosts map[string]bool
	dohSuf   []string

	cnameInfo *CNAMEInfo

	// DNS 前置阻断：由主程序注入纯域名规则查询函数；为空时完全关闭。
	domainBlock func(string) (string, bool)
	// onBlock 把 DNS 层命中回报给 netsanitizerd 的最近拦截表；为空时不记录。
	onBlock func(host, rule, client string)
	// 安全观察钩子：query 在发往上游前调用，answer 在拿到缓存/上游应答后调用。
	// 返回 blocked=true 时 DNS 层返回 NXDOMAIN；回调本身不依赖 dnssecurity 包。
	securityQuery  func(name string, qtype uint16, client string) (rule string, blocked bool)
	securityAnswer func(name string, qtype uint16, client string, rcode int, ips []string) (rule string, blocked bool)
	// canary 客户端命中域名规则时不返回 NXDOMAIN，而是继续解析并回传
	// onCanary；HTTP 层据 host 记录“本应阻断”并真正拦截，形成 DNS→URL 对拍。
	canary   map[string]bool
	onCanary func(host, rule, client string)

	// DNS-BLOCK 日志限流：同一 host 每 30 秒最多一行，避免 dig.bdurl.net
	// 这类高频轮询把 /var/log/netsanitizer.log 刷爆。
	blockLogMu sync.Mutex
	blockLog   map[string]*domainBlockLog

	cacheOn atomic.Bool
	cache   *dnsCache
	// IPv6 DNS：baseUpstreams 是配置里的 IPv4/普通上游，v6Upstreams 是 IPv6 专用上游；
	// upstreams 为两者合并结果，供查询时遍历。
	baseUpstreams []string
	v6Upstreams   []string
	ipv6On        atomic.Bool
	cacheIPv6     atomic.Bool
	// same-qname 合并：缓存 miss 时只让一个请求问上游，其余等它的原始应答。
	// 结果不共享 strip/ECH 处理，等待方各自按自己的报文 ID 后处理。
	flightMu sync.Mutex
	flights  map[string]*dnsFlight
	parallel atomic.Bool
	// raceHosts 是「并发校验」名单（精确/后缀匹配）。命中名单的域名同时问
	// 所有上游，按票数与校验规则取答案，避免首答就被污染答案抢走。
	raceHosts    []string
	raceWindow   time.Duration
	raceValidate atomic.Bool
	// dohURLs 是「可信校验通道」：加密 DNS 不会被链路上投毒，作为终裁票。
	// 实测 domestic 明文上游对 github 系域名常两家同时投毒，光靠票数不够。
	dohURLs  []string
	dohOnce  sync.Once
	dohCli   *http.Client
	dohFailN atomic.Int64
	// stripH3 为 true 时沿用旧行为：连 h3 ALPN 一起剥，强制客户端回 TCP。
	// H3 MITM 模式下由主程序设为 false，只剥 ECH，保留 h3 让浏览器走被接管的 QUIC。
	stripH3 atomic.Bool

	// 把 dnsmasq 的 EDNS MAC 还原成 LAN 主机，仅用于日志/最近拦截展示。
	clients *clientResolver

	// staticHosts 是设置页里手工维护的 hosts 表：域名 → 固定地址，命中即本地
	// 应答、不查上游也不写缓存（配置即真理）。staticOrder 按长度倒序，保证最长
	// 后缀先匹配，避免 example.com 吃掉 api.sub.example.com 的更精确条目。
	staticMu    sync.RWMutex
	staticHosts map[string][]net.IP
	staticOrder []string
}

type domainBlockLog struct {
	last  time.Time
	count uint64
}

type dnsFlight struct {
	done chan struct{}
	msg  []byte
	err  error
}

type cnameEntry struct {
	aliases []string
	exp     time.Time
	written time.Time
}

// CNAMEInfo 记录查询域名到最终主机的 CNAME 链别名（保留 1 小时）。
// MITM 在收到请求时用别名再跑一遍规则，处理「主域名干净、CNAME 指向广告域」。
//
// 多进程下 DNS 只由 0 号实例监听，1..N 号实例看不到 DNS 应答。这里把观察结果
// 追加到 /tmp/netsanitizer-cname.tsv，各实例每秒增量读一次尾部，保证别名匹配对全部
// 实例生效；没有共享文件的单进程模式退化为纯内存缓存。
type CNAMEInfo struct {
	mu       sync.RWMutex
	m        map[string]cnameEntry
	path     string
	offset   int64
	lastSync time.Time
	out      chan string
	// stop 关闭时让当前 writer 退出。没有它，SetSharedPath 换路径会留下一个
	// 永不退出的 goroutine 和一份永不关闭的文件句柄（窗口句柄/临时目录删不掉）。
	stop chan struct{}
	wg   sync.WaitGroup
}

func newCNAMEInfo() *CNAMEInfo { return &CNAMEInfo{m: map[string]cnameEntry{}} }

// SetSharedPath 启用跨进程共享；path 为空时只保留进程内缓存。
func (c *CNAMEInfo) SetSharedPath(path string) {
	if path == "" {
		return
	}
	c.mu.Lock()
	if c.path == path {
		c.mu.Unlock()
		return
	}
	if c.stop != nil {
		// 先让旧 writer 收尾退出，再启新的：同一个 CNAMEInfo 只允许一个 writer。
		close(c.stop)
		c.stop = nil
	}
	// writer 不读 c 的字段，持锁等待不会死锁；等它真正 Close 文件后再换路径。
	c.wg.Wait()
	out := make(chan string, 1024)
	stop := make(chan struct{})
	c.path = path
	c.offset = 0
	c.out = out
	c.stop = stop
	c.wg.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.wg.Done()
		c.writer(path, out, stop)
	}()
}

// Close 停止 writer 并等它关掉文件句柄；服务退出时调用，避免句柄泄漏。
func (c *CNAMEInfo) Close() {
	c.mu.Lock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
	c.path = ""
	c.out = nil
	c.mu.Unlock()
	c.wg.Wait()
}

// writer 把观察到的别名批量追加到共享文件。每行一次 write 太频繁，
// 用 bufio 每 500ms 刷一次；队列满时丢弃，避免 DNS 热路径被磁盘拖住。
// path/out/stop 由调用方传入：不读 c 的字段，避免重启 writer 时的数据竞争。
func (c *CNAMEInfo) writer(path string, out <-chan string, stop <-chan struct{}) {
	if path == "" || out == nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 4096)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			_ = w.Flush()
			return
		case line, ok := <-out:
			// channel 被关闭时 <-out 恒返回零值，不判 ok 会空转成死循环。
			if !ok {
				_ = w.Flush()
				return
			}
			_, _ = w.WriteString(line)
		case <-tick.C:
			_ = w.Flush()
		}
	}
}

func (c *CNAMEInfo) observe(name string, aliases []string) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(aliases) == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	old, had := c.m[name]
	if len(c.m) > 16384 {
		for k, v := range c.m {
			if v.exp.Before(now) {
				delete(c.m, k)
			}
		}
	}
	// 同一 host 的 CNAME 链很稳定：内容没变时 10 分钟内不重复写共享文件。
	same := had && equalAliases(old.aliases, aliases)
	written := old.written
	if same && now.Sub(written) < 10*time.Minute {
		c.m[name] = cnameEntry{aliases: old.aliases, exp: now.Add(time.Hour), written: written}
		c.mu.Unlock()
		return
	}
	c.m[name] = cnameEntry{aliases: aliases, exp: now.Add(time.Hour), written: now}
	path := c.path
	out := c.out
	c.mu.Unlock()
	if path != "" && out != nil {
		line := strconv.FormatInt(now.Add(time.Hour).Unix(), 10) + "\t" + name + "\t" + strings.Join(aliases, ",") + "\n"
		select {
		case out <- line:
		default:
		}
	}
}

func equalAliases(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// refresh 从共享文件增量读取其它实例追加的观察结果；最多每秒一次。
// size < offset 说明文件被重写/轮转，从头重新解析并合并。
func (c *CNAMEInfo) refresh() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return
	}
	now := time.Now()
	if !c.lastSync.IsZero() && now.Sub(c.lastSync) < time.Second {
		return
	}
	c.lastSync = now
	st, err := os.Stat(c.path)
	if err != nil {
		return
	}
	if st.Size() < c.offset {
		c.offset = 0
	}
	if st.Size() == c.offset {
		return
	}
	f, err := os.Open(c.path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(c.offset, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return
	}
	consumed := 0
	for {
		i := bytes.IndexByte(data[consumed:], '\n')
		if i < 0 {
			break
		}
		line := string(data[consumed : consumed+i])
		consumed += i + 1
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 {
			continue
		}
		expUnix, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(fields[1], "."))
		exp := time.Unix(expUnix, 0)
		if host == "" || !exp.After(now) {
			continue
		}
		aliases := strings.Split(fields[2], ",")
		keep := aliases[:0]
		for _, a := range aliases {
			if a = strings.ToLower(strings.TrimSuffix(a, ".")); a != "" {
				keep = append(keep, a)
			}
		}
		if len(keep) == 0 {
			continue
		}
		// 同一域名可能被多个实例以不同链长写入；过期时间相同时保留更完整的别名链，
		// 否则先到的短链会挡住后到的 CDN 多级 CNAME。
		if old, ok := c.m[host]; !ok || exp.After(old.exp) || (exp.Equal(old.exp) && len(keep) > len(old.aliases)) {
			c.m[host] = cnameEntry{aliases: append([]string(nil), keep...), exp: exp}
		}
	}
	c.offset += int64(consumed)
	if len(c.m) > 16384 {
		for k, v := range c.m {
			if v.exp.Before(now) {
				delete(c.m, k)
			}
		}
	}
}

// LookupAliases 返回该 host 的 CNAME 链（不含自身），可能为空。
func (c *CNAMEInfo) LookupAliases(host string) []string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	c.refresh()
	c.mu.RLock()
	v, ok := c.m[host]
	c.mu.RUnlock()
	if !ok || v.exp.Before(time.Now()) {
		return nil
	}
	return append([]string(nil), v.aliases...)
}

// ECHInfo 记录「某个域名在上游的 HTTPS/SVCB 记录里是否真的带 ech」。
// MITM 用它区分真实 ECH 与浏览器 GREASE：发布过 ech 的域名按真 ECH 直通，
// 从未发布过 ech 的域名即使 ClientHello 带 ECH 扩展也只能是 GREASE。
type ECHInfo struct {
	mu sync.RWMutex
	m  map[string]echEntry
}

type echEntry struct {
	had bool
	exp time.Time
}

func newECHInfo() *ECHInfo { return &ECHInfo{m: map[string]echEntry{}} }

// Observe 记录一次 DNS 观察结果，保留 1 小时（覆盖常见 ECHConfig TTL）。
func (e *ECHInfo) Observe(name string, had bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.m) > 8192 {
		now := time.Now()
		for k, v := range e.m {
			if v.exp.Before(now) {
				delete(e.m, k)
			}
		}
	}
	e.m[name] = echEntry{had: had, exp: time.Now().Add(time.Hour)}
}

// Lookup 返回该域名是否发布过 ech 以及是否有观察记录。
func (e *ECHInfo) Lookup(host string) (had, known bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	e.mu.RLock()
	v, ok := e.m[host]
	e.mu.RUnlock()
	if !ok || v.exp.Before(time.Now()) {
		return false, false
	}
	return v.had, true
}

// New 构造转发器；upstream 为空时按系统 resolv 自动推断。
func New(upstream string, logger *log.Logger, m *Metrics) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "[netsanitizer-dns] ", log.LstdFlags)
	}
	if m == nil {
		m = &Metrics{}
	}
	ups := parseUpstreams(upstream)
	if len(ups) == 0 {
		ups = autoUpstreams()
	}
	srv := &Server{upstreams: ups, baseUpstreams: append([]string{}, ups...), log: logger, m: m, echInfo: newECHInfo(), probing: map[string]chan struct{}{}, dohHosts: map[string]bool{}, cnameInfo: newCNAMEInfo(), cache: newDNSCache(2048, time.Hour), blockLog: map[string]*domainBlockLog{}, clients: newClientResolver(), canary: map[string]bool{}, flights: map[string]*dnsFlight{}, staticHosts: map[string][]net.IP{}}
	srv.cacheOn.Store(true)
	srv.cacheIPv6.Store(true)
	srv.parallel.Store(true)
	srv.stripH3.Store(true)
	srv.SetDoHBlock(true, DefaultDoHHosts())
	return srv
}

// SetStripH3ALPN 控制是否在剥 ECH 时一并删除 h3 ALPN。
// quic_mode=mitm 下传 false：保留 h3，让客户端进入 NetSanitizer 的 H3 监听；
// block/sniff/passthrough 下传 true：强制回 TCP，避免 QUIC 绕过。
func (s *Server) SetStripH3ALPN(v bool) { s.stripH3.Store(v) }

// logDomainBlock 按 host+client 限流写 DNS-BLOCK；repeats 是该窗口内被抑制的次数。
// client 参与限流键，避免同一域名被多台主机查询时只显示第一台。
func (s *Server) logDomainBlock(host, rule, client string) {
	now := time.Now()
	key := host + "\x00" + client
	s.blockLogMu.Lock()
	if s.blockLog == nil {
		s.blockLog = map[string]*domainBlockLog{}
	}
	e := s.blockLog[key]
	var repeats uint64
	if e == nil {
		e = &domainBlockLog{last: now}
		s.blockLog[key] = e
		if len(s.blockLog) > 4096 {
			for k, v := range s.blockLog {
				if now.Sub(v.last) > 5*time.Minute {
					delete(s.blockLog, k)
				}
			}
		}
	} else {
		repeats = e.count
		e.count++
		if now.Sub(e.last) < 30*time.Second {
			s.blockLogMu.Unlock()
			return
		}
		e.count = 0
		e.last = now
	}
	s.blockLogMu.Unlock()
	if client == "" {
		client = "-"
	}
	if repeats > 0 {
		s.log.Printf("DNS-BLOCK host=%s rule=%s client=%s layer=dns repeats=%d", host, rule, client, repeats)
		return
	}
	s.log.Printf("DNS-BLOCK host=%s rule=%s client=%s layer=dns", host, rule, client)
}

// SetCache 配置 DNS 正向缓存；entries<=0 或 ttl<=0 时关闭。
func (s *Server) SetCache(enabled bool, entries int, ttl time.Duration) {
	s.SetCacheWithMinTTL(enabled, entries, ttl, 0)
}

// SetCacheWithMinTTL 额外设置条目 TTL 下限（避免长尾短 TTL 域名把命中率拖低）。
func (s *Server) SetCacheWithMinTTL(enabled bool, entries int, ttl, minTTL time.Duration) {
	s.cacheOn.Store(enabled && entries > 0 && ttl > 0)
	s.cache.reset(entries, ttl)
	s.cache.SetMinTTL(minTTL)
	s.m.CacheEnabled.Store(s.cacheOn.Load())
	s.m.CacheEntries.Store(int64(s.cache.len()))
	if s.log != nil {
		s.log.Printf("dns cache: enabled=%v entries=%d ttl=%s", s.cacheOn.Load(), entries, ttl)
	}
}

// CacheEnabled 返回缓存是否启用。
func (s *Server) CacheEnabled() bool { return s.cacheOn.Load() }

// CacheEntries 返回当前缓存条目数。
func (s *Server) CacheEntries() int { return s.cache.len() }

// HostMap 导出当前 DNS 缓存里的域名->IP 映射，供 DFI 做流标签对齐。
func (s *Server) HostMap(now time.Time) map[string][]string {
	if s == nil || s.cache == nil {
		return nil
	}
	return s.cache.hostMap(now)
}

// parseUpstreams 解析 UCI 里的上游列表：支持逗号、分号、空格和换行分隔；
// 地址可写成 ip、ip:port、ip#port 或 [ipv6]:port。
// 口径与 netsanitizerd 自身出站解析共用 config.ParseDNSUpstreams，避免两处漂移。
func parseUpstreams(raw string) []string {
	return config.ParseDNSUpstreams(raw)
}

// SetParallel 控制是否同时向所有上游发起查询；关闭时按顺序逐个回退。
func (s *Server) SetParallel(enabled bool) {
	s.parallel.Store(enabled)
	if s.log != nil {
		s.log.Printf("dns upstream: parallel=%v servers=%v", enabled, s.upstreams)
	}
}

// SetRace 配置「指定域名并发校验」名单。
// hosts 支持逗号/分号/空格/换行分隔；条目按后缀匹配（github.com 也命中
// api.github.com），可写 *.github.com 或 .github.com。validate=true 时要求
// 两票一致或应答不含私有/保留/被证伪地址才采用，用来挡 DNS 污染。
func (s *Server) SetRace(hosts string, validate bool, windowMS int, doh string) {
	s.raceHosts = parseRaceHosts(hosts)
	s.raceValidate.Store(validate)
	if windowMS <= 0 || windowMS > 5000 {
		windowMS = dnsRaceWindowMS
	}
	s.raceWindow = time.Duration(windowMS) * time.Millisecond
	s.dohURLs = parseDoHURLs(doh)
	if s.log != nil {
		s.log.Printf("dns race: hosts=%v validate=%v window=%v doh=%v", s.raceHosts, validate, s.raceWindow, s.dohURLs)
	}
}

// parseDoHURLs 解析可信校验通道列表，只接受 https 地址。
func parseDoHURLs(raw string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	}) {
		u := strings.TrimSpace(f)
		if !strings.HasPrefix(strings.ToLower(u), "https://") {
			continue
		}
		out = append(out, u)
	}
	return out
}

// parseRaceHosts 归一化竞速名单：小写、去空白、去前导 *. / .，
// 去重后按长度倒序（最长后缀先匹配，避免 example.com 抢先吃掉
// api.sub.example.com 的更精确条目）。
func parseRaceHosts(raw string) []string {
	set := map[string]bool{}
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	}) {
		h := strings.ToLower(strings.TrimSpace(f))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimPrefix(h, ".")
		h = strings.TrimSuffix(h, ".")
		if h == "" || strings.ContainsAny(h, "/^|#") {
			continue
		}
		set[h] = true
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// raceMatch 判断域名是否在并发校验名单里（精确或后缀匹配）。
func (s *Server) raceMatch(name string) bool {
	if len(s.raceHosts) == 0 {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, h := range s.raceHosts {
		if name == h || strings.HasSuffix(name, "."+h) {
			return true
		}
	}
	return false
}

// SetStaticHosts 配置设置页里的 hosts 列表。
// raw 每行「域名 地址」（地址可多个，用空白/逗号/分号/等号分隔，也接受 # 注释行）；
// 域名按后缀匹配（填 github.com 同时覆盖 api.github.com、codeload.github.com），
// 最长后缀优先。命中后在 DNS 层直接应答，不查上游、不写缓存。
func (s *Server) SetStaticHosts(raw string) {
	hosts := map[string][]net.IP{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '='
		})
		if len(fields) < 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(fields[0]))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimPrefix(h, ".")
		h = strings.TrimSuffix(h, ".")
		if h == "" || strings.ContainsAny(h, "/^|#") {
			continue
		}
		var ips []net.IP
		for _, f := range fields[1:] {
			if ip := net.ParseIP(strings.TrimSpace(f)); ip != nil {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			continue
		}
		hosts[h] = append(hosts[h], ips...)
	}
	order := make([]string, 0, len(hosts))
	for h := range hosts {
		order = append(order, h)
	}
	sort.Slice(order, func(i, j int) bool { return len(order[i]) > len(order[j]) })
	s.staticMu.Lock()
	s.staticHosts = hosts
	s.staticOrder = order
	s.staticMu.Unlock()
	if s.log != nil {
		s.log.Printf("dns static hosts: %d entries", len(hosts))
	}
}

// staticLookup 返回该域名在 hosts 表里指定的地址；第二个返回值表示是否命中。
//
// 返回的是表内的 slice 本身（DNS 热路径上每次拷贝会多一次分配）。调用方只读：
// SetStaticHosts 是整体替换 map，不会原地改写已发出的 slice。
func (s *Server) staticLookup(name string) ([]net.IP, bool) {
	s.staticMu.RLock()
	defer s.staticMu.RUnlock()
	if len(s.staticOrder) == 0 {
		return nil, false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, h := range s.staticOrder {
		if name == h || strings.HasSuffix(name, "."+h) {
			return s.staticHosts[h], true
		}
	}
	return nil, false
}

// hostAnswer 用 hosts 表里的地址直接构造 A/AAAA 应答（NOERROR + 指定 RR）；
// 该类型没有对应地址时返回不含答案的空应答，绝不放行到上游。
func hostAnswer(req []byte, ips []net.IP, qtype uint16, ttl uint32) []byte {
	if len(req) < 12 || binary.BigEndian.Uint16(req[4:6]) == 0 {
		return nil
	}
	qend, err := skipName(req, 12)
	if err != nil || qend+4 > len(req) {
		return nil
	}
	qend += 4
	var rrs []byte
	n := 0
	for _, ip := range ips {
		var rd []byte
		switch qtype {
		case typeA:
			if v4 := ip.To4(); v4 != nil {
				rd = v4
			}
		case typeAAAA:
			if ip.To4() == nil {
				rd = ip.To16()
			}
		}
		if rd == nil {
			continue
		}
		rr := make([]byte, 12)
		rr[0], rr[1] = 0xC0, 0x0C // 名字指向问题段的域名
		binary.BigEndian.PutUint16(rr[2:4], qtype)
		binary.BigEndian.PutUint16(rr[4:6], 1) // IN
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], uint16(len(rd)))
		rrs = append(rrs, rr...)
		rrs = append(rrs, rd...)
		n++
	}
	out := make([]byte, 12, 12+(qend-12)+len(rrs))
	copy(out[:2], req[:2])
	// QR=1（应答）+ AA=1（权威：这个地址就是配置里的最终答案，别再去问别人）
	// + RD=1。AA 置位后客户端会按 TTL 缓存而不再向其它服务器重试。
	out[2] = 0x85
	out[3] = 0x80 // RA=1, RCODE=NOERROR
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(n))
	out = append(out, req[12:qend]...)
	out = append(out, rrs...)
	return out
}

// SetIPv6 开启/关闭 IPv6 DNS。
// enabled=true 时把 servers 里的 IPv6 地址追加到上游；servers 为空则自动从
// resolv.conf 里挑选 IPv6 nameserver。关闭时只移除 IPv6 上游，AAAA 仍可由
// IPv4 上游正常解析。
func (s *Server) SetIPv6(enabled bool, servers string) {
	s.ipv6On.Store(enabled)
	var v6 []string
	if enabled {
		for _, up := range parseUpstreams(servers) {
			if host, _, err := net.SplitHostPort(up); err == nil && strings.Contains(host, ":") {
				v6 = append(v6, up)
			}
		}
		if len(v6) == 0 {
			v6 = autoV6Upstreams()
		}
	}
	s.v6Upstreams = v6
	ups := make([]string, 0, len(s.baseUpstreams)+len(v6))
	ups = append(ups, s.baseUpstreams...)
	ups = append(ups, v6...)
	s.upstreams = ups
	if s.log != nil {
		s.log.Printf("dns ipv6: enabled=%v v6_upstreams=%v", enabled, v6)
	}
}

// SetCacheIPv6 控制是否缓存 AAAA 应答；关闭后 AAAA 每次回源，仍可正常解析。
func (s *Server) SetCacheIPv6(enabled bool) { s.cacheIPv6.Store(enabled) }

// cacheAllows 判断该查询类型是否允许进缓存。typeAAAA=28。
func (s *Server) cacheAllows(qtype uint16) bool {
	return qtype != 28 || s.cacheIPv6.Load()
}

// autoV6Upstreams 从系统 resolv.conf 里挑选可用的 IPv6 nameserver；
// 跳过 ::1 与 fe80 链路本地地址（未指定接口时不可达）。
func autoV6Upstreams() []string {
	var out []string
	for _, f := range []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/etc/resolv.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		out = out[:0]
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "nameserver") {
				continue
			}
			ip := strings.TrimSpace(strings.TrimPrefix(line, "nameserver"))
			if ip == "" || ip == "::1" || strings.HasPrefix(ip, "fe80") {
				continue
			}
			if strings.Contains(ip, ":") {
				out = append(out, net.JoinHostPort(ip, "53"))
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return out
}

func autoUpstreams() []string {
	var v4, v6 []string
	for _, f := range []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/etc/resolv.conf"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "nameserver") {
				continue
			}
			ip := strings.TrimSpace(strings.TrimPrefix(line, "nameserver"))
			if ip == "" || ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "fe80") {
				continue
			}
			if strings.Contains(ip, ":") {
				v6 = append(v6, net.JoinHostPort(ip, "53"))
			} else {
				v4 = append(v4, net.JoinHostPort(ip, "53"))
			}
		}
		if len(v4)+len(v6) > 0 {
			// IPv4 优先，避免 IPv6 不可达时每条查询都先等超时
			return append(v4, v6...)
		}
	}
	return []string{"223.5.5.5:53", "119.29.29.29:53"}
}

// ListenAndServe 同时监听 UDP 与 TCP；任一失败即返回。
func (s *Server) ListenAndServe(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return err
	}
	s.log.Printf("dns strip listening on %s, upstream=%v", addr, s.upstreams)
	go s.serveTCP(ln)
	s.serveUDP(pc)
	return nil
}

func (s *Server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		go func() {
			resp, err := s.handle(req, clientOnly(addr.String()))
			if err != nil || resp == nil {
				return
			}
			_, _ = pc.WriteTo(resp, addr)
		}()
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			for {
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				size := int(binary.BigEndian.Uint16(l[:]))
				if size <= 0 || size > 8192 {
					return
				}
				msg := make([]byte, size)
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp, err := s.handle(msg, clientOnly(c.RemoteAddr().String()))
				if err != nil || resp == nil {
					return
				}
				var out [2]byte
				binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
				if _, err := c.Write(append(out[:], resp...)); err != nil {
					return
				}
			}
		}()
	}
}

func clientOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func (s *Server) handle(req []byte, client string) ([]byte, error) {
	s.m.Queries.Add(1)
	// dnsmasq 会通过 EDNS 65001 带上请求方 MAC；先还原主机，再把该 option
	// 从请求里删掉，后续缓存键和上游查询都使用干净报文。
	req, client = s.prepareRequest(req, client)
	canary := s.isCanary(client)
	name, qtype, ok := question(req)
	// 该域名若有被上游拨号证伪的 IP，后续要绕开含这些 IP 的缓存与首答。
	var badIP map[string]bool
	if ok && (qtype == typeA || qtype == typeAAAA) {
		badIP = badIPs(name)
	}
	// DoH 端点直接 NXDOMAIN：浏览器/应用连不上 DoH 服务后会回落到系统 DNS，
	// 这样明文 DNS 才能被本服务剥 ech/alpn。必须在上游查询之前拦，避免无谓流量。
	if ok && s.isDoH(name) {
		s.m.DoHBlocked.Add(1)
		clientLog := client
		if clientLog == "" {
			clientLog = "-"
		}
		s.log.Printf("DNS-BLOCK host=%s rule=doh client=%s layer=dns", name, clientLog)
		if s.onBlock != nil {
			s.onBlock(name, "doh", client)
		}
		return nxdomain(req), nil
	}
	// DNS 安全观察必须在域名规则之前：否则被广告规则命中的随机子域
	// 根本不会进入安全统计，隧道/DGA 证据会缺一块。
	if ok && s.securityQuery != nil {
		if rule, blocked := s.securityQuery(name, qtype, client); blocked {
			s.m.SecurityBlocked.Add(1)
			if rule == "" {
				rule = "dns-security"
			}
			s.log.Printf("DNS-SEC host=%s rule=%s client=%s layer=dns", name, rule, client)
			if s.onBlock != nil {
				s.onBlock(name, rule, client)
			}
			if !canary {
				return nxdomain(req), nil
			}
		}
	}
	// 纯域名规则在 DNS 层直接 NXDOMAIN：客户端不会发起 TLS，省掉整条 MITM 链路。
	// 只对 block 表生效；带路径/资源类型/例外条件的规则不会进入这里。
	if ok && s.domainBlock != nil {
		if rule, blocked := s.domainBlock(name); blocked {
			s.m.DomainBlocked.Add(1)
			if rule == "" {
				rule = "-"
			}
			s.logDomainBlock(name, rule, client)
			if s.onBlock != nil {
				s.onBlock(name, rule, client)
			}
			if canary {
				// 测试客户端继续拿到真实解析，HTTP 层随后按 canaryHosts 真正阻断。
				// 这条响应不写普通缓存，避免其他客户端从缓存拿到真实 IP 绕过阻断。
				s.m.CanaryUnblocked.Add(1)
				if s.onCanary != nil {
					s.onCanary(name, rule, client)
				}
			} else {
				return nxdomain(req), nil
			}
		}
	}
	// 设置页 hosts 列表：钉住指定域名（如 github.com → 指定可达服务器）。
	// 放在安全观察与广告域名拦截之后，避免用 hosts 绕开已经生效的拦截；
	// 命中就直接本地应答，既不问上游也不写缓存。
	if ok && (qtype == typeA || qtype == typeAAAA) {
		if ips, hit := s.staticLookup(name); hit {
			if out := hostAnswer(req, ips, qtype, staticHostTTL); out != nil {
				s.m.StaticHits.Add(1)
				return out, nil
			}
		}
	}
	var key string
	if ok && s.cacheOn.Load() && !canary && s.cacheAllows(qtype) {
		key = cacheKey(req)
		if key != "" {
			if out := s.cache.get(key, binary.BigEndian.Uint16(req[:2]), time.Now()); out != nil && msgHasBadIP(out, badIP) {
				// 缓存里躺着被拨号证伪的 IP：当作 miss 重新问上游，
				// 否则一个坏答案会把域名冻在 1 小时缓存里。
				s.log.Printf("DNS-BADIP host=%s action=bypass-cache", name)
			} else if out != nil {
				s.m.CacheHits.Add(1)
				s.m.CacheEntries.Store(int64(s.cache.len()))
				if ok && s.securityAnswer != nil {
					if rule, blocked := s.securityAnswer(name, qtype, client, rcodeOf(out), answerIPs(out)); blocked {
						s.m.SecurityBlocked.Add(1)
						if rule == "" {
							rule = "dns-security"
						}
						s.log.Printf("DNS-SEC host=%s rule=%s client=%s layer=dns", name, rule, client)
						if s.onBlock != nil {
							s.onBlock(name, rule, client)
						}
						if !canary {
							return nxdomain(req), nil
						}
					}
				}
				return out, nil
			}
			s.m.CacheMisses.Add(1)
		}
	}
	// 「并发校验」名单：这些域名不走首答制，改为全员并发 + 票数/地址合法性判定，
	// 专门挡 DNS 污染（污染答案通常最快返回）。
	var resp []byte
	var shared bool
	var err error
	if ok && s.raceMatch(name) {
		s.m.RaceQueries.Add(1)
		resp, err = s.exchangeRace(name, req, badIP)
	} else {
		resp, shared, err = s.exchangeCoalesced(key, req, badIP)
	}
	if err != nil {
		return nil, err
	}
	if ok && s.securityAnswer != nil {
		if rule, blocked := s.securityAnswer(name, qtype, client, rcodeOf(resp), answerIPs(resp)); blocked {
			s.m.SecurityBlocked.Add(1)
			if rule == "" {
				rule = "dns-security"
			}
			s.log.Printf("DNS-SEC host=%s rule=%s client=%s layer=dns", name, rule, client)
			if s.onBlock != nil {
				s.onBlock(name, rule, client)
			}
			if !canary {
				return nxdomain(req), nil
			}
		}
	}
	// 只有 HTTPS/SVCB 查询才能反映「该域名是否发布过 ech」，A/AAAA 不参与记录。
	if ok {
		s.cnameInfo.observe(name, cnameChain(name, resp))
		if qtype == typeHTTPS || qtype == typeSVCB {
			s.echInfo.Observe(name, responseHasECH(resp))
		}
	}
	if out, changed, alt := StripSvcParamsOpt(resp, s.stripH3.Load()); changed {
		s.m.Stripped.Add(1)
		if alt {
			s.m.AltSvcStripped.Add(1)
		}
		resp = out
	}
	if key != "" && s.cacheOn.Load() && !canary && !shared && s.cacheAllows(qtype) && !msgHasBadIP(resp, badIP) {
		if ttl, cacheable := cacheTTL(resp); cacheable {
			s.cache.put(key, resp, ttl, time.Now())
			// 写入后立即刷新条目数；否则首次命中前概览一直显示 0。
			s.m.CacheEntries.Store(int64(s.cache.len()))
		}
	}
	return resp, nil
}

// SetDomainBlock 注入 DNS 前置阻断函数；fn 为 nil 时关闭。
func (s *Server) SetDomainBlock(fn func(string) (string, bool)) { s.domainBlock = fn }

// SetBlockHook 注入 DNS 命中回调，用于在概览“最近拦截”里显示 DNS 来源。
func (s *Server) SetBlockHook(fn func(host, rule, client string)) { s.onBlock = fn }

// SetSecurityHooks 注入 DNS 安全观察函数；两个函数都可为 nil。
func (s *Server) SetSecurityHooks(
	query func(name string, qtype uint16, client string) (string, bool),
	answer func(name string, qtype uint16, client string, rcode int, ips []string) (string, bool),
) {
	s.securityQuery = query
	s.securityAnswer = answer
}

// SetCanary 注入 DNS canary 客户端和回调。canary 只对列表里的客户端生效；
// 命中域名规则时继续解析，HTTP 层再用 onCanary 的 host 记录做一次真实拦截。
func (s *Server) SetCanary(clients []string, fn func(host, rule, client string)) {
	if s.canary == nil {
		s.canary = map[string]bool{}
	}
	for _, c := range clients {
		if c = strings.TrimSpace(c); c != "" {
			s.canary[strings.ToLower(c)] = true
		}
	}
	s.onCanary = fn
}

func (s *Server) isCanary(client string) bool {
	if len(s.canary) == 0 || client == "" {
		return false
	}
	return s.canary[strings.ToLower(client)]
}

// LookupECH 供 MITM 判断 ECH 真假：已知发布过 ech 的域名返回 had=true；
// 已知没有 ech 的域名返回 had=false（此时 ClientHello 里的 ECH 只能是 GREASE）。
// 没有观察记录时主动向真正的上游查一次 HTTPS 记录（绕过 dnsmasq 缓存），
// 同一域名并发只探一次。
func (s *Server) LookupECH(host string) (had, known bool) {
	if had, known := s.echInfo.Lookup(host); known {
		return had, true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return false, false
	}

	s.probeMu.Lock()
	if ch, ok := s.probing[host]; ok {
		s.probeMu.Unlock()
		<-ch
		return s.echInfo.Lookup(host)
	}
	ch := make(chan struct{})
	s.probing[host] = ch
	s.probeMu.Unlock()

	had, ok := s.probeHTTPS(host)
	if !ok {
		// 探测失败（上游不可达等）：保持未知，让 MITM 继续按真 ECH 直通，
		// 不能因为探测失败就把一条可能真实的 ECH 连接当成 GREASE 解密。
		s.probeMu.Lock()
		delete(s.probing, host)
		s.probeMu.Unlock()
		close(ch)
		return false, false
	}
	s.echInfo.Observe(host, had)

	s.probeMu.Lock()
	delete(s.probing, host)
	s.probeMu.Unlock()
	close(ch)
	return had, true
}

// SetCNAMESharedPath 让多进程共享 DNS 观察到的 CNAME 链。
func (s *Server) SetCNAMESharedPath(path string) { s.cnameInfo.SetSharedPath(path) }

// LookupAliases 供 MITM 查询 CNAME 链别名。
func (s *Server) LookupAliases(host string) []string { return s.cnameInfo.LookupAliases(host) }

// MarkECH 记录「该域名实际持有 ECHConfig」：MITM 解密带 ECH 的连接失败时回写，
// 之后同类连接按真实 ECH 直通，避免同一域名反复握手失败。
func (s *Server) MarkECH(host string) { s.echInfo.Observe(host, true) }

// MarkNoECH 记录「试解密成功，该域名没有真实 ech」。
func (s *Server) MarkNoECH(host string) { s.echInfo.Observe(host, false) }

// probeHTTPS 直接向配置的上游查询指定域名的 HTTPS 记录，判断是否带 ech。
// 第二个返回值表示探测是否得到有效结论。
func (s *Server) probeHTTPS(host string) (bool, bool) {
	req := buildQuery(host, typeHTTPS)
	resp, err := s.exchange(req, nil)
	if err != nil || len(resp) < 12 {
		return false, false
	}
	if resp[3]&0x0F != 0 {
		// NXDOMAIN / SERVFAIL 之类：没有可用的 HTTPS 记录，视为「未发布 ech」
		return false, true
	}
	return responseHasECH(resp), true
}

func buildQuery(host string, qtype uint16) []byte {
	msg := []byte{0xad, 0x6b, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	msg = append(msg, encodeName(host)...)
	msg = append(msg, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	// OPT：EDNS0 4096 字节，部分递归要求带 EDNS 才返回 HTTPS 记录
	msg = append(msg, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return msg
}

func encodeName(host string) []byte {
	var b []byte
	for _, p := range strings.Split(host, ".") {
		if p == "" {
			continue
		}
		if len(p) > 63 {
			return []byte{0}
		}
		b = append(b, byte(len(p)))
		b = append(b, p...)
	}
	return append(b, 0)
}

// question 解析请求里的首个问题（域名与类型），仅用于观察，不改变报文。
func question(msg []byte) (string, uint16, bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", 0, false
	}
	off := 12
	var labels []string
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		c := msg[off]
		if c == 0 {
			off++
			break
		}
		if c&0xC0 != 0 || off+1+int(c) > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off+1:off+1+int(c)]))
		off += 1 + int(c)
	}
	if off+4 > len(msg) {
		return "", 0, false
	}
	return strings.Join(labels, "."), binary.BigEndian.Uint16(msg[off : off+2]), true
}

// responseHasECH 检查响应中是否存在带 ech 参数的 HTTPS/SVCB 记录。
func responseHasECH(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	rcode := msg[3] & 0x0F
	if rcode != 0 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) +
		int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil {
			return false
		}
		off += 4
	}
	for i := 0; i < total; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil {
			return false
		}
		if off+10 > len(msg) {
			return false
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rstart := off + 10
		if rstart+rdlen > len(msg) {
			return false
		}
		if typ == typeSVCB || typ == typeHTTPS {
			if svcRDATAHasECH(msg[rstart : rstart+rdlen]) {
				return true
			}
		}
		off = rstart + rdlen
	}
	return false
}

func svcRDATAHasECH(rd []byte) bool {
	if len(rd) < 3 {
		return false
	}
	te, err := skipName(rd, 2)
	if err != nil {
		return false
	}
	for pos := te; pos+4 <= len(rd); {
		key := binary.BigEndian.Uint16(rd[pos : pos+2])
		l := int(binary.BigEndian.Uint16(rd[pos+2 : pos+4]))
		pos += 4
		if pos+l > len(rd) {
			return false
		}
		if key == keyECH {
			return true
		}
		pos += l
	}
	return false
}

// dnsHedgeStep 是并行探询的错峰间隔。并行模式下第一个上游立即查询，
// 之后每 30ms 追加一个；国内上游通常在 20ms 内返回，实际上只会发出
// 1~2 个查询，而不是每次 miss 都把 4 个上游全问一遍。
// 旧实现同时向 4 个上游广播，落败的三个连接在 conntrack 里留下
// [UNREPLIED]，看起来像"上游不通"，其实只是被提前收尾的正常现象。
const dnsHedgeStep = 30 * time.Millisecond

// exchangeBadWindow 是「该域名有坏 IP 记录」时额外等其它上游的窗口。
// 只对可疑域名生效，正常查询仍然按首答立刻返回。
const exchangeBadWindow = 1200 * time.Millisecond

func (s *Server) exchange(req []byte, bad map[string]bool) ([]byte, error) {
	if !s.parallel.Load() {
		return s.exchangeSequential(req, bad)
	}
	type result struct {
		up  string
		msg []byte
		err error
	}
	ch := make(chan result, len(s.upstreams))
	// stop 只在本函数返回时关闭：在此之前每个扇出 goroutine 恰好交付一个
	// 结果，因此下面的接收循环可以按上游个数计数。
	stop := make(chan struct{})
	defer close(stop)
	for i, up := range s.upstreams {
		go func(i int, up string) {
			if i > 0 {
				select {
				case <-time.After(time.Duration(i) * dnsHedgeStep):
				case <-stop:
					return
				}
			}
			b, err := udpQuery(up, req)
			select {
			case ch <- result{up: up, msg: b, err: err}:
			case <-stop:
			}
		}(i, up)
	}
	// 并行问所有上游，取最先返回的有效响应；SERVFAIL/REFUSED 不抢占结果。
	// 该域名有坏 IP 记录时，含坏 IP 的答案不抢占结果：继续等其它上游，
	// 只在窗口内都不给干净答案时才退回它。这是“首答制”对污染/失效答复的补丁。
	var badTimer <-chan time.Time
	if len(bad) > 0 {
		t := time.NewTimer(exchangeBadWindow)
		defer t.Stop()
		badTimer = t.C
	}
	var fallback []byte
	for i := 0; i < len(s.upstreams); i++ {
		var r result
		if badTimer != nil {
			select {
			case r = <-ch:
			case <-badTimer:
				badTimer = nil
				i--
				continue
			}
		} else {
			r = <-ch
		}
		if r.err != nil || len(r.msg) == 0 {
			continue
		}
		if !usableResponse(r.msg) {
			if fallback == nil {
				fallback = r.msg
			}
			continue
		}
		if len(r.msg) >= 3 && r.msg[2]&0x02 != 0 {
			if full, err := tcpQuery(r.up, req); err == nil {
				if !msgHasBadIP(full, bad) {
					return full, nil
				}
				r.msg = full
			}
		}
		if !msgHasBadIP(r.msg, bad) {
			return r.msg, nil
		}
		if fallback == nil {
			fallback = r.msg
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, errors.New("all upstreams failed")
}

// exchangeCoalesced 对同一 cacheKey 的并发 miss 做 singleflight。
// 返回 shared=true 表示本次是等待方，调用方不要再重复写缓存。
func (s *Server) exchangeCoalesced(key string, req []byte, bad map[string]bool) ([]byte, bool, error) {
	if key == "" {
		msg, err := s.exchange(req, bad)
		return msg, false, err
	}
	s.flightMu.Lock()
	if f, ok := s.flights[key]; ok {
		s.flightMu.Unlock()
		s.m.CacheCoalesced.Add(1)
		select {
		case <-f.done:
			if f.err != nil {
				return nil, true, f.err
			}
			msg := append([]byte(nil), f.msg...)
			if len(msg) >= 2 && len(req) >= 2 {
				binary.BigEndian.PutUint16(msg[:2], binary.BigEndian.Uint16(req[:2]))
			}
			return msg, true, nil
		case <-time.After(3 * time.Second):
			// 上游卡住时不让等待方跟着卡死；自己再发一次，最多多一条查询。
			msg, err := s.exchange(req, bad)
			return msg, false, err
		}
	}
	f := &dnsFlight{done: make(chan struct{})}
	s.flights[key] = f
	s.flightMu.Unlock()

	msg, err := s.exchange(req, bad)
	s.flightMu.Lock()
	f.msg, f.err = msg, err
	delete(s.flights, key)
	close(f.done)
	s.flightMu.Unlock()
	return msg, false, err
}

// usableResponse 判断上游应答是否值得直接返回：0=正常，3=NXDOMAIN；SERVFAIL/REFUSED 继续等其他上游。
func usableResponse(msg []byte) bool {
	if len(msg) < 12 {
		return false
	}
	rcode := msg[3] & 0x0F
	return rcode == 0 || rcode == 3
}

// dnsRaceWindowMS 是竞速名单的默认等票窗口：足够让同一地域的第二个上游
// 给出应答做交叉验证，又不会让查询明显变慢。
const dnsRaceWindowMS = 900

// exchangeRace 用于「并发校验」名单里的域名：同时问所有上游，
// 用票数 + 地址合法性判定，而不是谁先答就信谁——污染答案往往就是最快的那个。
// 规则：
//  1. 两票一致（同一组地址）立即采用，不必等满窗口；
//  2. 否则等满窗口，取合法票里票数最多的；同票取更快的；
//  3. 只有一票合法时也采用（单上游站点不至于被拖死）；
//  4. 含私有/保留/回环/被拨号证伪地址的应答直接判废票。
func (s *Server) exchangeRace(name string, req []byte, bad map[string]bool) ([]byte, error) {
	if len(s.upstreams) <= 1 {
		return s.exchange(req, bad)
	}
	type vote struct {
		up  string
		msg []byte
		key string
		ms  int64
	}
	ch := make(chan vote, len(s.upstreams))
	stop := make(chan struct{})
	defer close(stop)
	for _, up := range s.upstreams {
		go func(up string) {
			t0 := time.Now()
			b, err := udpQuery(up, req)
			if err == nil && len(b) >= 3 && b[2]&0x02 != 0 {
				// 截断应答：走 TCP 拿全量，否则分片 IP 不全会让校验误判。
				if full, err2 := tcpQuery(up, req); err2 == nil {
					b = full
				}
			}
			if err != nil || len(b) == 0 {
				select {
				case ch <- vote{up: up, ms: -1}:
				case <-stop:
				}
				return
			}
			select {
			case ch <- vote{up: up, msg: b, key: raceAnswerKey(b), ms: time.Since(t0).Milliseconds()}:
			case <-stop:
			}
		}(up)
	}
	validate := s.raceValidate.Load()
	urls := s.dohURLs
	var tch chan vote
	if validate && len(urls) > 0 {
		// 可信通道与明文投票同时开跑：明文负责快，DoH 负责准。
		tch = make(chan vote, len(urls))
		for _, u := range urls {
			go func(u string) {
				t0 := time.Now()
				b, err := s.dohQuery(u, req)
				if err != nil || len(b) == 0 {
					select {
					case tch <- vote{up: u, ms: -1}:
					case <-stop:
					}
					return
				}
				select {
				case tch <- vote{up: u, msg: b, key: raceAnswerKey(b), ms: time.Since(t0).Milliseconds()}:
				case <-stop:
				}
			}(u)
		}
	}
	win := s.raceWindow
	if win <= 0 {
		win = dnsRaceWindowMS * time.Millisecond
	}
	timer := time.NewTimer(win)
	defer timer.Stop()
	type cand struct {
		msg   []byte
		up    string
		ms    int64
		votes int
	}
	byKey := map[string]*cand{}
	var best *cand
	var quorum *cand
	pending := len(s.upstreams)
	for pending > 0 {
		var v vote
		select {
		case v = <-ch:
			pending--
		case <-timer.C:
			pending = 0
			continue
		}
		if v.ms < 0 || v.key == "" {
			continue
		}
		if !usableResponse(v.msg) || msgHasBadIP(v.msg, bad) {
			continue
		}
		if validate && !raceAnswerClean(v.msg) {
			s.log.Printf("DNS-RACE host=%s drop=%s reason=reserved-ip key=%s", name, v.up, v.key)
			continue
		}
		c := byKey[v.key]
		if c == nil {
			c = &cand{msg: v.msg, up: v.up, ms: v.ms}
			byKey[v.key] = c
		}
		c.votes++
		if c.votes < 2 {
			if best == nil {
				best = c
			}
			continue
		}
		// 两票一致：明文侧已经可以定案，但还要等可信通道终裁。
		if v.ms < c.ms {
			c.ms = v.ms
			c.msg = v.msg
		}
		quorum = c
		break
	}
	if quorum != nil {
		best = quorum
		for _, c := range byKey {
			if c.votes > best.votes || (c.votes == best.votes && c.ms < best.ms) {
				best = c
			}
		}
	} else if best != nil {
		for _, c := range byKey {
			if c.votes > best.votes || (c.votes == best.votes && c.ms < best.ms) {
				best = c
			}
		}
	}

	// 可信通道终裁：拿到 DoH 的合法应答就以它为准，
	// 因为国内明文上游对 github 系域名常两家一起投毒（票数一致也没用）。
	if tch != nil {
		deadline := time.After(dnsRaceDoHWait)
		var tv *vote
	waitTrusted:
		for {
			select {
			case v := <-tch:
				if v.ms < 0 || v.key == "" {
					s.log.Printf("DNS-RACE host=%s doh-fail=%s", name, v.up)
					continue
				}
				if !usableResponse(v.msg) {
					continue
				}
				if !raceAnswerClean(v.msg) {
					s.log.Printf("DNS-RACE host=%s doh-drop=%s reason=reserved-ip key=%s", name, v.up, v.key)
					continue
				}
				tv = &v
				break waitTrusted
			case <-deadline:
				break waitTrusted
			}
		}
		if tv != nil {
			plain := "none"
			if best != nil {
				plain = raceAnswerKey(best.msg)
			}
			if plain == tv.key {
				s.log.Printf("DNS-RACE host=%s winner=%s votes=%d/%d ms=%d key=%s doh-agree",
					name, tv.up, 2, len(s.upstreams), tv.ms, tv.key)
			} else {
				s.log.Printf("DNS-RACE host=%s winner=%s trusted doh=%s ms=%d key=%s plain=%s overridden",
					name, tv.up, tv.up, tv.ms, tv.key, plain)
			}
			return tv.msg, nil
		}
	}

	if best != nil {
		s.log.Printf("DNS-RACE host=%s winner=%s votes=%d/%d ms=%d key=%s slow=1 doh=none",
			name, best.up, best.votes, len(s.upstreams), best.ms, raceAnswerKey(best.msg))
		return best.msg, nil
	}
	if !validate {
		// 关闭校验时退回普通首答逻辑，至少不要因为名单而查不出结果。
		return s.exchange(req, bad)
	}
	// 所有票都被判废：宁可 SERVFAIL 也不把污染地址交给客户端
	// （AAAA 被投毒时客户端会回落到 IPv4，不影响正常访问）。
	s.log.Printf("DNS-RACE host=%s all-votes-rejected upstreams=%d", name, len(s.upstreams))
	return nil, errors.New("all upstreams failed")
}

// dnsRaceDoHWait 是等可信通道终裁的上限；超时就用明文票，保证不至于查不出。
const dnsRaceDoHWait = 1500 * time.Millisecond

// dohHostIP 把常见 DoH 主机名钉死到 IP：解析 DoH 域名本身又要走被污染的
// 明文 DNS，钉 IP 既绕开污染，也避免插件自己的 DoH 拦截规则把路由器卡住。
var dohHostIP = map[string]string{
	"doh.pub":            "1.12.12.12",
	"dns.alidns.com":     "223.5.5.5",
	"dns.google":         "8.8.8.8",
	"cloudflare-dns.com": "1.1.1.1",
	"1.1.1.1":            "1.1.1.1",
	"8.8.8.8":            "8.8.8.8",
}

func (s *Server) dohClient() *http.Client {
	s.dohOnce.Do(func() {
		dialer := &net.Dialer{Timeout: dnsRaceDoHWait}
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err == nil {
					if ip, ok := dohHostIP[strings.ToLower(host)]; ok {
						addr = net.JoinHostPort(ip, port)
					}
				}
				return dialer.DialContext(ctx, network, addr)
			},
			TLSHandshakeTimeout: dnsRaceDoHWait,
			IdleConnTimeout:     90 * time.Second,
		}
		s.dohCli = &http.Client{Transport: tr, Timeout: dnsRaceDoHWait}
	})
	return s.dohCli
}

// dohQuery 按 RFC 8484 发一条 wire-format DoH 查询，返回原始应答（ID 已还原）。
func (s *Server) dohQuery(rawURL string, req []byte) ([]byte, error) {
	body := make([]byte, len(req))
	copy(body, req)
	binary.BigEndian.PutUint16(body[0:2], 0) // DoH 要求 ID 归零
	ctx, cancel := context.WithTimeout(context.Background(), dnsRaceDoHWait)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/dns-message")
	hr.Header.Set("Accept", "application/dns-message")
	resp, err := s.dohClient().Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	msg, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	if len(msg) < 12 {
		return nil, errMalformed
	}
	binary.BigEndian.PutUint16(msg[0:2], binary.BigEndian.Uint16(req[0:2]))
	return msg, nil
}

// raceAnswerKey 把应答里的地址集合归一化成可比较的键：
// A/AAAA 用排序后的 IP 列表，CNAME 也纳入（避免两家 CNAME 不同却被当成同一答案）。
func raceAnswerKey(msg []byte) string {
	ips := answerIPs(msg)
	if len(ips) == 0 {
		return fmt.Sprintf("rcode=%d", rcodeOf(msg))
	}
	sorted := append([]string(nil), ips...)
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}

// raceAnswerClean 判断应答里的地址是否都是全球可路由地址。
// 污染/劫持答案常见形态是 0.0.0.0、127.0.0.1、内网段、169.254.x，
// 以及 IPv6 的 Teredo（2001::/32）、6to4（2002::/16）这类黑洞地址
// （实测 gist.github.com 被投毒成 2001::1，且两个上游会一致投毒，
// 所以光靠票数不够，必须按地址段判废）。
func raceAnswerClean(msg []byte) bool {
	ips := answerIPs(msg)
	if len(ips) == 0 {
		return true
	}
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			return false
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
			return false
		}
		if isMartianIP(ip) {
			return false
		}
	}
	return true
}

// martianNets 是“正常公网服务不会使用”的保留/隧道地址段。
// 这里只挡确定不可能承载正常业务的段，避免把 CDN 边缘误判成污染。
var martianNets = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8",       // 本网络
		"100.64.0.0/10",   // CGNAT
		"192.0.0.0/24",    // IETF 协议保留
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // 基准测试段（回环代理常用）
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // 保留（含 255.255.255.255）
		"2001::/32",       // Teredo 黑洞
		"2002::/16",       // 6to4
		"2001:db8::/32",   // 文档地址
		"64:ff9b::/96",    // NAT64：路由器环境下不可直连
	}
	// 不能把 ::ffff:0:0/96 放进列表：net.IPNet.Contains 会把普通 IPv4
	// 当成 v4-mapped 地址命中该段，导致所有 IPv4 答案都被判废。
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func isMartianIP(ip net.IP) bool {
	for _, n := range martianNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) exchangeSequential(req []byte, bad map[string]bool) ([]byte, error) {
	var lastErr error
	for _, up := range s.upstreams {
		msg, err := udpQuery(up, req)
		if err != nil || len(msg) == 0 {
			lastErr = err
			continue
		}
		if !usableResponse(msg) {
			if lastErr == nil {
				lastErr = errors.New("upstream returned failure rcode")
			}
			continue
		}
		if len(msg) >= 3 && msg[2]&0x02 != 0 {
			if full, err := tcpQuery(up, req); err == nil {
				if !msgHasBadIP(full, bad) {
					return full, nil
				}
				msg = full
			}
		}
		if msgHasBadIP(msg, bad) {
			// 该上游答的是已被拨号证伪的 IP：继续问下一个。
			continue
		}
		return msg, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all upstreams failed")
	}
	return nil, lastErr
}

func udpQuery(up string, req []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", up, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func tcpQuery(up string, req []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", up, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(req)))
	if _, err := c.Write(append(l[:], req...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(l[:]))
	if size <= 0 || size > 8192 {
		return nil, errMalformed
	}
	resp := make([]byte, size)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

var builtinDoHHosts = []string{
	"use-application-dns.net", // Firefox 的 DoH Canary 域名，NXDOMAIN 会让它关闭 DoH
	"dns.google",
	"dns.google.com",
	"cloudflare-dns.com",
	"mozilla.cloudflare-dns.com",
	"one.one.one.one",
	"doh.opendns.com",
	"dns.quad9.net",
	"doh.mullvad.net",
	"doh.cleanbrowsing.org",
	"dns.nextdns.io",
	"firefox.dns.nextdns.io",
	"doh.pub",
	"doh.alidns.com",
	"doh.360.cn",
}

// DefaultDoHHosts 返回内置 DoH 端点列表（含 Firefox Canary 域名）。
func DefaultDoHHosts() []string { return append([]string(nil), builtinDoHHosts...) }

// SetDoHBlock 设置 DoH 端点封锁开关与主机名列表（精确匹配 + 后缀匹配）。
func (s *Server) SetDoHBlock(enabled bool, hosts []string) {
	s.dohBlock.Store(enabled)
	m := map[string]bool{}
	var suf []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" {
			continue
		}
		m[h] = true
		suf = append(suf, "."+h)
	}
	s.dohHosts = m
	s.dohSuf = suf
}

func (s *Server) isDoH(name string) bool {
	if !s.dohBlock.Load() || name == "" {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if s.dohHosts[name] {
		return true
	}
	for _, suf := range s.dohSuf {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

// nxdomain 生成一个最小 NXDOMAIN 响应，保留原问题与 RD 位。
func nxdomain(req []byte) []byte {
	if len(req) < 12 || binary.BigEndian.Uint16(req[4:6]) == 0 {
		return nil
	}
	off := 12
	var err error
	if off, err = skipName(req, off); err != nil || off+4 > len(req) {
		return nil
	}
	qend := off + 4
	out := make([]byte, 12, 12+qend-12)
	copy(out[:2], req[:2])
	out[2] = 0x81 // QR=1, RD=1
	out[3] = 0x03 // NXDOMAIN
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, req[12:qend]...)
	return out
}

// StripECH 兼容旧接口：等价于 StripSvcParams，同时剥离 ech 与 h3 alpn。
func StripECH(msg []byte) ([]byte, bool) {
	out, changed, _ := StripSvcParams(msg)
	return out, changed
}

// StripSvcParams 兼容旧接口：剥 ech，并按旧行为剥 h3 alpn。
func StripSvcParams(msg []byte) ([]byte, bool, bool) {
	return StripSvcParamsOpt(msg, true)
}

// StripSvcParamsOpt 从 DNS 响应中删除 HTTPS/SVCB 记录的 ech 参数；
// stripH3=true 时再删除包含 h3 的 alpn 参数（让浏览器绕过 MITM 直接走 QUIC）。
// H3 MITM 场景传 false，只剥 ECH、保留 h3，客户端才会进入 NetSanitizer 的 QUIC 监听。
// 返回新报文、是否修改、以及修改是否来自 alpn。解析异常一律原样返回。
func StripSvcParamsOpt(msg []byte, stripH3 bool) ([]byte, bool, bool) {
	if len(msg) < 12 {
		return msg, false, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) +
		int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(msg, off); err != nil {
			return msg, false, false
		}
		off += 4
		if off > len(msg) {
			return msg, false, false
		}
	}

	out := make([]byte, 0, len(msg))
	out = append(out, msg[:off]...)
	changed := false
	altChanged := false

	for i := 0; i < total; i++ {
		start := off
		if off, err = skipName(msg, off); err != nil {
			return msg, false, false
		}
		if off+10 > len(msg) {
			return msg, false, false
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rstart := off + 10
		rend := rstart + rdlen
		if rend > len(msg) {
			return msg, false, false
		}
		off = rend

		if typ == typeSVCB || typ == typeHTTPS {
			if rd, ok, alt := stripSvcbbRDATA(msg[rstart:rend], stripH3); ok {
				// 复制 name..rdlength 前半段，再写入新的 rdlength 与 rdata
				out = append(out, msg[start:rstart-2]...)
				out = append(out, byte(len(rd)>>8), byte(len(rd)))
				out = append(out, rd...)
				changed = true
				if alt {
					altChanged = true
				}
				continue
			}
		}
		out = append(out, msg[start:rend]...)
	}
	// 尾部（正常情况下已到末尾）
	out = append(out, msg[off:]...)

	if !changed {
		return msg, false, false
	}
	return out, true, altChanged
}

// stripSvcbbRDATA 解析 priority + target + SvcParams，删掉 key=5(ech)；
// stripH3=true 时再删值里含 h3 的 key=1(alpn)。返回 (rdata, 是否修改, 是否删了 alpn)。
func stripSvcbbRDATA(rd []byte, stripH3 bool) ([]byte, bool, bool) {
	if len(rd) < 3 {
		return nil, false, false
	}
	targetEnd, err := skipName(rd, 2)
	if err != nil {
		return nil, false, false
	}
	params := rd[targetEnd:]
	type kv struct {
		key uint16
		raw []byte
	}
	var kept []kv
	found, alt := false, false
	for pos := 0; pos+4 <= len(params); {
		key := binary.BigEndian.Uint16(params[pos : pos+2])
		l := int(binary.BigEndian.Uint16(params[pos+2 : pos+4]))
		pos += 4
		if pos+l > len(params) {
			return nil, false, false
		}
		val := params[pos : pos+l]
		if key == keyECH {
			found = true
			pos += l
			continue
		}
		if key == keyALPN && stripH3 && bytes.Contains(val, []byte("h3")) {
			found = true
			alt = true
			pos += l
			continue
		}
		kept = append(kept, kv{key: key, raw: params[pos-4 : pos+l]})
		pos += l
	}
	if !found {
		return nil, false, false
	}
	out := make([]byte, 0, len(rd))
	out = append(out, rd[:targetEnd]...)
	for _, k := range kept {
		out = append(out, k.raw...)
	}
	return out, true, alt
}

// cnameChain 从 DNS 响应中解析 CNAME 链，返回 name 之后的每一个别名。
func cnameChain(name string, msg []byte) []string {
	if len(msg) < 12 || msg[3]&0x0F != 0 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := int(binary.BigEndian.Uint16(msg[6:8])) +
		int(binary.BigEndian.Uint16(msg[8:10])) +
		int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil {
			return nil
		}
		off += 4
	}
	edges := map[string]string{}
	for i := 0; i < total; i++ {
		owner, next, err := readName(msg, off)
		if err != nil || next+10 > len(msg) {
			return nil
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rstart := next + 10
		rend := rstart + rdlen
		if rend > len(msg) {
			return nil
		}
		if typ == typeCNAME && rdlen > 0 {
			if target, _, err := readName(msg, rstart); err == nil {
				edges[strings.ToLower(owner)] = strings.ToLower(target)
			}
		}
		off = rend
	}
	cur := strings.ToLower(strings.TrimSuffix(name, "."))
	var out []string
	for i := 0; i < 8; i++ {
		nxt, ok := edges[cur]
		if !ok || nxt == "" || nxt == cur {
			break
		}
		out = append(out, nxt)
		for _, prev := range out[:len(out)-1] {
			if prev == nxt {
				return out
			}
		}
		cur = nxt
	}
	return out
}

// readName 读取（可能带压缩指针的）域名，返回字符串与压缩指针之后的偏移。
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for hops := 0; hops < 32; hops++ {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		c := msg[off]
		switch c & 0xC0 {
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errMalformed
			}
			p := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if p >= len(msg) {
				return "", 0, errMalformed
			}
			if next < 0 {
				next = off + 2
			}
			off = p
			continue
		case 0x00:
			if c == 0 {
				if next < 0 {
					next = off + 1
				}
				return strings.Join(labels, "."), next, nil
			}
			if off+1+int(c) > len(msg) {
				return "", 0, errMalformed
			}
			labels = append(labels, string(msg[off+1:off+1+int(c)]))
			off += 1 + int(c)
		default:
			return "", 0, errMalformed
		}
	}
	return "", 0, errMalformed
}

// skipName 跳过（可能被压缩的）域名，返回其后的偏移。
func skipName(b []byte, off int) (int, error) {
	for {
		if off >= len(b) {
			return 0, errMalformed
		}
		c := b[off]
		switch c & 0xC0 {
		case 0xC0:
			if off+1 >= len(b) {
				return 0, errMalformed
			}
			return off + 2, nil
		case 0x00:
			if c == 0 {
				return off + 1, nil
			}
			off += 1 + int(c)
		default:
			return 0, errMalformed
		}
	}
}

func rcodeOf(msg []byte) int {
	if len(msg) < 12 {
		return -1
	}
	return int(msg[3] & 0x0f)
}
