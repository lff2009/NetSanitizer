package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"sort"
	"strings"
	"time"
)

// 站点兼容性看门狗：MITM 不是“只要握手成功就没事”。部分站点在二次 TLS、
// 证书固定、CDN 边缘或反爬策略下会返回 4xx/5xx，或者客户端在握手后立刻
// 断开。这里按 host 维护 10 分钟滑动窗口，达到阈值后临时直通，避免一个
// 站点被自己持续解坏；到期自动恢复，不写死永久直通。

const (
	siteWindowLen     = 10 * time.Minute
	siteTripLen       = 15 * time.Minute
	siteTLSTripLen    = 60 * time.Minute
	siteHelloTripLen  = 30 * time.Minute
	siteMaxHosts      = 4096
	siteTLSFailTrip   = 2
	siteHelloFailTrip = 3
	site5xxTrip       = 3
	siteAbortTrip     = 8
	// siteUpstreamTrip 统计「已建连但回源拿不到响应」的次数：上游头超时、
	// 拨号失败、回源 EOF 等。这类故障与规则判定无关，MITM 再试也是同样结果，
	// 只有改成直连（不解密）才能让站点恢复；阈值取 3，避免一次抖动就直通。
	siteUpstreamTrip  = 3
	site5xxRateTrip   = 30 // 百分比
	siteAbortRateTrip = 60
	// 比率判定必须建立在足够的请求样本上。旧实现按连接计数、按请求记
	// 失败，一条 H2 连接上的 5 个 404 就能算出 500%，把整站直通 15 分钟。
	siteRateMinRequests = 20
)

type siteWindow struct {
	Since   time.Time
	Total   uint64
	TLS     uint64
	Abort   uint64
	Status4 uint64
	Status5 uint64
	Tripped time.Time
	Until   time.Time
	Reason  string
	// Hello 统计“已发 ClientHello 后在收证书阶段被客户端 RST”的次数。
	// 这类中断是证书固定最隐蔽的形态（错误文本与普通取消无法区分），
	// 单列计数并用更保守的门槛，避免把浏览器取消导航误判成站点不兼容。
	Hello uint64
	// Upstream 统计「回源侧失败」（等响应头超时、拨号失败、回源 IO 错误）。
	// 这类失败与客户端无关，MITM 下每个请求都会重复，必须能触发直通，
	// 否则站点会一直停在「上游连接失败」的诊断页上。
	Upstream uint64
}

func (w *siteWindow) reset(now time.Time) {
	w.Since = now
	w.Total = 0
	w.TLS = 0
	w.Abort = 0
	w.Status4 = 0
	w.Status5 = 0
	w.Hello = 0
	w.Upstream = 0
}

// noteSiteAttempt 在每个被解密的 HTTP 请求进入时调用。它按请求计数，不能
// 放在 TLS 握手处按连接计数；否则 H2 多路复用会把 4xx/5xx 比率放大几十倍。
func (s *Server) noteSiteAttempt(host string) {
	host = normalizeHost(host)
	if host == "" || s.cfg == nil || !s.cfg.SiteWatchdog {
		return
	}
	now := time.Now()
	s.watchdogMu.Lock()
	w := s.watchdog[host]
	if w == nil {
		w = &siteWindow{Since: now}
		s.watchdog[host] = w
	}
	if now.Sub(w.Since) > siteWindowLen && now.After(w.Until) {
		w.reset(now)
	}
	w.Total++
	s.watchdogMu.Unlock()
	s.evictWatchdogHosts()
}

func (s *Server) noteSiteFailure(host, kind string) {
	host = normalizeHost(host)
	if host == "" || s.cfg == nil || !s.cfg.SiteWatchdog {
		return
	}
	now := time.Now()
	s.watchdogMu.Lock()
	w := s.watchdog[host]
	if w == nil {
		w = &siteWindow{Since: now}
		s.watchdog[host] = w
	}
	if now.Sub(w.Since) > siteWindowLen && now.After(w.Until) {
		w.reset(now)
	}
	switch kind {
	case "tls":
		w.TLS++
	case "hello-abort":
		w.Hello++
	case "abort":
		w.Abort++
	case "4xx":
		w.Status4++
	case "5xx":
		w.Status5++
	case "upstream":
		w.Upstream++
		// 回源侧失败一次就足以判定「本机直连该站不通」：github 这类站点是
		// TCP 能连上、TLS 握手或响应头被卡住，拨号层完全看不出来，只靠下面
		// 3 次阈值会让前面几个请求继续白等满 upstream_header_timeout。
		// 有可用代理时立刻把该 host 划进直连事故窗口（directDownWindow），
		// 后续请求先走代理；代理自身故障由 proxyFailThreshold 熔断兜底，
		// 不会把流量锁死在一条坏路上。
		if s.cfg.ProxyURL() != "" && s.route != nil && now.After(w.Until) {
			s.route.noteDirectDown(host)
		}
	}
	reason := ""
	// TLS 握手失败发生在任何 HTTP 请求之前，此时 Total 可能为 0，不能再用
	// “有请求样本”这个门槛，否则从未解密成功过的 CDN 主机永远触发不了看门狗。
	// 4xx 不参与触发：CDN/更新服务对探测请求返回 400/404/429 是正常业务，
	// 不能据此推断 MITM 破坏了站点。看门狗只对 5xx、TLS 失败和客户端中断
	// 这类真正的链路故障生效，避免 edge.microsoft.com 之类的误直通。
	switch {
	case w.TLS >= siteTLSFailTrip:
		reason = "tls"
	case w.Hello >= siteHelloFailTrip:
		reason = "hello-abort"
	case w.Total > 0 && w.Status5 >= site5xxTrip && w.Total >= siteRateMinRequests && rate(w.Status5, w.Total) >= site5xxRateTrip:
		reason = "5xx"
	case w.Total > 0 && w.Abort >= siteAbortTrip && w.Total >= siteRateMinRequests && rate(w.Abort, w.Total) >= siteAbortRateTrip:
		reason = "client-abort"
	case w.Upstream >= siteUpstreamTrip:
		// 回源侧连续失败与客户端行为无关：不受 Total/比率门槛限制，
		// 否则一个只加载少量资源的页面永远凑不到样本数。
		reason = "upstream"
	}
	if reason != "" && now.After(w.Until) {
		if reason == "upstream" {
			// 回源失败绝不能学「直通」：直通是裸 TCP 直连，当出口到该站本来
			// 就不通（github 这类）时代理才是唯一可用路径，学直通只会把用户
			// 推进更长的连接超时。正确动作是把这次故障沉淀为「该站直连不可
			// 用」，让后续连接优先走上游代理，由 dialUpstream 的兜底路径兑现。
			w.Upstream = 0
			s.watchdogEvents.Add(1)
			s.siteWatchdogLast.Store(host + "|upstream|" + now.Format(time.RFC3339))
			s.watchdogMu.Unlock()
			if s.cfg.ProxyURL() != "" {
				if s.route != nil {
					s.route.noteDirectDown(host)
				}
				s.log.Printf("site watchdog upstream-fail %s, direct marked down for %s, prefer proxy", host, directDownWindow)
			} else {
				// 没配代理时不要打印 “prefer proxy”：那会让排障的人以为
				// 流量已经在走代理，实际仍然只有直连一条路。
				s.log.Printf("site watchdog upstream-fail %s, no upstream proxy configured (direct only)", host)
			}
			return
		}
		tripLen := siteTripLen
		// TLS 握手失败通常是证书固定/二次 TLS 这类确定性问题，先用较短
		// 的 5 分钟直通，避免站点长时间空白页；到期自动重新尝试解密。
		switch reason {
		case "tls":
			tripLen = siteTLSTripLen
		case "hello-abort":
			// 证书被拒但客户端用 RST 收场：确定性没 TLS 失败那么强，给
			// 30 分钟直通，既止住“每次重试都先失败一次”的放大，又比
			// 1 小时更快重新探测。
			tripLen = siteHelloTripLen
		}
		w.Tripped = now
		w.Until = now.Add(tripLen)
		w.Reason = reason
		w.reset(now)
		s.watchdogEvents.Add(1)
		s.siteWatchdogLast.Store(host + "|" + reason + "|" + now.Format(time.RFC3339))
		s.watchdogMu.Unlock()
		if reason == "tls" && s.pol != nil {
			// 与长期 pinning 学习共享状态：否则 2 次失败触发的一小时
			// 看门狗会让 10 分钟内 5 次的学习条件永远达不到。
			s.pol.LearnPassthrough(host, 0)
		}
		if reason == "hello-abort" && s.pol != nil {
			// 只按本次直通时长落学习表，不顶到 passthrough_ttl(4h)：
			// 证书被拒的证据强度弱于明示证书错误，30 分钟后必须重新探测。
			s.pol.LearnPassthrough(host, tripLen)
		}
		s.log.Printf("site watchdog passthrough %s (%s) for %s", host, reason, tripLen)
		return
	}
	s.watchdogMu.Unlock()
}

func rate(n, total uint64) uint64 {
	if total == 0 {
		return 0
	}
	return n * 100 / total
}

// sitePassthroughFor 在策略判定后、TLS 终止前调用。返回非空表示该 host
// 已被看门狗临时直通，reason 用于日志和状态。
func (s *Server) sitePassthroughFor(host string) (string, bool) {
	host = normalizeHost(host)
	if host == "" || s.cfg == nil || !s.cfg.SiteWatchdog {
		return "", false
	}
	now := time.Now()
	s.watchdogMu.Lock()
	defer s.watchdogMu.Unlock()
	w := s.watchdog[host]
	if w == nil || w.Until.IsZero() {
		return "", false
	}
	if now.After(w.Until) {
		delete(s.watchdog, host)
		return "", false
	}
	return "watchdog:" + w.Reason, true
}

// noteUpstreamMITM 检查回源证书链的签发者。只有明确的商用 TLS 中间盒
// 才标记，避免把企业自建 CA、公共 CA 的私有品牌误判。
func (s *Server) noteUpstreamMITM(host string, st *tls.ConnectionState) {
	if s.cfg == nil || !s.cfg.UpstreamMITMDetect || st == nil || len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	if leaf == nil {
		return
	}
	vendor, ok := upperMITMVendor(leaf)
	if !ok {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	s.mitmMu.Lock()
	if s.mitmHosts == nil {
		s.mitmHosts = map[string]string{}
	}
	_, seen := s.mitmHosts[host]
	if !seen {
		s.mitmHosts[host] = vendor
		s.mitmEvents.Add(1)
	}
	s.mitmMu.Unlock()
	if !seen {
		s.log.Printf("upstream MITM detected host=%s issuer=%q vendor=%s", host, leaf.Issuer.String(), vendor)
	}
	// 回源已经被上层中间盒解过一次，再让 NetSanitizer 解第二次没有意义；后续
	// 连接直接直通，避免 B 站这类站点的多层 TLS 404。
	s.tripSite(host, "upstream-mitm:"+vendor)
}

// sniffUpstreamMITM 在上游 TLS 失败、拿不到成功 resp.TLS 时补一次嗅探。
// 商用中间盒的证书通常不被 NetSanitizer 信任，失败发生在证书校验之前；只有
// 用 InsecureSkipVerify 单独握手一次，才能看到签发者并触发站点直通。
// 每个 host 10 分钟最多探测一次，探测在后台进行，不阻塞当前请求。
func (s *Server) sniffUpstreamMITM(host string) {
	if s.cfg == nil || !s.cfg.UpstreamMITMDetect {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	now := time.Now()
	s.mitmProbeMu.Lock()
	if s.mitmProbeSeen == nil || len(s.mitmProbeSeen) > 1024 {
		s.mitmProbeSeen = map[string]time.Time{}
	}
	if last, ok := s.mitmProbeSeen[host]; ok && now.Sub(last) < 10*time.Minute {
		s.mitmProbeMu.Unlock()
		return
	}
	s.mitmProbeSeen[host] = now
	s.mitmProbeMu.Unlock()

	go func() {
		d := &net.Dialer{Timeout: 3 * time.Second, Resolver: outboundResolver(s.cfg)}
		conn, err := tls.DialWithDialer(d, "tcp", host+":443", &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		if err != nil {
			return
		}
		defer conn.Close()
		st := conn.ConnectionState()
		s.noteUpstreamMITM(host, &st)
	}()
}

func (s *Server) tripSite(host, reason string) {
	host = normalizeHost(host)
	if host == "" {
		return
	}
	now := time.Now()
	s.watchdogMu.Lock()
	w := s.watchdog[host]
	if w == nil {
		w = &siteWindow{Since: now}
		s.watchdog[host] = w
	}
	if now.Before(w.Until) {
		s.watchdogMu.Unlock()
		return
	}
	w.Tripped = now
	w.Until = now.Add(siteTripLen)
	w.Reason = reason
	w.reset(now)
	s.watchdogEvents.Add(1)
	s.siteWatchdogLast.Store(host + "|" + reason + "|" + now.Format(time.RFC3339))
	s.watchdogMu.Unlock()
	s.log.Printf("site watchdog passthrough %s (%s) for %s", host, reason, siteTripLen)
}

func upperMITMVendor(leaf *x509.Certificate) (string, bool) {
	var parts []string
	parts = append(parts, leaf.Issuer.CommonName)
	parts = append(parts, leaf.Issuer.Organization...)
	parts = append(parts, leaf.Issuer.OrganizationalUnit...)
	if leaf.Subject.CommonName != "" {
		parts = append(parts, leaf.Subject.CommonName)
	}
	parts = append(parts, leaf.Subject.Organization...)
	issuer := strings.ToLower(strings.Join(parts, " "))
	if strings.Contains(issuer, "netsanitizer") {
		return "", false // 自己的 CA 不算上层 MITM
	}
	known := []struct {
		name string
		keys []string
	}{
		{"bitdefender", []string{"bitdefender"}},
		{"adguard", []string{"adguard"}},
		{"kaspersky", []string{"kaspersky"}},
		{"eset", []string{"eset"}},
		{"avast", []string{"avast"}},
		{"avg", []string{"avg"}},
		{"sophos", []string{"sophos"}},
		{"fortinet", []string{"fortinet", "fortigate"}},
		{"zscaler", []string{"zscaler"}},
		{"netskope", []string{"netskope"}},
		{"paloalto", []string{"palo alto", "pan-os"}},
		{"cisco", []string{"cisco umbrella", "umbrella"}},
		{"fsecure", []string{"f-secure", "fsecure"}},
		{"mitmproxy", []string{"mitmproxy"}},
		{"charles", []string{"charles proxy"}},
		{"fiddler", []string{"fiddler"}},
		{"burp", []string{"portswigger", "burp suite"}},
	}
	for _, k := range known {
		for _, key := range k.keys {
			if strings.Contains(issuer, key) {
				return k.name, true
			}
		}
	}
	// 通用“本地/个人/端点 CA”命名只在明确带 inspection/proxy 语义时命中，
	// 避免把普通企业自建 CA 全部拉黑。
	for _, key := range []string{"ssl inspection", "tls inspection", "personal ca", "endpoint ca", "proxy ca"} {
		if strings.Contains(issuer, key) {
			return "private-ca", true
		}
	}
	return "", false
}

func (s *Server) evictWatchdogHosts() {
	s.watchdogMu.Lock()
	if len(s.watchdog) <= siteMaxHosts {
		s.watchdogMu.Unlock()
		return
	}
	now := time.Now()
	for h, w := range s.watchdog {
		if now.After(w.Until) && now.Sub(w.Since) > siteWindowLen {
			delete(s.watchdog, h)
		}
	}
	if len(s.watchdog) > siteMaxHosts {
		for h := range s.watchdog {
			delete(s.watchdog, h)
			if len(s.watchdog) <= siteMaxHosts*3/4 {
				break
			}
		}
	}
	s.watchdogMu.Unlock()
}

func (s *Server) watchdogSnapshot() (uint64, []string, []string) {
	s.watchdogMu.Lock()
	defer s.watchdogMu.Unlock()
	now := time.Now()
	var active []string
	for host, w := range s.watchdog {
		if now.After(w.Until) {
			if now.Sub(w.Since) > siteWindowLen {
				delete(s.watchdog, host)
			}
			continue
		}
		active = append(active, host+"|"+w.Reason+"|"+w.Until.Format("15:04:05"))
	}
	sort.Strings(active)
	s.mitmMu.Lock()
	var mitm []string
	for host, vendor := range s.mitmHosts {
		mitm = append(mitm, host+"|"+vendor)
	}
	sort.Strings(mitm)
	s.mitmMu.Unlock()
	return s.watchdogEvents.Load(), active, mitm
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}
