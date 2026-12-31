package policy

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Action 是一个连接的四态结果。
type Action int

const (
	Decrypt Action = iota
	DecryptURL
	Passthrough
	Block
)

func (a Action) String() string {
	switch a {
	case Decrypt:
		return "decrypt"
	case DecryptURL:
		return "decrypt-url"
	case Passthrough:
		return "passthrough"
	default:
		return "block"
	}
}

// Decision 带可解释的原因，供日志与诊断页展示。
type Decision struct {
	Action Action
	Reason string
}

type Engine struct {
	mode string
	// domains 是不可变快照，Decide 每次 TLS 握手都读它，不能放在 mu 里。
	// AddDomain/ReplaceDomains 用 copy-on-write 生成新 map 后原子替换。
	domains  atomic.Value // map[string]string
	clients  map[string]string
	builtin  map[string]bool
	learn    bool
	thresh   int
	ttl      time.Duration
	failures map[string][]time.Time
	learned  map[string]time.Time

	statePath   string
	stateOffset int64
	lastSync    time.Time
	trimLogged  int

	// docVerified 是「主文档能正常解密并处理 HTML」的站点集合，与 Rust 边缘
	// 共用同一个落盘文件。这类站点绝不能因为某个资源域一次握手失败就被学成
	// 整站直通，否则 HTML 删除/CSS/scriptlet/domguard 会长期全部失效。
	docVerified     map[string]struct{}
	docVerifiedPath string
	docSkipLogged   int

	// smartDecrypt 判断某个主机是否被规则集命中；nil 时保持旧行为
	//（smart 等价于 all），保证没有规则集的 probe/测试仍可独立运行。
	smartDecrypt func(string) bool
	mediaAdmit   func(string) bool
	// admission 是统一准入结果：规则、媒体预检、语义站点等引擎先产出
	// Evidence，再由 decision.ResolveAdmission 收敛成 allow/reason。
	admission func(string) (bool, string)

	// sniBlock 是“握手前阻断”的高置信广告主机表。它只做精确 host 匹配，
	// 用于 HTTPDNS/证书固定导致 DNS 和 MITM 都失效的 App。必须在开始服务前
	// 设置；规则热重载由 sniblock.Manager 自己原子换表。
	sniBlock func(string) (string, bool)

	// learnGuard 判断某个主机是否允许「长期」学习直通。返回 false 的主机
	// 只会拿到 shortHold 的短窗口，到期立即重探 MITM。
	// 典型场景是字节系（红果/头条）广告承载域：App 对 CDN/API 做了证书
	// 固定，MITM 必然握手失败；一旦按默认 ttl 学成直通，过滤就长期失效，
	// 广告配置与素材从这些域直接下发。必须由调用方在服务启动前设置；
	// guard 内部不得回调 Engine，否则 refreshLearnedLocked 持锁期间会死锁。
	learnGuard func(string) bool
	// shortHold 是 learnGuard 拒绝时的短直通窗口。
	shortHold time.Duration
	// maxHold 是单次学习直通的硬上限，压住“一次失败长期不过滤”。
	maxHold time.Duration

	mu sync.Mutex
}

// SetLearnGuard 设置长期学习准入。返回 false 的主机只做短窗口直通。
// 必须在开始服务前调用。
func (e *Engine) SetLearnGuard(f func(string) bool) {
	e.learnGuard = f
	if e.shortHold <= 0 {
		e.shortHold = 10 * time.Minute
	}
}

// SetLearnShortHold 调整短直通窗口（默认 10 分钟）。
func (e *Engine) SetLearnShortHold(d time.Duration) {
	if d > 0 {
		e.shortHold = d
	}
}

// SetMaxHold 设置单次学习直通的硬上限（0 表示不限制）。
// 超上限的学习请求会被截断到该时长，保证失败站点定期重探而不是永久绕过。
func (e *Engine) SetMaxHold(d time.Duration) {
	if d > 0 {
		e.maxHold = d
	}
}

// learnTTL 统一收敛学习直通时长：先套单次硬上限，再对 learnGuard 拒绝的
// 主机压到短窗口。ttl<=0 表示使用引擎默认 passthrough_ttl。
func (e *Engine) learnTTL(host string, ttl time.Duration) (time.Duration, bool) {
	if ttl <= 0 {
		ttl = e.ttl
	}
	if ttl <= 0 {
		ttl = 4 * time.Hour
	}
	if e.maxHold > 0 && ttl > e.maxHold {
		ttl = e.maxHold
	}
	short := false
	if e.learnGuard != nil && !e.learnGuard(host) {
		short = true
		if e.shortHold > 0 && ttl > e.shortHold {
			ttl = e.shortHold
		}
	}
	return ttl, short
}

// SetSmartDecryptMatcher 设置 smart 模式的域名命中判断。必须在开始服务前调用；
// 规则集热重载后闭包内部重新 Load 最新 Set，不需要再次设置。
func (e *Engine) SetSmartDecryptMatcher(f func(string) bool) {
	e.smartDecrypt = f
}

// SetMediaAdmitMatcher 设置媒体预检准入。smart 模式下规则集没命中、但
// host 明确是视频广告 CDN 时，允许进入 MITM 做 HLS/媒体头预检；普通视频
// host 不应因此被全量解密。必须与规则 matcher 一起使用。
func (e *Engine) SetMediaAdmitMatcher(f func(string) bool) {
	e.mediaAdmit = f
}

// SetAdmissionResolver 设置统一准入解析器（规则/媒体/语义证据合并）。
// 设置后优先于 SetSmartDecryptMatcher/SetMediaAdmitMatcher，避免 smart 模式
// 下不同调用点各自判断导致准入范围漂移。
func (e *Engine) SetAdmissionResolver(f func(string) (bool, string)) {
	e.admission = f
}

// SetSNIBlock 设置握手前精确主机阻断表。返回非空 rule 时直接 Block，
// 优先于 domain/learned/builtin/smart；client 规则仍是最高优先级，便于
// 单设备排障时显式放行。必须在开始服务前调用。
func (e *Engine) SetSNIBlock(f func(string) (string, bool)) {
	e.sniBlock = f
}

// New 构建策略引擎。domains/clients 的 key 为小写后缀或源地址。
// statePath 为多实例共享的直通学习表；空字符串表示仅进程内学习。
func New(mode string, domains, clients map[string]string, learn bool, threshold int, ttl time.Duration, statePath string) *Engine {
	if threshold <= 0 {
		threshold = 5
	}
	if ttl <= 0 {
		ttl = 4 * time.Hour
	}
	e := &Engine{
		mode:      mode,
		clients:   clients,
		learn:     learn,
		thresh:    threshold,
		ttl:       ttl,
		failures:  map[string][]time.Time{},
		learned:   map[string]time.Time{},
		builtin:   builtinPassthrough(),
		statePath: statePath,
		// 与 Rust 边缘共用「可解密主文档站点」名单（默认 /etc/netsanitizer/doc-verified.txt）。
		docVerified:     map[string]struct{}{},
		docVerifiedPath: "/etc/netsanitizer/doc-verified.txt",
	}
	e.loadDocVerified()
	next := make(map[string]string, len(domains))
	for k, v := range domains {
		next[strings.ToLower(k)] = v
	}
	e.domains.Store(next)
	return e
}

// Decide 执行优先级：client > sniBlock > domain > learned > builtin > global。
// sniBlock 放在 domain 之前：高置信广告 host 即使被更宽的 domain 规则或
// pinning 学习表放行，也必须在 TLS 握手前阻断；单设备 client 规则仍可显式例外。
func (e *Engine) Decide(clientIP, host string) Decision {
	host = strings.ToLower(strings.TrimSuffix(host, "."))

	if mode, ok := e.matchClient(clientIP); ok {
		return decisionOf(mode, "client:"+clientIP)
	}
	if e.sniBlock != nil {
		if rule, ok := e.sniBlock(host); ok {
			return Decision{Action: Block, Reason: "sni:" + rule}
		}
	}
	if mode, ok := e.matchDomain(host); ok {
		return decisionOf(mode, "domain:"+host)
	}
	if e.isLearned(host) {
		return Decision{Action: Passthrough, Reason: "learn:pinning-or-mtls"}
	}
	if e.matchBuiltin(host) {
		return Decision{Action: Passthrough, Reason: "builtin:compat"}
	}

	switch e.mode {
	case "url-only":
		return Decision{Action: DecryptURL, Reason: "default:url-only"}
	case "all":
		return Decision{Action: Decrypt, Reason: "default:all"}
	default:
		// smart：只解密规则集实际命中的广告/统计域名，普通站点直通。
		// 统一准入优先；没有 resolver 的 probe/旧调用方继续走原 matcher。
		if e.admission != nil {
			allow, reason := e.admission(host)
			if !allow {
				if reason == "" {
					reason = "default:smart-no-rule"
				}
				return Decision{Action: Passthrough, Reason: reason}
			}
			if reason == "" {
				reason = "default:smart"
			}
			return Decision{Action: Decrypt, Reason: reason}
		}
		if e.smartDecrypt != nil && !e.smartDecrypt(host) {
			if e.mediaAdmit != nil && e.mediaAdmit(host) {
				return Decision{Action: Decrypt, Reason: "default:smart-media"}
			}
			return Decision{Action: Passthrough, Reason: "default:smart-no-rule"}
		}
		return Decision{Action: Decrypt, Reason: "default:smart"}
	}
}

func decisionOf(mode, reason string) Decision {
	switch mode {
	case "block":
		return Decision{Action: Block, Reason: reason}
	case "passthrough":
		return Decision{Action: Passthrough, Reason: reason}
	case "url-only", "decrypt-url":
		return Decision{Action: DecryptURL, Reason: reason}
	default:
		return Decision{Action: Decrypt, Reason: reason}
	}
}

func (e *Engine) matchDomain(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	domains, _ := e.domains.Load().(map[string]string)
	if len(domains) == 0 {
		return "", false
	}
	// 后缀匹配不分配 []string；host 命中后直接返回，避免 strings.Split/Join
	// 在每次 TLS 握手都产生临时对象。
	for {
		if mode, ok := domains[host]; ok {
			return mode, true
		}
		i := strings.IndexByte(host, '.')
		if i < 0 || i+1 >= len(host) {
			return "", false
		}
		host = host[i+1:]
	}
}

func (e *Engine) matchBuiltin(host string) bool {
	if host == "" {
		return false
	}
	for {
		if e.builtin[host] {
			return true
		}
		i := strings.IndexByte(host, '.')
		if i < 0 || i+1 >= len(host) {
			return false
		}
		host = host[i+1:]
	}
}

// ExplicitPassthrough 报告 host 是否在 HTTP/TLS 层被显式判为直通。
//
// 与 Decide 的区别：不含全局默认（global/smart 兜底），只看域名策略表、
// 学习直通表和内置兼容表这三类「明确的放行意图」。DNS 前置阻断用它做
// 跨层一致性检查：HTTP 层已经直通的域名如果在 DNS 层被 NXDOMAIN，客户端
// 根本走不到直通逻辑，只会表现为「放行无效 + 解析失败」的死循环。
func (e *Engine) ExplicitPassthrough(host string) bool {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return false
	}
	// 域名策略表里的 block/decrypt 不算放行，只有 passthrough 算。
	if mode, ok := e.matchDomain(host); ok {
		if mode != "passthrough" {
			return false
		}
		return true
	}
	if e.isLearned(host) {
		return true
	}
	return e.matchBuiltin(host)
}

func (e *Engine) matchClient(ip string) (string, bool) {	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "", false
	}
	if mode, ok := e.clients[ip]; ok {
		return mode, true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", false
	}
	for src, mode := range e.clients {
		if _, cidr, err := net.ParseCIDR(src); err == nil && cidr.Contains(parsed) {
			return mode, true
		}
	}
	return "", false
}

func (e *Engine) isLearned(host string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refreshLearnedLocked()
	exp, ok := e.learned[host]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(e.learned, host)
		return false
	}
	return true
}

// refreshLearnedLocked 从共享文件增量合入其它实例学到的直通主机。
// 每个进程最多每秒 stat 一次；只读上次 offset 之后新追加的完整行，
// 避免规则学得越多、锁内全量解析越慢。文件被重写/轮转时 size < offset，
// 自动从头重读并合并。
func (e *Engine) refreshLearnedLocked() {
	if e.statePath == "" {
		return
	}
	now := time.Now()
	if !e.lastSync.IsZero() && now.Sub(e.lastSync) < time.Second {
		return
	}
	e.lastSync = now

	st, err := os.Stat(e.statePath)
	if err != nil {
		return
	}
	if st.Size() < e.stateOffset {
		e.stateOffset = 0
	}
	if st.Size() == e.stateOffset {
		return
	}
	f, err := os.Open(e.statePath)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(e.stateOffset, io.SeekStart); err != nil {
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
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ts, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(fields[1], "."))
		if host == "" {
			continue
		}
		exp := time.Unix(ts, 0)
		if !exp.After(now) {
			continue
		}
		// 存量长直通按新规则收敛：learnGuard 拒绝的主机只保留短窗口，
		// 否则热部署后旧记录仍会绕过过滤，看起来像"改动没生效"。
		if e.learnGuard != nil && e.shortHold > 0 && !e.learnGuard(host) {
			if cap := now.Add(e.shortHold); exp.After(cap) {
				exp = cap
				// 收敛必须可观测：否则"热部署后仍 3.9h"会被误判成没生效。
				// 文件里的旧值要等下一次学习才会被覆盖，这里只报告运行时值。
				if e.trimLogged < 20 {
					e.trimLogged++
					log.Printf("policy: learn hold trimmed %s -> %dm (ad-hold)", host, int(e.shortHold/time.Minute))
				}
			}
		}
		if old, ok := e.learned[host]; !ok || exp.After(old) {
			e.learned[host] = exp
		}
	}
	e.stateOffset += int64(consumed)
}

// loadDocVerified 读「可解密主文档站点」名单（与 Rust 边缘共用的文件）。
func (e *Engine) loadDocVerified() {
	if e.docVerifiedPath == "" {
		return
	}
	data, err := os.ReadFile(e.docVerifiedPath)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		h := strings.ToLower(strings.TrimSpace(line))
		if h != "" && strings.Contains(h, ".") {
			e.docVerified[h] = struct{}{}
		}
	}
}

// MarkDocVerified 登记「该 host 的主文档已成功解密并处理 HTML」。
// 与 Rust 边缘写同一个文件，任一进程登记后另一进程重启即可读到。
func (e *Engine) MarkDocVerified(host string) {
	if e == nil || host == "" {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || !strings.Contains(host, ".") {
		return
	}
	e.mu.Lock()
	if _, ok := e.docVerified[host]; ok {
		e.mu.Unlock()
		return
	}
	if len(e.docVerified) > 8192 {
		e.docVerified = map[string]struct{}{}
	}
	e.docVerified[host] = struct{}{}
	e.mu.Unlock()
	if e.docVerifiedPath == "" {
		return
	}
	f, err := os.OpenFile(e.docVerifiedPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s\n", host)
}

// isDocVerified 判断该主机的主文档是否已确认可正常解密。
// 调用方必须已持有 e.mu。
func (e *Engine) isDocVerified(host string) bool {
	if e.docVerified == nil {
		return false
	}
	_, ok := e.docVerified[strings.ToLower(strings.TrimSuffix(host, "."))]
	return ok
}

// appendLearnedLocked 把新学到的直通主机追加到共享文件。
// O_APPEND + 单行写入，多个实例并发追加不会互相覆盖。
func (e *Engine) appendLearnedLocked(host string, exp time.Time) {
	if e.statePath == "" {
		return
	}
	f, err := os.OpenFile(e.statePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("policy: append learned state: %v", err)
		return
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%d\t%s\n", exp.Unix(), host); err != nil {
		log.Printf("policy: write learned state: %v", err)
	}
}

// LearnPassthrough 将已确认的兼容性故障直接写入学习直通状态。
// TLS 看门狗比 RecordFailure 的累计阈值更快触发；如果没有这个入口，
// 看门狗会在第 2 次失败时接管一小时，使 10 分钟窗口内永远凑不到 5 次。
// ttl<=0 使用引擎配置的 passthrough_ttl；已有更长的未过期状态不被缩短。
func (e *Engine) LearnPassthrough(host string, ttl time.Duration) {
	if e == nil || !e.learn || host == "" {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return
	}
	// 主文档能正常解密的站点绝不学直通：一次资源域握手失败就把整站踢出净化，
	// 表现就是「进了大站却看不到任何删除动作」。
	e.mu.Lock()
	if e.isDocVerified(host) {
		if e.docSkipLogged < 20 {
			e.docSkipLogged++
			log.Printf("policy: learn skip %s (doc-verified)", host)
		}
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	ttl, short := e.learnTTL(host, ttl)
	now := time.Now()
	exp := now.Add(ttl)
	e.mu.Lock()
	defer e.mu.Unlock()
	if old := e.learned[host]; old.After(exp) {
		// 已有更长的未过期状态：普通主机保持原值（不缩短），但对 learnGuard
		// 拒绝的广告承载域必须主动压到短窗口，否则旧的长直通会一直漏到
		// 自然过期，热部署后也看不出效果。
		if short {
			e.learned[host] = exp
			e.appendLearnedLocked(host, exp)
		}
		return
	}
	e.learned[host] = exp
	delete(e.failures, host)
	e.appendLearnedLocked(host, exp)
}

// RecordFailure 记录一次「证书固定 / mTLS」类握手失败。
// 调用方必须只对明确的证书错误调用；客户端预连接、EOF、取消等不能进来，
// 否则普通站点会被误学成永久直通。
func (e *Engine) RecordFailure(host string) {
	if !e.learn || host == "" {
		return
	}
	hold, _ := e.learnTTL(host, 0)
	e.mu.Lock()
	defer e.mu.Unlock()
	// 主文档已确认可解密：握手失败只是个例（客户端预连接、资源域固定校验），
	// 不能据此把整站学成直通。
	if e.isDocVerified(host) {
		return
	}
	now := time.Now()
	window := now.Add(-10 * time.Minute)
	list := e.failures[host]
	keep := list[:0]
	for _, t := range list {
		if t.After(window) {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	e.failures[host] = keep
	if len(keep) >= e.thresh {
		exp := now.Add(hold)
		e.learned[host] = exp
		e.appendLearnedLocked(host, exp)
		delete(e.failures, host)
	}
}

// RecordSuccess 清理失败计数，但不立即取消已学习的直通。
func (e *Engine) RecordSuccess(host string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.failures, host)
}

// Learned 返回当前学习直通列表（host, 过期时间）。
func (e *Engine) Learned() map[string]time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refreshLearnedLocked()
	out := make(map[string]time.Time, len(e.learned))
	for k, v := range e.learned {
		if time.Now().Before(v) {
			out[k] = v
		}
	}
	return out
}

func (e *Engine) AddDomain(host, mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old, _ := e.domains.Load().(map[string]string)
	next := make(map[string]string, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	next[strings.ToLower(host)] = mode
	e.domains.Store(next)
}

// ReplaceDomains 原子替换整张域名策略表；用于 SIGHUP 热加载
// passthrough.list / decrypt.list，删除条目也能生效，而不是只增不减。
func (e *Engine) ReplaceDomains(domains map[string]string) {
	next := make(map[string]string, len(domains))
	for k, v := range domains {
		next[strings.ToLower(k)] = v
	}
	// 读侧用 atomic.Value，替换不需要拿 mu；旧 map 仍可被正在 Decide 的
	// 连接安全读取，GC 会在最后一个读者结束后回收。
	e.domains.Store(next)
}

func builtinPassthrough() map[string]bool {
	// 兼容性类别：金融、政务、系统更新、游戏平台、安全软件更新。
	// 这些域名一旦解密，容易触发证书固定、mTLS 或更新失败。
	list := []string{
		"alipay.com", "tenpay.com", "unionpay.com", "paypal.com",
		"icbc.com.cn", "ccb.com", "cmbchina.com", "boc.cn",
		"gov.cn", "gov.hk", "12306.cn",
		"apple.com", "icloud.com", "microsoft.com", "windowsupdate.com",
		"steampowered.com", "epicgames.com", "blizzard.com",
		"kaspersky.com", "bitdefender.com", "bitdefender.net", "eset.com", "symantec.com",
		"adguard.org", "adguard.com", "adtidy.org",
		"nvidia.com", "amd.com", "digicert.com",
		// 豆包桌面端/远程协助：WebSocket、控制信令和图片回传都在这些子域。
		// MITM 会触发证书固定或长连接反复重连，直通以保住“连接电脑”。
		"doubao.com",
		"byteimg.com",
		// 媒体 CDN：默认直通以保留 HTTP/2/3 与吞吐；广告主要在 API/VAST 层处理。
		"googlevideo.com", "bilivideo.com", "akamaized.net",
		"cloudfront.net", "fastly.net", "video.qq.com",
		// 实测对自签证书立即断连（系统级校验证书固定）的服务，直通避免大量 502。
		"upaas.quark.cn", "roceos.com", "dbankcloud.cn", "beacon.qq.com",
		"kooldns.com", "nimbus.bitdefender.net",
	}
	m := make(map[string]bool, len(list))
	for _, d := range list {
		m[d] = true
	}
	return m
}
