package rules

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Set 是归一化后的规则集合：域名表（hosts 清单）+ 结构化网络规则 + 元素隐藏规则。
type Set struct {
	block map[string]string
	allow map[string]bool
	// DNS 前置阻断的反向标签树按需构建，避免未启用 DNS 的实例也付出内存。
	dnsIdx     atomic.Pointer[dnsIndex]
	dnsBuildMu sync.Mutex
	netHost    map[string][]*NetRule
	netGen     []*NetRule
	// 无域名锚点的通用规则按「必含 token」建反向索引；没有稳定 token 的仍走 fallback。
	netGenIndex    map[string][]*NetRule
	netGenFallback []*NetRule
	regexPrefix    *regexPrefixSet
	regexAlways    []*NetRule
	indexMu        sync.Mutex
	netIndexReady  bool
	count          int
	netCount       int
	// rejected / rejectSamples 记录被解析器丢弃的规则。订阅里的 `$` 正则、
	// RE2 不兼容转义、未知修饰符等以前是静默丢弃，审计只能看到 malformed=0。
	rejected      int
	rejectSamples []string
	// 快照文件的只读 mmap 在解码后继续保留：4 个进程映射同一文件时，
	// 编码字节的物理页由 page cache 共享；解析出的索引仍是各进程私有。
	snapshotData    []byte
	snapshotRelease func()
	// 是否存在无域名锚点的条件例外（@@...$...）。存在时不能走纯域名快速阻断，
	// 否则会绕过对当前请求生效的例外。
	genException bool
	// importantHost 记录存在 $important 阻断规则的主机。命中这些主机时不能
	// 走 allow 表的快速例外返回，必须先让 $important 阻断参与匹配。
	importantHost map[string]bool

	// 元素隐藏开关：@@||site^$elemhide / $generichide / $specifichide
	hideOff map[string]bool
	genOff  map[string]bool
	specOff map[string]bool
	badf    map[string]bool
	seen    map[uint64]struct{}

	cssGen           []cssRule
	cssRawGen        []string
	scriptGen        []scriptletRule
	scriptHost       map[string][]scriptletRule
	scriptNegHost    map[string][]scriptletRule
	cssRawHost       map[string][]string
	cssRawNegHost    map[string][]string
	rawScriptNegHost map[string][]string
	cssRawExcGen     []string
	cssRawExcHost    map[string][]string
	rawScriptGen     []string
	rawScriptHost    map[string][]string
	rawScriptExcGen  []string
	rawScriptExcHost map[string][]string
	scriptExcGen     []scriptletRule
	scriptExcHost    map[string][]scriptletRule

	webrtcAll    bool
	webrtcPages  map[string]bool
	webrtcExcept map[string]bool
	cssHost      map[string][]cssRule
	cssExcGen    []cssRule
	cssExcHost   map[string][]cssRule
	cssCount     int
	htmlGen      []cssRule
	htmlHost     map[string][]cssRule
	htmlExcGen   []cssRule
	htmlExcHost  map[string][]cssRule
	htmlCount    int
	pageOff      map[string]uint8
	cssCache     *hostLRU[cssEntry]
	// HTML 物理删除选择器按 host 缓存：CSSRemoveSelectors 要在每次 HTML 响应上
	// 解析并安全过滤多达 600 条规则，缓存后同站点多页面只算一次。
	htmlRustHost *hostLRU[[]string]
	// HTML 规则按 host 缓存解析后的选择器。规则集在 Finalize 后不再变化，
	// 同站点多页面只解析一次；缓存有上限，避免随机 Host 把内存撑大。
	htmlSelHost *hostLRU[[]*htmlSelector]

	// :has() 容器选择器按 host 缓存；只在 CSS/HTML 规则同时声明外框和
	// 内广告信号时才会进入这张表，用于整卡物理删除。
	containerHost *hostLRU[[]*hasSelector]

	// 过宽回滚计数：单页删除超阈值时按来源回滚，这里留痕供状态页展示。
	overwideMu   sync.Mutex
	overwideHost map[string]string
	overwideN    uint64

	// HTML 净化结果缓存：同站点同一份 HTML 在短时间重复刷新（多标签、
	// 预加载）时直接复用，避免重复 Parse/Render。
	htmlCacheMu   sync.Mutex
	htmlCache     map[string]htmlCacheEntry
	htmlCacheByte int

	matchShards [32]matchCacheShard
	cacheHits   atomic.Uint64
	cacheMiss   atomic.Uint64
}

// matchCacheShard 把原先一把全局 matchMu 拆成固定分片。
// 高并发下不同 URL 落到不同 shard，避免所有请求在同一把锁上排队。
type matchCacheShard struct {
	mu sync.Mutex
	m  map[string]matchOutcome
}

const (
	matchCacheShardCap = 512
	matchCacheMask     = 31
)

// CacheStats 返回 host/path 决策缓存的累计命中、未命中与当前条目数。
func (s *Set) CacheStats() (hits, misses, size uint64) {
	hits = s.cacheHits.Load()
	misses = s.cacheMiss.Load()
	for i := range s.matchShards {
		sh := &s.matchShards[i]
		sh.mu.Lock()
		size += uint64(len(sh.m))
		sh.mu.Unlock()
	}
	return
}

// matchCacheShardIndex 用 FNV-1a 32 位把 key 打到 shard。
// 这里不引入 hash/maphash，避免每个请求创建 Hasher 或依赖随机种子。
func matchCacheShardIndex(key string) int {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h & matchCacheMask)
}

func (s *Set) matchCacheGet(key string) (matchOutcome, bool) {
	sh := &s.matchShards[matchCacheShardIndex(key)]
	sh.mu.Lock()
	out, ok := sh.m[key]
	sh.mu.Unlock()
	return out, ok
}

func (s *Set) matchCachePut(key string, out matchOutcome) {
	sh := &s.matchShards[matchCacheShardIndex(key)]
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[string]matchOutcome, matchCacheShardCap)
	}
	// 每个 shard 到上限后淘汰约四分之一，既不整表清空，也不会让单 shard 无限增长。
	if len(sh.m) >= matchCacheShardCap {
		victims := len(sh.m) / 4
		for k := range sh.m {
			delete(sh.m, k)
			victims--
			if victims <= 0 {
				break
			}
		}
	}
	sh.m[key] = out
	sh.mu.Unlock()
}

// Result 是一次匹配的完整结论：阻断、例外、响应体替换或重定向。
type Result struct {
	Block    bool
	Rule     string
	Engine   string
	Replace  *Replace
	Redirect string
	Cached   bool

	RemoveParams   []string
	RemoveCookies  []string
	RemoveReqHdr   []string
	RemoveRespHdr  []string
	SetRespHdr     []string
	JSONPrune      []string
	HLS            []HLSRule
	CSP            string
	Permissions    string
	URLTransform   *Replace
	InlineScript   bool
	InlineFont     bool
	StripSetCookie bool
	SetCookieNames []string
	WebRTC         bool
}

type matchOutcome = Result

func New() *Set {
	return &Set{
		block:            map[string]string{},
		allow:            map[string]bool{},
		netHost:          map[string][]*NetRule{},
		netGenIndex:      map[string][]*NetRule{},
		hideOff:          map[string]bool{},
		genOff:           map[string]bool{},
		specOff:          map[string]bool{},
		badf:             map[string]bool{},
		seen:             map[uint64]struct{}{},
		cssHost:          map[string][]cssRule{},
		cssExcHost:       map[string][]cssRule{},
		htmlHost:         map[string][]cssRule{},
		htmlExcHost:      map[string][]cssRule{},
		pageOff:          map[string]uint8{},
		scriptHost:       map[string][]scriptletRule{},
		scriptNegHost:    map[string][]scriptletRule{},
		cssRawHost:       map[string][]string{},
		rawScriptNegHost: map[string][]string{},
		cssRawNegHost:    map[string][]string{},
		cssRawExcHost:    map[string][]string{},
		rawScriptHost:    map[string][]string{},
		rawScriptExcHost: map[string][]string{},
		scriptExcHost:    map[string][]scriptletRule{},
		webrtcPages:      map[string]bool{},
		webrtcExcept:     map[string]bool{},
		cssCache:         newHostLRU[cssEntry](4096),
		htmlRustHost:     newHostLRU[[]string](4096),
		htmlSelHost:      newHostLRU[[]*htmlSelector](1024),
		containerHost:    newHostLRU[[]*hasSelector](1024),
	}
}

func (s *Set) Count() int { return s.count }

// CountCSS 返回已解析的元素隐藏规则条数。
func (s *Set) CountCSS() int { return s.cssCount }

// CountNet 返回结构化网络规则条数（含例外规则）。
func (s *Set) CountNet() int { return s.netCount }

// DumpNetRules 导出计入 netCount 的结构化网络规则原始行（已整行去重）。
// 用于与 Rust 侧对拍规则清单，精确定位双架构计数差异。
func (s *Set) DumpNetRules() []string {
	out := make([]string, 0, s.netCount)
	for _, list := range s.netHost {
		for _, r := range list {
			out = append(out, r.Src)
		}
	}
	for _, r := range s.netGen {
		out = append(out, r.Src)
	}
	sort.Strings(out)
	return out
}

// DumpBlockRules 导出纯域名阻断表原始行，与 Rust 的 rules_block 对拍。
func (s *Set) DumpBlockRules() []string {
	out := make([]string, 0, len(s.block))
	for _, src := range s.block {
		out = append(out, src)
	}
	sort.Strings(out)
	return out
}

// CountRejected 返回被解析器丢弃的网络规则条数。
func (s *Set) CountRejected() int { return s.rejected }

// RejectSamples 返回被丢弃规则样本（最多 20 条），用于定位订阅语法问题。
func (s *Set) RejectSamples() []string {
	out := make([]string, len(s.rejectSamples))
	copy(out, s.rejectSamples)
	return out
}

func (s *Set) rejectLine(line string) {
	s.rejected++
	if len(s.rejectSamples) < 20 {
		s.rejectSamples = append(s.rejectSamples, line)
	}
}

// LoadFile 读取一个规则文件（ABP / uBO / AdGuard / hosts / 纯域名）。
func (s *Set) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		s.AddLine(sc.Text())
	}
	return sc.Err()
}

// LoadDir 读取目录下所有 .txt / .list。
func (s *Set) LoadDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".list" {
			continue
		}
		if err := s.LoadFile(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// AddLine 解析单行规则。无法识别的行被忽略，不报错。
func (s *Set) AddLine(line string) {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" {
		return
	}
	if strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
		return
	}
	// 多订阅重复行先去重，避免同一规则生成多份 NetRule / CSS 条目。
	h := fnv.New64a()
	_, _ = h.Write([]byte(line))
	if _, ok := s.seen[h.Sum64()]; ok {
		return
	}
	s.seen[h.Sum64()] = struct{}{}
	// 元素隐藏规则（## / #@# / #?#）须早于注释判断
	if s.addCosmetic(line) {
		return
	}

	exception := strings.HasPrefix(line, "@@")
	body := strings.TrimPrefix(line, "@@")

	// 页面级例外：$content / $jsinject / $genericblock / $network / $stealth。
	// 这类规则不是 URL 例外，不能进入 netHost，否则会把整站广告放行。
	if s.addPageControl(line) {
		// 同一条规则可能同时带 $elemhide 等开关，仍要落库。
		if host, kind, ok := cosmeticControl(line); ok {
			switch kind {
			case "elemhide":
				s.hideOff[host] = true
			case "generichide":
				s.genOff[host] = true
			case "specifichide":
				s.specOff[host] = true
			}
		}
		return
	}
	// 元素隐藏开关规则：@@||site^$elemhide / $generichide / $specifichide
	if host, kind, ok := cosmeticControl(line); ok {
		switch kind {
		case "elemhide":
			s.hideOff[host] = true
		case "generichide":
			s.genOff[host] = true
		case "specifichide":
			s.specOff[host] = true
		}
		return
	}
	// $badfilter：记录下来，等全部加载完再撤销对应规则
	if key, ok := badfilterKey(line); ok {
		s.badf[key] = true
		return
	}

	// hosts 格式：0.0.0.0 domain / 127.0.0.1 domain
	fields := strings.Fields(body)
	if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::") {
		s.addDomain(fields[1], exception, line)
		return
	}
	if len(fields) == 1 && isDomain(strings.ToLower(fields[0])) {
		s.addDomain(fields[0], exception, line)
		return
	}

	// 其余按 ABP/uBO/AdGuard 网络规则解析
	r, ok := parseNetRule(line)
	if !ok || r == nil {
		s.rejectLine(line)
		return
	}
	// `$~3p`/`$first-party` 第一方语义规则必须能定位到具体站点才能生效：host 锚点、
	// $domain、$to 任意一个都没有时，规则退化成“任何站点上同域命中该路径就拦”，
	// 等价于对全网所有同域资源做路径拦截。规则源里就有一批这样的残规则
	// （如 `/assets/jquery/api100.js?type=$~3p`），会把 v.qq.com 自己的 api100.js
	// 判成“第一方广告”403，播放器脚本缺失白屏。按“解析不确定”拒收并计数，
	// 与 Rust 侧 load_rule 同口径，不是白名单。
	if r.ThirdParty == 2 && r.Host == "" && len(r.DomainsPos) == 0 && len(r.DomainsNeg) == 0 &&
		len(r.DomainsRegex) == 0 && len(r.DomainsRegexNeg) == 0 && len(r.ToPos) == 0 && len(r.ToNeg) == 0 {
		s.rejectLine(line)
		return
	}
	s.noteWebRTC(r)
	// 带路径的例外不能进域名 allow 表：它只放行某个路径，不能把整个
	// host 从 DNS 前置阻断里放出去。DNS 层无法看 path，只能保守关闭预过滤。
	if r.Exception && (r.PathSub != "" || r.PathRe != nil || r.Important) {
		s.genException = true
	}
	// $important 必须保留在规则链里：它要优先于例外，不能被纯域名表吞掉。
	if r.Important {
		if !r.Exception && r.Host != "" {
			if s.importantHost == nil {
				s.importantHost = map[string]bool{}
			}
			s.importantHost[strings.ToLower(r.Host)] = true
		}
	}
	// 纯域名锚定且无附加条件时走域名表，速度更快
	if !r.Important && r.Host != "" && r.PathSub == "" && r.PathRe == nil && r.Wild == nil && r.TypeMask == 0 && r.TypeNeg == 0 &&
		!r.isModifier() && !r.SNI &&
		len(r.Methods) == 0 && len(r.MethodsNeg) == 0 &&
		r.ThirdParty == 0 && len(r.DomainsPos) == 0 && len(r.DomainsNeg) == 0 && len(r.DenyAllow) == 0 &&
		len(r.ToPos) == 0 && len(r.ToNeg) == 0 {
		s.addDomain(r.Host, r.Exception, line)
		return
	}
	if r.Host != "" && !r.HostWild {
		s.netHost[r.Host] = append(s.netHost[r.Host], r)
	} else {
		// host 通配规则不能进 netHost 的精确后缀桶，否则 URL 层永远查不到；
		// 放进 netGen，由 hostAnyHit 做 label 级 glob。
		s.netGen = append(s.netGen, r)
		if r.Exception {
			s.genException = true
		}
	}
	s.netIndexReady = false
	s.netCount++
}

func (s *Set) addDomain(raw string, exception bool, src string) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "||")
	d = strings.TrimSuffix(d, "^")
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, "/")
	if i := strings.IndexAny(d, "^/"); i >= 0 {
		d = d[:i]
	}
	if d == "" {
		return
	}
	if !isDomain(d) {
		return
	}
	if exception {
		s.allow[d] = true
		return
	}
	if _, ok := s.block[d]; !ok {
		s.block[d] = src
		s.count++
	}
}

// cosmeticControl 解析作用于元素隐藏的例外规则，返回站点与开关类型。
func cosmeticControl(line string) (string, string, bool) {
	i := strings.Index(line, "$")
	if i <= 0 {
		return "", "", false
	}
	opts := strings.ToLower(line[i+1:])
	kind := ""
	for _, k := range []string{"elemhide", "generichide", "specifichide"} {
		if strings.Contains(opts, k) {
			kind = k
			break
		}
	}
	if kind == "" {
		return "", "", false
	}
	body := line[:i]
	body = strings.TrimPrefix(body, "@@")
	body = strings.TrimPrefix(body, "||")
	body = strings.TrimSuffix(body, "^")
	body = strings.Trim(body, "/")
	if j := strings.IndexAny(body, "^/"); j >= 0 {
		body = body[:j]
	}
	host := strings.ToLower(strings.Trim(body, "."))
	if !isDomain(host) {
		return "", "", false
	}
	return host, kind, true
}

// badfilterKey 生成与 $badfilter 对应的规则键：原规则文本去掉 badfilter 修饰符。
func badfilterKey(line string) (string, bool) {
	i := strings.LastIndex(line, "$")
	if i <= 0 {
		return "", false
	}
	opts := line[i+1:]
	if !strings.Contains(strings.ToLower(opts), "badfilter") {
		return "", false
	}
	kept := make([]string, 0, 8)
	for _, raw := range splitOpts(opts) {
		t := strings.TrimSpace(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "~")))
		if t == "" || t == "badfilter" {
			continue
		}
		kept = append(kept, t)
	}
	key := strings.TrimPrefix(line[:i], "@@")
	if len(kept) > 0 {
		key += "$" + strings.Join(kept, ",")
	}
	return key, true
}

func normRuleKey(src string) string {
	s := strings.TrimSpace(src)
	s = strings.TrimPrefix(s, "@@")
	if i := strings.LastIndex(s, "$"); i > 0 {
		opts := splitOpts(s[i+1:])
		kept := make([]string, 0, len(opts))
		for _, o := range opts {
			o = strings.ToLower(strings.TrimSpace(o))
			if o == "" || o == "badfilter" || o == "~badfilter" {
				continue
			}
			kept = append(kept, o)
		}
		s = s[:i]
		if len(kept) > 0 {
			s += "$" + strings.Join(kept, ",")
		}
	}
	return strings.TrimPrefix(s, "@@")
}

// Finalize 在全部规则加载完后撤销 $badfilter 指定的规则。
func (s *Set) Finalize() {
	if len(s.badf) > 0 {
		bad := func(src string) bool { return s.badf[normRuleKey(src)] }

		for host, list := range s.netHost {
			keep := list[:0]
			for _, r := range list {
				if bad(r.Src) {
					s.netCount--
					continue
				}
				keep = append(keep, r)
			}
			if len(keep) == 0 {
				delete(s.netHost, host)
			} else {
				s.netHost[host] = keep
			}
		}
		gen := s.netGen[:0]
		for _, r := range s.netGen {
			if bad(r.Src) {
				s.netCount--
				continue
			}
			gen = append(gen, r)
		}
		s.netGen = gen

		for host, src := range s.block {
			if bad(src) {
				delete(s.block, host)
				s.count--
			}
		}
	}
	s.buildNetIndex()
	// 域名表可能因 $badfilter 变化，DNS 树下次查询时按最终表重建。
	s.dnsIdx.Store(nil)
}

func isDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, r := range d {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '*' {
			continue
		}
		return false
	}
	return true
}

// Match 兼容旧调用：不区分资源类型与来源页。
func (s *Set) Match(host, url string) (bool, string) {
	return s.MatchEx(host, url, "", "", "")
}

// DNSBlock 判断纯域名是否可在 DNS 层直接 NXDOMAIN。
// 只在没有无域名锚点条件例外（genException=false）时启用，并且 block 表
// 只包含无附加条件的域名规则；任何 allow 后缀都会放过，宁可少拦不误杀。
func (s *Set) DNSBlock(host string, allowUnsafe bool) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || (s.genException && !allowUnsafe) {
		return "", false
	}
	return s.dnsIndex().lookup(host)
}

// DNSAllow 报告 host 是否被规则集的 @@ 例外显式放行。
//
// DNSBlock 返回 ("", false) 有两种语义：「没有规则」和「命中了例外」，
// 上层无法区分，于是 DNS-only 表（spyware 源）会绕过例外把用户手工放行的
// 域名重新拦掉，形成「HTTP 层放行、DNS 层 NXDOMAIN」的跨层冲突。这里把
// 例外状态单独暴露出来，供 DNS 前置阻断在查 DNS-only 表之前短路。
func (s *Set) DNSAllow(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	_, allow := s.dnsIndex().lookupState(host)
	return allow
}

// SmartDecrypt 判断主机是否被规则集命中，供 decrypt_mode=smart 做 SNI 级选择。
// 只认「有域名锚点」的规则：纯域名阻断表 + netHost 里的路径/类型/修饰符规则。
// 通用规则没有稳定 host，无法在握手前判断，smart 下会直通；需要覆盖这类站点时
// 用 /etc/netsanitizer/decrypt.list 显式加入，或改用 decrypt_mode=all。
func (s *Set) SmartDecrypt(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels); i++ {
		suf := strings.Join(labels[i:], ".")
		// 例外优先；命中 @@||host 的站点不再解密。
		if s.allow[suf] {
			return false
		}
		if _, ok := s.block[suf]; ok {
			return true
		}
		if len(s.netHost[suf]) > 0 {
			return true
		}
	}
	// host 通配规则不进 netHost 的精确桶，但 smart 模式仍要解密它，
	// 否则 `||v*-reading-video*.qznovelvod.com/promotion/` 这类规则
	// 会在 SNI 阶段被 default:smart-no-rule 直通，URL 层永远看不到。
	wild := false
	for _, r := range s.netGen {
		if r.Host == "" || !r.HostWild {
			continue
		}
		if hostHit(host, r.Host) {
			if r.Exception {
				return false
			}
			wild = true
		}
	}
	return wild
}

// SNIMatch 返回 TLS 握手前应精确阻断的 host 规则。
// 只导出「纯 host 锚点 + $sni」的规则：带路径、通配、类型、来源页等条件
// 的规则不能在 ClientHello 阶段判断，仍交给 MITM URL 层。
func (s *Set) SNIMatch(host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false
	}
	allowed := false
	src := ""
	for _, r := range s.netHost[host] {
		if !r.SNI || r.Host != host || !sniExactRule(r) {
			continue
		}
		if r.Exception {
			allowed = true
			continue
		}
		if src == "" {
			src = r.Src
		}
	}
	// host 通配的 $sni 规则不进 netHost 精确桶，但握手前阻断恰恰最需要它：
	// 证书固定的 App（红果/头条系）只能靠证据链前移的 SNI 层拦截，若通配
	// 规则在 SNI 层不生效，`||ads*-normal-*.zijieapi.com^$sni` 这类规则
	// 就只能在 MITM 之后生效——而 MITM 对这些域本来就握手失败。
	for _, r := range s.netGen {
		if !r.SNI || r.Host == "" || !r.HostWild || !sniHandshakeRule(r) {
			continue
		}
		// 过宽模式（`*`、`*.*`）不允许在握手前生效，否则一条误规则就能
		// 把整网断掉；要求至少两段以根域名锚定。
		if strings.Count(r.Host, ".") < 2 {
			continue
		}
		if !hostHit(host, r.Host) {
			continue
		}
		if r.Exception {
			allowed = true
			continue
		}
		if src == "" {
			src = r.Src
		}
	}
	if allowed {
		return "", false
	}
	return src, src != ""
}

// SNICount 返回可导出的精确 SNI 阻断 host 数，供启动日志确认规则已生效。
func (s *Set) SNICount() int {
	n := 0
	for host, list := range s.netHost {
		allowed := false
		blocked := false
		for _, r := range list {
			if !r.SNI || r.Host != host || !sniExactRule(r) {
				continue
			}
			if r.Exception {
				allowed = true
				continue
			}
			blocked = true
		}
		if blocked && !allowed {
			n++
		}
	}
	// 通配 host 的握手前规则单独计一份，便于启动日志确认它们确实生效。
	for _, r := range s.netGen {
		if r.SNI && !r.Exception && r.Host != "" && r.HostWild && sniHandshakeRule(r) {
			if strings.Count(r.Host, ".") < 2 {
				continue
			}
			n++
		}
	}
	return n
}

// SNIAllowed 返回该 host 或其父域是否存在显式 $sni 例外。
// 父域例外必须能覆盖子域：例如 @@||q.com^$sni 不能因为子域
// ads.q.com 未单独写例外就被自动阻断。
func (s *Set) SNIAllowed(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	for start := 0; ; {
		suf := host[start:]
		for _, r := range s.netHost[suf] {
			if r.SNI && r.Exception && r.Host == suf && sniExactRule(r) {
				return true
			}
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	// 通配例外：@@||ads*-normal-*.q.com^$sni 必须能覆盖具体子域，
	// 否则自动回退会把运营方显式放行的广告位域名一起断掉。
	for _, r := range s.netGen {
		if !r.SNI || !r.Exception || r.Host == "" || !r.HostWild || !sniHandshakeRule(r) {
			continue
		}
		if strings.Count(r.Host, ".") < 2 {
			continue
		}
		if hostHit(host, r.Host) {
			return true
		}
	}
	return false
}

// SNIAutoMatch 把 DNS 精确 host 阻断表复用到 TLS ClientHello 阶段。
// block 表只包含无路径/类型/来源页条件的纯域名规则，因此按 host 后缀
// 匹配与 DNS 前置的覆盖范围一致。allow 表优先，保证 @@ 例外不被误杀；
// 显式 $sni 例外优先于自动阻断。
//
// 该函数只在 sni_auto_mode=enforce 时进入阻断路径；shadow 模式只记录候选。
func (s *Set) SNIAutoMatch(host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false
	}
	for start := 0; ; {
		suf := host[start:]
		if s.allow[suf] {
			return "", false
		}
		for _, r := range s.netHost[suf] {
			if r.SNI && r.Exception && r.Host == suf && sniExactRule(r) {
				return "", false
			}
		}
		if rule, ok := s.block[suf]; ok {
			return rule, true
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	return "", false
}

func sniExactRule(r *NetRule) bool {
	return !r.HostWild && sniHandshakeRule(r)
}

// sniHandshakeRule 判断规则能否只凭 host 在 ClientHello 阶段判定。
// host 通配允许（label 级 glob），带路径/类型/来源页等条件的不能。
func sniHandshakeRule(r *NetRule) bool {
	return r.PathSub == "" && r.PathRe == nil && !r.PathStart && r.Wild == nil &&
		r.TypeMask == 0 && r.TypeNeg == 0 &&
		len(r.Methods) == 0 && len(r.MethodsNeg) == 0 &&
		r.ThirdParty == 0 && len(r.DomainsPos) == 0 && len(r.DomainsNeg) == 0 &&
		len(r.DomainsRegex) == 0 && len(r.DomainsRegexNeg) == 0 &&
		len(r.ToPos) == 0 && len(r.ToNeg) == 0 && len(r.DenyAllow) == 0
}

// dnsIndex 按需构建反向标签树；规则集是不可变的，构建后的查询无需加锁。
func (s *Set) dnsIndex() *dnsIndex {
	if x := s.dnsIdx.Load(); x != nil {
		return x
	}
	s.dnsBuildMu.Lock()
	defer s.dnsBuildMu.Unlock()
	if x := s.dnsIdx.Load(); x != nil {
		return x
	}
	x := newDNSIndex(s.block, s.allow)
	s.dnsIdx.Store(x)
	return x
}

// WarmDNSIndex 预构建 DNS 索引并返回节点/阻断/放行条目数，供启动日志和诊断使用。
func (s *Set) WarmDNSIndex() (nodes, block, allow int) {
	return s.dnsIndex().counts()
}

// DNSIndexStats 返回 DNS 索引状态；built=false 表示尚未构建（懒构建或实例未监听 DNS）。
// 未构建时不触发构建，避免状态轮询把构建开销带进请求路径。
func (s *Set) DNSIndexStats() (nodes, block, allow int, built bool) {
	if x := s.dnsIdx.Load(); x != nil {
		nodes, block, allow = x.counts()
		return nodes, block, allow, true
	}
	return 0, len(s.block), len(s.allow), false
}

// MatchEx 判断请求是否应被阻断。
// host 为请求目标域名，url 为完整地址，dest 为 Sec-Fetch-Dest，referer 为来源页地址，method 为请求方法。
func (s *Set) MatchEx(host, rawURL, dest, referer, method string) (bool, string) {
	r := s.MatchRequest(host, rawURL, dest, referer, method)
	return r.Block, r.Rule
}

// MatchRequest 返回完整匹配结论，供 MITM 处理替换 / 重定向类规则。
func (s *Set) MatchRequest(host, rawURL, dest, referer, method string) Result {
	return s.MatchRequestAliases(host, rawURL, dest, referer, method, nil)
}

// MatchRequestAliases 在原始 host 之外，同时用 CNAME 链别名匹配 host 锚点规则。
func (s *Set) MatchRequestAliases(host, rawURL, dest, referer, method string, aliases []string) Result {
	s.ensureNetIndex()
	u := newURLInfoAliases(host, rawURL, aliases)
	pageHost := ""
	if referer != "" {
		if ph, err := parseHost(referer); err == nil {
			pageHost = ph
		}
	}
	// 页面域未知（无 Referer）时保持为空，不能兜底成请求 host：兜底会让
	// registrable(page)==registrable(host) 恒成立，`$~3p` 在直连请求上永远成立，
	// 导致 v.qq.com 自己的 api100.js 被 `/assets/jquery/api100.js?type=$~3p` 判成
	// “第一方广告”403，播放器脚本缺失白屏。与 Rust match_request_cnames 同口径。
	// pageHost 仍进缓存键，页面未知与明确页面分开缓存。
	mask := destMask(dest)

	// 缓存属于当前不可变 Set；热重载会原子换入新 Set，因此规则集版本天然
	// 参与缓存隔离。带 query 的广告脚本/上报接口也大量重复，使用完整 path+query
	// 的精确键缓存不会放宽匹配范围；仅跳过超长键以限制内存。
	key := u.host + "|" + strings.Join(u.aliases, ",") + "|" + u.path + "|" + dest + "|" + method + "|" + pageHost
	cacheable := len(key) < 768
	if cacheable {
		if out, ok := s.matchCacheGet(key); ok {
			s.cacheHits.Add(1)
			out.Cached = true
			return out
		}
		s.cacheMiss.Add(1)
	}

	out := s.matchCore(u, pageHost, mask, method)

	if cacheable {
		s.matchCachePut(key, out)
	}
	return out
}

func (s *Set) matchCore(u *urlInfo, pageHost string, mask uint16, method string) Result {
	// @@||site^$network：整页关闭网络规则（仍保留元素隐藏与内容过滤开关的独立语义）。
	if s.PageFlags(pageHost)&PageNetworkOff != 0 {
		return Result{Rule: "page:network-off"}
	}
	hosts := append([]string{u.host}, u.aliases...)
	genBlock := s.PageFlags(pageHost)&PageGenericBlockOff != 0

	// 域名级例外优先判定（相当于 @@||domain^）。若该域名上存在 $important
	// 阻断，则不能在这里直接返回，必须让阻断规则参与匹配。
	allowHit := false
	importantPossible := false
	for _, h := range hosts {
		labels := strings.Split(h, ".")
		for i := 0; i < len(labels); i++ {
			if s.importantHost[strings.Join(labels[i:], ".")] {
				importantPossible = true
				break
			}
		}
		if importantPossible {
			break
		}
	}
	for _, h := range hosts {
		labels := strings.Split(h, ".")
		for i := 0; i < len(labels); i++ {
			suf := strings.Join(labels[i:], ".")
			if s.allow[suf] {
				allowHit = true
				if !importantPossible {
					return Result{Rule: "exception"}
				}
			}
		}
	}

	// 纯域名快速阻断：host 及其所有父域都没有带条件的规则，且不存在无域名锚点
	// 的条件例外时，block 表就是最终结论，不必扫描 18 万条规则。
	if !allowHit {
		if src, ok := s.quickBlock(u.host, u.full, pageHost, method, mask); ok {
			return Result{Block: true, Rule: src}
		}
	}

	var importantHit, exceptionHit, blockHit string
	var importantException bool
	var modHit *NetRule

	check := func(r *NetRule) {
		if !r.matches(u, pageHost, mask, method) {
			return
		}
		if r.Exception {
			if exceptionHit == "" || r.Important {
				exceptionHit = r.Src
				importantException = r.Important
			}
			return
		}
		if r.Important && importantHit == "" {
			importantHit = r.Src
		}
		if r.isModifier() {
			if modHit == nil {
				modHit = &NetRule{NetRuleOptions: &NetRuleOptions{}}
			}
			if modHit.Src == "" {
				modHit.Src = r.Src
			}
			modHit.RemoveParams = append(modHit.RemoveParams, r.RemoveParams...)
			modHit.RemoveCookies = append(modHit.RemoveCookies, r.RemoveCookies...)
			modHit.RemoveReqHdr = append(modHit.RemoveReqHdr, r.RemoveReqHdr...)
			modHit.RemoveRespHdr = append(modHit.RemoveRespHdr, r.RemoveRespHdr...)
			modHit.SetRespHdr = append(modHit.SetRespHdr, r.SetRespHdr...)
			modHit.JSONPrune = append(modHit.JSONPrune, r.JSONPrune...)
			modHit.HLS = append(modHit.HLS, r.HLS...)
			if modHit.Replace == nil {
				modHit.Replace = r.Replace
			}
			if modHit.Redirect == "" {
				modHit.Redirect = r.Redirect
				modHit.RedirectOnly = r.RedirectOnly
				modHit.Src = r.Src
			}
			if modHit.CSP == "" {
				modHit.CSP = r.CSP
			} else if r.CSP != "" && !strings.Contains(modHit.CSP, r.CSP) {
				modHit.CSP += "; " + r.CSP
			}
			if modHit.Permissions == "" {
				modHit.Permissions = r.Permissions
			}
			if modHit.URLTransform == nil {
				modHit.URLTransform = r.URLTransform
			}
			modHit.InlineScript = modHit.InlineScript || r.InlineScript
			modHit.InlineFont = modHit.InlineFont || r.InlineFont
			modHit.StripSetCookie = modHit.StripSetCookie || r.StripSetCookie
			modHit.SetCookieNames = append(modHit.SetCookieNames, r.SetCookieNames...)
			modHit.WebRTC = modHit.WebRTC || r.WebRTC
			return
		}
		if blockHit == "" {
			blockHit = r.Src
		}
	}

	for _, h := range hosts {
		labels := strings.Split(h, ".")
		for i := 0; i < len(labels); i++ {
			for _, r := range s.netHost[strings.Join(labels[i:], ".")] {
				check(r)
			}
		}
	}
	if !genBlock {
		for _, r := range s.regexAlways {
			check(r)
		}
		candidates := s.ruleCandidates(u)
		for _, r := range candidates.regex {
			check(r)
		}
		for _, r := range candidates.index {
			check(r)
		}
		candidates.release()
	}

	// $important 例外必须优先于 $important 阻断：旧顺序会让
	// @@||site^$important 被同一请求上的 $important 阻断规则吞掉。
	if importantException {
		return Result{Rule: "exception"}
	}
	if importantHit != "" {
		return Result{Block: true, Rule: importantHit}
	}
	if allowHit {
		return Result{Rule: "exception"}
	}
	if exceptionHit != "" {
		return Result{Rule: "exception"}
	}
	// 阻断规则优先于修饰符：通用 *$doc/$removeparam 这类规则会匹配所有文档，
	// 若先返回修饰符，会把同一请求上已命中的具体广告域名/路径阻断规则吞掉。
	if blockHit != "" {
		res := Result{Block: true, Rule: blockHit}
		// $redirect-rule 只有在同请求已命中阻断时才跟随生效。
		if modHit != nil && modHit.Redirect != "" {
			res.Redirect = modHit.Redirect
		}
		return res
	}
	for _, h := range hosts {
		labels := strings.Split(h, ".")
		for i := 0; i < len(labels); i++ {
			if rule, ok := s.block[strings.Join(labels[i:], ".")]; ok {
				return Result{Block: true, Rule: rule}
			}
		}
	}
	if modHit != nil {
		if modHit.Redirect != "" && !modHit.RedirectOnly {
			return Result{Block: true, Rule: modHit.Src, Redirect: modHit.Redirect}
		}
		return Result{
			Rule:           modHit.Src,
			Replace:        modHit.Replace,
			RemoveParams:   modHit.RemoveParams,
			RemoveCookies:  modHit.RemoveCookies,
			RemoveReqHdr:   modHit.RemoveReqHdr,
			RemoveRespHdr:  modHit.RemoveRespHdr,
			SetRespHdr:     modHit.SetRespHdr,
			JSONPrune:      modHit.JSONPrune,
			HLS:            modHit.HLS,
			CSP:            modHit.CSP,
			Permissions:    modHit.Permissions,
			URLTransform:   modHit.URLTransform,
			InlineScript:   modHit.InlineScript,
			InlineFont:     modHit.InlineFont,
			StripSetCookie: modHit.StripSetCookie,
			SetCookieNames: modHit.SetCookieNames,
			WebRTC:         modHit.WebRTC,
		}
	}
	return Result{}
}

// QuickBlock 判断请求能否只用域名表直接下结论：纯域名阻断，不扫描全量规则。
// 带条件的请求需要完整上下文（URL、类型、来源页、方法），以便只复核少量无域名例外。
func (s *Set) QuickBlock(host, rawURL, dest, referer, method string) (string, bool) {
	return s.quickBlock(host, rawURL, referer, method, destMask(dest))
}

// QuickBlockAliases 依次用原始 host 与 CNAME 别名查纯域名表。
func (s *Set) QuickBlockAliases(host, rawURL, dest, referer, method string, aliases []string) (string, bool) {
	mask := destMask(dest)
	if src, ok := s.quickBlock(host, rawURL, referer, method, mask); ok {
		return src, true
	}
	for _, a := range aliases {
		if src, ok := s.quickBlock(a, rawURL, referer, method, mask); ok {
			return src, true
		}
	}
	return "", false
}

func (s *Set) quickBlock(host, rawURL, referer, method string, mask uint16) (string, bool) {
	pageHost := ""
	if referer != "" {
		if ph, err := parseHost(referer); err == nil {
			pageHost = ph
		}
	}
	// 同 MatchRequestAliases：页面域未知时保持为空，不兜底成请求 host，
	// 否则页面级开关（$network 关闭等）会被误判成“当前站点”。
	f := s.PageFlags(pageHost)
	if f&(PageNetworkOff|PageGenericBlockOff) != 0 {
		return "", false
	}
	for start := 0; ; {
		suf := host[start:]
		if s.allow[suf] {
			return "", false
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	for start := 0; ; {
		suf := host[start:]
		if len(s.netHost[suf]) > 0 {
			return "", false
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	src := ""
	for start := 0; ; {
		suf := host[start:]
		if v, ok := s.block[suf]; ok {
			src = v
			break
		}
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	if src == "" {
		return "", false
	}
	// 命中纯域名阻断后，才复核无域名锚点的条件例外（通常几百条），
	// 避免它们把整条快速路径关死。
	if s.genException {
		u := newURLInfo(host, rawURL)
		pageHost := u.host
		if referer != "" {
			if ph, err := parseHost(referer); err == nil {
				pageHost = ph
			}
		}
		for _, r := range s.netGen {
			if r.Exception && r.matches(u, pageHost, mask, method) {
				return "", false
			}
		}
	}
	return src, true
}

func destMask(dest string) uint16 {
	switch strings.ToLower(strings.TrimSpace(dest)) {
	case "document":
		return TypeDocument
	case "iframe", "frame":
		return TypeSubdocument
	case "script":
		return TypeScript
	case "style":
		return TypeStylesheet
	case "image":
		return TypeImage
	case "font":
		return TypeFont
	case "video", "audio":
		return TypeMedia
	case "empty":
		return TypeXHR
	case "":
		return 0
	default:
		return TypeOther
	}
}

func parseHost(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	pu, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSuffix(pu.Hostname(), ".")), nil
}

type snapshot struct {
	Block         map[string]string
	Allow         map[string]bool
	Net           []NetRule // V2：连续存储，避免 46 万次独立 gob 对象分配
	NetTotal      int       // V3：manifest 中声明的规则池总数，用于分片完整性校验
	NetHost       map[string][]uint32
	NetGen        []uint32
	HideOff       map[string]bool
	GenOff        map[string]bool
	SpecOff       map[string]bool
	PageOff       map[string]uint8
	Count         int
	NetCount      int
	Rejected      int
	RejectSamples []string
	CSSGen        []cssRule
	CSSHost       map[string][]cssRule
	CSSExcGen     []cssRule
	CSSExcHost    map[string][]cssRule
	CSSCount      int
	ScriptGen     []scriptletRule
	ScriptHost    map[string][]scriptletRule

	CSSRawGen        []string
	CSSRawHost       map[string][]string
	ScriptNegHost    map[string][]scriptletRule
	RawScriptNegHost map[string][]string
	CSSRawNegHost    map[string][]string
	CSSRawExcGen     []string
	CSSRawExcHost    map[string][]string
	RawScriptGen     []string
	RawScriptHost    map[string][]string
	RawScriptExcGen  []string
	RawScriptExcHost map[string][]string
	ScriptExcGen     []scriptletRule
	ScriptExcHost    map[string][]scriptletRule

	WebRTCAll    bool
	WebRTCPages  map[string]bool
	WebRTCExcept map[string]bool
}

// compactSnapshotNet 把规则对象池与 host 索引分开编码。加载时只保留连续的
// []NetRule 和轻量指针索引；旧 gob 快照字段类型不同，会明确解码失败并回退
// 到目录解析，不会被旧二进制误读成空规则集。
func compactSnapshotNet(host map[string][]*NetRule, generic []*NetRule) ([]NetRule, map[string][]uint32, []uint32) {
	net := make([]NetRule, 0, len(generic))
	ids := make(map[*NetRule]uint32, len(generic))
	add := func(r *NetRule) uint32 {
		if i, ok := ids[r]; ok {
			return i
		}
		i := uint32(len(net))
		cp := *r
		if cp.NetRuleOptions == emptyNetRuleOptions {
			cp.NetRuleOptions = nil
		}
		net = append(net, cp)
		ids[r] = i
		return i
	}
	hostIdx := make(map[string][]uint32, len(host))
	for h, rules := range host {
		list := make([]uint32, 0, len(rules))
		for _, r := range rules {
			list = append(list, add(r))
		}
		hostIdx[h] = list
	}
	genIdx := make([]uint32, 0, len(generic))
	for _, r := range generic {
		genIdx = append(genIdx, add(r))
	}
	return net, hostIdx, genIdx
}

// Save 写出二进制快照，供下次启动直接加载。
// 先写同目录临时文件再 rename，热重载时不会读到写了一半的快照。
func (s *Set) Save(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rules-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	net, netHost, netGen := compactSnapshotNet(s.netHost, s.netGen)
	if err := writeRuleSnapshot(tmp, snapshot{
		Block:            s.block,
		Allow:            s.allow,
		Net:              net,
		NetHost:          netHost,
		NetGen:           netGen,
		HideOff:          s.hideOff,
		GenOff:           s.genOff,
		SpecOff:          s.specOff,
		PageOff:          s.pageOff,
		Count:            s.count,
		NetCount:         s.netCount,
		Rejected:         s.rejected,
		RejectSamples:    s.rejectSamples,
		CSSGen:           s.cssGen,
		CSSHost:          s.cssHost,
		CSSExcGen:        s.cssExcGen,
		CSSExcHost:       s.cssExcHost,
		ScriptGen:        s.scriptGen,
		ScriptHost:       s.scriptHost,
		ScriptNegHost:    s.scriptNegHost,
		CSSRawGen:        s.cssRawGen,
		CSSRawHost:       s.cssRawHost,
		RawScriptNegHost: s.rawScriptNegHost,
		CSSRawNegHost:    s.cssRawNegHost,
		CSSRawExcGen:     s.cssRawExcGen,
		CSSRawExcHost:    s.cssRawExcHost,
		RawScriptGen:     s.rawScriptGen,
		RawScriptHost:    s.rawScriptHost,
		RawScriptExcGen:  s.rawScriptExcGen,
		RawScriptExcHost: s.rawScriptExcHost,
		ScriptExcGen:     s.scriptExcGen,
		ScriptExcHost:    s.scriptExcHost,
		WebRTCAll:        s.webrtcAll,
		WebRTCPages:      s.webrtcPages,
		WebRTCExcept:     s.webrtcExcept,
		CSSCount:         s.cssCount,
	}); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ReleaseSnapshot 释放快照 mmap。规则解析后的索引不再引用映射，可安全提前释放。
func (s *Set) ReleaseSnapshot() {
	if s == nil || s.snapshotRelease == nil {
		return
	}
	s.snapshotRelease()
	s.snapshotRelease = nil
	s.snapshotData = nil
}

// LoadSnapshot 读取快照。
func (s *Set) LoadSnapshot(path string) error {
	data, release, err := mapSnapshot(path)
	if err != nil {
		return err
	}
	snap, err := decodeRuleSnapshot(data)
	if err != nil {
		release()
		return err
	}
	// 保留新映射，释放上一版快照的映射；热重载时不会叠加虚拟地址。
	if s.snapshotRelease != nil {
		s.snapshotRelease()
	}
	s.snapshotData, s.snapshotRelease = data, release
	// 快照替换了域名表，旧 DNS 树立即失效；下次查询按新表重建。
	s.dnsIdx.Store(nil)
	s.block = snap.Block
	s.allow = snap.Allow
	s.netHost = make(map[string][]*NetRule, len(snap.NetHost))
	ruleAt := func(id uint32) (*NetRule, error) {
		if int(id) >= len(snap.Net) {
			return nil, fmt.Errorf("snapshot rule index %d out of range %d", id, len(snap.Net))
		}
		r := &snap.Net[id]
		if r.NetRuleOptions == nil {
			r.NetRuleOptions = emptyNetRuleOptions
		}
		return r, nil
	}
	for host, ids := range snap.NetHost {
		list := make([]*NetRule, 0, len(ids))
		for _, id := range ids {
			r, err := ruleAt(id)
			if err != nil {
				s.snapshotData, s.snapshotRelease = nil, nil
				release()
				return err
			}
			list = append(list, r)
		}
		s.netHost[host] = list
	}
	s.netGen = make([]*NetRule, 0, len(snap.NetGen))
	for _, id := range snap.NetGen {
		r, err := ruleAt(id)
		if err != nil {
			s.snapshotData, s.snapshotRelease = nil, nil
			release()
			return err
		}
		s.netGen = append(s.netGen, r)
	}
	s.genException = false
	s.importantHost = nil
	noteNetRule := func(r *NetRule) {
		if r == nil {
			return
		}
		if r.Exception {
			if r.PathSub != "" || r.PathRe != nil || r.Important {
				s.genException = true
			}
			return
		}
		if r.Important && r.Host != "" {
			if s.importantHost == nil {
				s.importantHost = map[string]bool{}
			}
			s.importantHost[strings.ToLower(r.Host)] = true
		}
	}
	for _, rs := range s.netHost {
		for _, r := range rs {
			noteNetRule(r)
		}
	}
	for _, r := range s.netGen {
		noteNetRule(r)
	}
	s.count = snap.Count
	s.netCount = snap.NetCount
	s.rejected = snap.Rejected
	s.rejectSamples = snap.RejectSamples
	if snap.PageOff != nil {
		s.pageOff = snap.PageOff
	}
	if snap.HideOff != nil {
		s.hideOff = snap.HideOff
	}
	if snap.GenOff != nil {
		s.genOff = snap.GenOff
	}
	if snap.SpecOff != nil {
		s.specOff = snap.SpecOff
	}
	if s.hideOff == nil {
		s.hideOff = map[string]bool{}
	}
	if s.genOff == nil {
		s.genOff = map[string]bool{}
	}
	if s.specOff == nil {
		s.specOff = map[string]bool{}
	}
	if s.netHost == nil {
		s.netHost = map[string][]*NetRule{}
	}
	// 旧快照没有 SubLow 缓存，加载时补齐
	for _, list := range s.netHost {
		for _, r := range list {
			if r.SubLow == "" && r.Sub != "" {
				r.SubLow = strings.ToLower(r.Sub)
			}
		}
	}
	for _, r := range s.netGen {
		if r.SubLow == "" && r.Sub != "" {
			r.SubLow = strings.ToLower(r.Sub)
		}
	}
	s.buildNetIndex()
	if s.cssHost == nil {
		s.cssHost = map[string][]cssRule{}
	}
	if s.cssExcHost == nil {
		s.cssExcHost = map[string][]cssRule{}
	}
	s.cssGen = snap.CSSGen
	s.cssHost = snap.CSSHost
	s.cssExcGen = snap.CSSExcGen
	s.cssExcHost = snap.CSSExcHost
	s.cssCount = snap.CSSCount
	if snap.ScriptHost != nil {
		s.scriptHost = snap.ScriptHost
	}
	if snap.ScriptNegHost != nil {
		s.scriptNegHost = snap.ScriptNegHost
	}
	if s.scriptNegHost == nil {
		s.scriptNegHost = map[string][]scriptletRule{}
	}
	s.scriptGen = snap.ScriptGen
	if snap.CSSRawHost != nil {
		s.cssRawHost = snap.CSSRawHost
	}
	if snap.RawScriptNegHost != nil {
		s.rawScriptNegHost = snap.RawScriptNegHost
	}
	if s.rawScriptNegHost == nil {
		s.rawScriptNegHost = map[string][]string{}
	}
	if snap.CSSRawNegHost != nil {
		s.cssRawNegHost = snap.CSSRawNegHost
	}
	if s.cssRawNegHost == nil {
		s.cssRawNegHost = map[string][]string{}
	}
	if snap.CSSRawExcHost != nil {
		s.cssRawExcHost = snap.CSSRawExcHost
	}
	if s.cssRawExcHost == nil {
		s.cssRawExcHost = map[string][]string{}
	}
	s.cssRawExcGen = snap.CSSRawExcGen
	if snap.RawScriptExcHost != nil {
		s.rawScriptExcHost = snap.RawScriptExcHost
	}
	if s.rawScriptExcHost == nil {
		s.rawScriptExcHost = map[string][]string{}
	}
	s.rawScriptExcGen = snap.RawScriptExcGen
	if snap.ScriptExcHost != nil {
		s.scriptExcHost = snap.ScriptExcHost
	}
	if s.scriptExcHost == nil {
		s.scriptExcHost = map[string][]scriptletRule{}
	}
	s.scriptExcGen = snap.ScriptExcGen
	if snap.RawScriptHost != nil {
		s.rawScriptHost = snap.RawScriptHost
	}
	s.cssRawGen = snap.CSSRawGen
	s.rawScriptGen = snap.RawScriptGen
	if snap.WebRTCPages != nil {
		s.webrtcPages = snap.WebRTCPages
	}
	if snap.WebRTCExcept != nil {
		s.webrtcExcept = snap.WebRTCExcept
	}
	if s.webrtcPages == nil {
		s.webrtcPages = map[string]bool{}
	}
	if s.webrtcExcept == nil {
		s.webrtcExcept = map[string]bool{}
	}
	s.webrtcAll = snap.WebRTCAll
	// HTML 净化选择器来自同一份规则快照；规则重载后必须与 CSS 缓存一起失效，
	// 否则旧选择器会一直存活到缓存淘汰。
	s.htmlRustHost.Reset()
	s.cssCache.Reset()
	s.htmlSelHost.Reset()
	s.containerHost.Reset()
	internStrings(s)
	// gob 解码会产生远大于存活规则的临时对象。V2 的连续规则池加载后
	// 只有少量稳定对象，立即回收临时堆可避免多实例启动时把瞬时 HeapSys
	// 长期留在 RSS 中；热重载原本就是重操作，这次 GC 不在请求热路径。
	debug.FreeOSMemory()
	return nil
}
