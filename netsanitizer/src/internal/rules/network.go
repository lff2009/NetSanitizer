package rules

import (
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// appScopeDrop 控制 $app=<包名> 规则的处置：
//   - false（默认）：忽略作用域按全局生效——路由器判定不了客户端包名，但
//     `||sdk.example^$app=com.x` 的主机本身就是广告/SDK 端点，全局拦截是净收益；
//   - true：整条丢弃（旧行为，可用 uci netsanitizer.main.app_scope_drop=1 回退）。
//
// 例外规则（@@...$app）无论开关都整条丢弃，否则会把广告 SDK 全局放行。
var appScopeDrop atomic.Bool

// SetAppScopeDrop 由宿主（netsanitizerd / 审计工具）按 uci 配置调用一次。
func SetAppScopeDrop(v bool) { appScopeDrop.Store(v) }

// AppScopeDropEnabled 返回当前处置策略，供审计工具与测试断言。
func AppScopeDropEnabled() bool { return appScopeDrop.Load() }

// 资源类型位掩码，对应 ABP/uBO 的 $script/$image/$xmlhttprequest 等修饰符。
const (
	TypeDocument uint16 = 1 << iota
	TypeSubdocument
	TypeScript
	TypeStylesheet
	TypeImage
	TypeFont
	TypeMedia
	TypeObject
	TypeXHR
	TypePing
	TypeWebsocket
	TypeOther
)

// allTypes 是 $all 覆盖的全部资源类型（不含 popup，proxy 侧按 document 处理）。
const allTypes = TypeDocument | TypeSubdocument | TypeScript | TypeStylesheet |
	TypeImage | TypeFont | TypeMedia | TypeObject | TypeXHR | TypePing | TypeWebsocket | TypeOther

var typeNames = map[string]uint16{
	"document":          TypeDocument,
	"doc":               TypeDocument,
	"subdocument":       TypeSubdocument,
	"frame":             TypeSubdocument,
	"script":            TypeScript,
	"stylesheet":        TypeStylesheet,
	"css":               TypeStylesheet,
	"image":             TypeImage,
	"img":               TypeImage,
	"font":              TypeFont,
	"media":             TypeMedia,
	"object":            TypeObject,
	"object-subrequest": TypeObject,
	"xmlhttprequest":    TypeXHR,
	"xhr":               TypeXHR,
	"ping":              TypePing,
	"websocket":         TypeWebsocket,
	"other":             TypeOther,
	"webrtc":            TypeOther,
	"popup":             TypeDocument,
	// AdGuard 的 AMP 广告单元按 iframe 加载，与 Rust 端 type_name 口径一致。
	"amp-ad":    TypeSubdocument,
	"amp-embed": TypeSubdocument,
}

// Replace 是 AdGuard $replace 的响应体重写规则。
type Replace struct {
	Src  string
	Repl string

	once sync.Once
	re   *regexp.Regexp
}

// Regexp 编译（大小写不敏感），失败返回 nil。
func (p *Replace) Regexp() *regexp.Regexp {
	p.once.Do(func() {
		if re, err := compileRuleRegexp(p.Src, "(?i)"); err == nil {
			p.re = re
		}
	})
	return p.re
}

// Apply 对响应体做替换；$1 / ${1} 形式的反向引用沿用 Go 语义。
func (p *Replace) Apply(body []byte) []byte {
	re := p.Regexp()
	if re == nil {
		return body
	}
	return re.ReplaceAll(body, []byte(p.Repl))
}

func parseReplace(val string) (*Replace, bool) {
	val = strings.TrimSpace(val)
	if len(val) < 3 || val[0] != '/' {
		return nil, false
	}
	var pat, rep strings.Builder
	i := 1
	for ; i < len(val); i++ {
		c := val[i]
		if c == '\\' && i+1 < len(val) {
			pat.WriteByte(c)
			i++
			pat.WriteByte(val[i])
			continue
		}
		if c == '/' {
			i++
			break
		}
		pat.WriteByte(c)
	}
	for ; i < len(val); i++ {
		c := val[i]
		if c == '\\' && i+1 < len(val) {
			if val[i+1] == '/' {
				rep.WriteByte('/')
				i++
				continue
			}
			rep.WriteByte(c)
			i++
			rep.WriteByte(val[i])
			continue
		}
		if c == '/' {
			break
		}
		rep.WriteByte(c)
	}
	if pat.Len() == 0 {
		return nil, false
	}
	if _, err := compileRuleRegexp(pat.String(), "(?i)"); err != nil {
		return nil, false
	}
	// AdGuard 用 \1 表示反向引用，Go 的 ReplaceAll 认 ${1}，这里做一次转换。
	repl := regexp.MustCompile(`\\([0-9])`).ReplaceAllString(rep.String(), `${$1}`)
	return &Replace{Src: pat.String(), Repl: repl}, true
}

func splitPipeList(v string) []string {
	// 正则中的 | 不是分隔符，$removeparam=/a|b/ 必须保持完整。
	var out []string
	var buf strings.Builder
	inRe, esc := false, false
	for _, c := range v {
		if esc {
			buf.WriteRune(c)
			esc = false
			continue
		}
		switch c {
		case '\\':
			buf.WriteRune(c)
			esc = true
		case '/':
			inRe = !inRe
			buf.WriteRune(c)
		case '|':
			if inRe {
				buf.WriteRune(c)
				continue
			}
			if t := strings.TrimSpace(buf.String()); t != "" {
				out = append(out, t)
			}
			buf.Reset()
		default:
			buf.WriteRune(c)
		}
	}
	if t := strings.TrimSpace(buf.String()); t != "" {
		out = append(out, t)
	}
	return out
}

// isModifier 判断该规则是否只做改写（不直接阻断）。
func (r *NetRule) isModifier() bool {
	return r.Replace != nil || r.URLTransform != nil || r.Redirect != "" ||
		len(r.RemoveParams) > 0 || len(r.RemoveCookies) > 0 || len(r.RemoveReqHdr) > 0 ||
		len(r.RemoveRespHdr) > 0 || len(r.SetRespHdr) > 0 ||
		len(r.JSONPrune) > 0 || len(r.HLS) > 0 ||
		r.CSP != "" || r.Permissions != "" || r.InlineScript || r.InlineFont ||
		r.StripSetCookie || r.WebRTC
}

func normalizeResource(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "abp-resource:")
	switch v {
	case "noop-js", "noop.js":
		return "blank-js"
	case "noop-css", "noop.css":
		return "blank-css"
	case "noop-html", "noop.html":
		return "blank-html"
	case "noop.txt", "noop.text":
		return "blank-txt"
	case "noop.gif", "1x1.gif", "1x1-transparent.gif":
		return "1x1.gif"
	}
	return v
}

// wildRegexp 包装编译后的正则。regexp.Regexp 没有导出字段，不能直接 gob 序列化；
// 这里按正则源码存取，快照加载后自动重新编译。
type wildRegexp struct {
	re *regexp.Regexp
}

func (w *wildRegexp) MatchString(s string) bool {
	return w != nil && w.re != nil && w.re.MatchString(s)
}

func (w *wildRegexp) GobEncode() ([]byte, error) {
	if w == nil || w.re == nil {
		return nil, nil
	}
	return []byte(w.re.String()), nil
}

func (w *wildRegexp) GobDecode(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	re, err := compileRuleRegexp(string(b), "")
	if err != nil {
		return err
	}
	w.re = re
	return nil
}

// NetRule 是一条网络过滤规则。Host 为空时按 Sub / Wild 在整条 URL 上匹配。
// NetRuleOptions 保存稀疏修饰符。绝大多数订阅规则只有 host/path 和类型
// 掩码，不必为十几种空 slice 各支付 24 字节。所有无扩展规则共享
// emptyNetRuleOptions；只有真正写入扩展字段时才分配独立结构。
type NetRuleOptions struct {
	Methods         []string // $method=GET|POST
	MethodsNeg      []string
	DomainsPos      []string // $domain= 允许的页面域名
	DomainsNeg      []string // $domain=~ 排除的页面域名
	DomainsRegex    []string
	DomainsRegexNeg []string
	Replace         *Replace // AdGuard $replace=/re/str/
	RemoveParams    []string
	RemoveCookies   []string
	RemoveReqHdr    []string
	RemoveRespHdr   []string
	SetRespHdr      []string
	JSONPrune       []string
	HLS             []HLSRule
	CSP             string
	Permissions     string
	URLTransform    *Replace
	InlineScript    bool
	InlineFont      bool
	ToPos           []string
	ToNeg           []string
	StripSetCookie  bool
	SetCookieNames  []string
	WebRTC          bool
	DenyAllow       []string
}

var emptyNetRuleOptions = &NetRuleOptions{}

type NetRule struct {
	Index        int
	Src          string
	Exception    bool
	Important    bool
	MatchCase    bool
	ThirdParty   int8 // 0 不限，1 仅第三方，2 仅第一方
	TypeMask     uint16
	TypeNeg      uint16 // $~script 这类排除位
	Host         string
	HostWild     bool // host 带 *，不能导出为 SNI 精确阻断
	PathSub      string
	PathStart    bool
	PathRe       *wildRegexp
	Sub          string
	SubLow       string
	Wild         *wildRegexp
	Redirect     string
	RedirectOnly bool
	SNI          bool // $sni：导出为 TLS 握手前精确 host 阻断
	*NetRuleOptions
}

func (r *NetRule) ensureOptions() {
	if r.NetRuleOptions == nil || r.NetRuleOptions == emptyNetRuleOptions {
		r.NetRuleOptions = &NetRuleOptions{}
	}
}

// hasPageScopeAction 判断规则是否带有"页面域作用域下对全部请求生效"的动作类
// 修饰符（$csp / $permissions / $cookie / $removeparam / $set-cookie / $header /
// $replace / $urltransform / $jsonprune）。资源类型、$domain 之外的纯类型规则不算。
func (r *NetRule) hasPageScopeAction() bool {
	if r.CSP != "" || r.Permissions != "" {
		return true
	}
	if r.Replace != nil || r.URLTransform != nil {
		return true
	}
	if len(r.RemoveCookies) > 0 || len(r.RemoveParams) > 0 || r.StripSetCookie {
		return true
	}
	if len(r.JSONPrune) > 0 {
		return true
	}
	if len(r.RemoveReqHdr) > 0 || len(r.RemoveRespHdr) > 0 || len(r.SetRespHdr) > 0 {
		return true
	}
	return false
}

func netOptionNeedsExtras(key string) bool {
	switch key {
	case "domain", "from", "denyallow", "method", "replace", "removeparam", "cookie",
		"header", "removeheader", "hls", "jsonprune", "csp", "permissions", "urltransform",
		"inline-script", "inline-font", "to", "set-cookie", "webrtc":
		return true
	default:
		return false
	}
}

// urlInfo 是每次匹配前预解析的信息，避免逐条规则重复解析。
type urlInfo struct {
	host    string
	aliases []string // CNAME 链别名（小写、去尾点）
	path    string   // path + query
	full    string
	low     string // 小写 full
}

func newURLInfo(host, raw string) *urlInfo {
	return newURLInfoAliases(host, raw, nil)
}

func newURLInfoAliases(host, raw string, aliases []string) *urlInfo {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	var al []string
	for _, a := range aliases {
		a = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
		if a != "" && a != h {
			al = append(al, a)
		}
	}
	u := &urlInfo{host: h, aliases: al, full: raw, low: strings.ToLower(raw)}
	if pu, err := url.Parse(raw); err == nil {
		u.path = pu.RequestURI()
		if pu.Host != "" {
			u.host = strings.ToLower(strings.TrimSuffix(pu.Hostname(), "."))
		}
	}
	return u
}

// 可注册域名（带一个通配的二级 TLD 处理），用于判断第一方/第三方。
var secondLevel = map[string]bool{
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"co.uk": true, "org.uk": true, "com.au": true, "co.jp": true, "com.hk": true,
	"com.tw": true, "com.sg": true, "co.kr": true,
}

func registrable(host string) string {
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if secondLevel[last2] && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

func suffixHit(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func (r *NetRule) typeOK(mask uint16) bool {
	if mask == 0 {
		// 没有 Sec-Fetch-Dest 的应用流量无法判断资源类型。带 $script/$image
		// 的规则若在这里直接放行会退化成“对所有资源生效”，造成过度拦截；
		// 只让无类型约束的规则继续匹配。
		return r.TypeMask == 0 && r.TypeNeg == 0
	}
	if r.TypeNeg&mask != 0 {
		return false
	}
	if r.TypeMask == 0 {
		return true
	}
	return r.TypeMask&mask != 0
}

func (r *NetRule) methodOK(method string) bool {
	if method == "" || (len(r.Methods) == 0 && len(r.MethodsNeg) == 0) {
		return true
	}
	m := strings.ToUpper(method)
	for _, x := range r.MethodsNeg {
		if x == m {
			return false
		}
	}
	if len(r.Methods) == 0 {
		return true
	}
	for _, x := range r.Methods {
		if x == m {
			return true
		}
	}
	return false
}

func (r *NetRule) domainOK(pageHost string) bool {
	if len(r.DomainsPos) == 0 && len(r.DomainsNeg) == 0 &&
		len(r.DomainsRegex) == 0 && len(r.DomainsRegexNeg) == 0 {
		return true
	}
	for _, d := range r.DomainsNeg {
		if suffixHit(pageHost, d) {
			return false
		}
	}
	for _, expr := range r.DomainsRegexNeg {
		if domainRegexHit(expr, pageHost) {
			return false
		}
	}
	if len(r.DomainsPos) == 0 && len(r.DomainsRegex) == 0 {
		return true
	}
	for _, d := range r.DomainsPos {
		if suffixHit(pageHost, d) {
			return true
		}
	}
	for _, expr := range r.DomainsRegex {
		if domainRegexHit(expr, pageHost) {
			return true
		}
	}
	return false
}

var domainRegexCache sync.Map // expr -> *regexp.Regexp

func domainRegexHit(expr, host string) bool {
	if expr == "" {
		return false
	}
	if v, ok := domainRegexCache.Load(expr); ok {
		re, _ := v.(*regexp.Regexp)
		return re != nil && re.MatchString(host)
	}
	re, err := compileRuleRegexp(expr, "(?i)")
	if err != nil {
		domainRegexCache.Store(expr, (*regexp.Regexp)(nil))
		return false
	}
	domainRegexCache.Store(expr, re)
	return re.MatchString(host)
}

func (r *NetRule) thirdPartyOK(pageHost, host string) bool {
	if r.ThirdParty == 0 {
		return true
	}
	if pageHost == "" {
		// 页面域未知（无 Referer、App 直连、Service Worker）时，既不能证明是第三方，
		// 也不能证明是第一方，两种语义都必须判不成立。旧逻辑返回 ThirdParty==2
		// 即“第一方成立”，让 `/assets/jquery/api100.js?type=$~3p` 这类没有 host
		// 限定的路径规则在任意站点的直连请求上命中，v.qq.com 的 api100.js 被 403，
		// 播放器脚本缺失、页面白屏。与 Rust 侧 third_party_ok 保持同一口径。
		return false
	}
	third := registrable(pageHost) != registrable(host)
	if r.ThirdParty == 1 {
		return third
	}
	return !third
}

// noteWebRTC 记录 $webrtc 规则涉及的页面域名；例外规则写入排除表。
func (s *Set) noteWebRTC(r *NetRule) {
	if !r.WebRTC {
		return
	}
	if r.Exception {
		for _, d := range r.DomainsPos {
			s.webrtcExcept[d] = true
		}
		return
	}
	if len(r.DomainsPos) == 0 {
		s.webrtcAll = true
		return
	}
	for _, d := range r.DomainsPos {
		s.webrtcPages[d] = true
	}
}

// WebRTCFor 报告该页面是否需要注入 nowebrtc 包装。
func (s *Set) WebRTCFor(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suf := range hostSuffixes(host) {
		if s.webrtcExcept[suf] {
			return false
		}
	}
	if s.webrtcAll {
		return true
	}
	for _, suf := range hostSuffixes(host) {
		if s.webrtcPages[suf] {
			return true
		}
	}
	return false
}

func hostAnyHit(host string, aliases []string, domain string) bool {
	if hostHit(host, domain) {
		return true
	}
	for _, a := range aliases {
		if hostHit(a, domain) {
			return true
		}
	}
	return false
}

// hostHit 支持 || 规则里的 label 级 host 通配，例如
// v*-reading-video*.qznovelvod.com。没有 * 时仍走原来的后缀快速路径。
func hostHit(host, pattern string) bool {
	if host == "" || pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return suffixHit(host, pattern)
	}
	hl := strings.Split(host, ".")
	pl := strings.Split(pattern, ".")
	if len(pl) > len(hl) {
		return false
	}
	off := len(hl) - len(pl)
	for i, p := range pl {
		if !wildcardLabel(p, hl[off+i]) {
			return false
		}
	}
	return true
}

// toOK 实现 AdGuard $to：限制请求实际访问的目标域名。
// 全为 ~ 排除时只做排除；存在白名单时必须命中其中一个。
func (r *NetRule) toOK(host string, aliases []string) bool {
	if len(r.ToPos) == 0 && len(r.ToNeg) == 0 {
		return true
	}
	for _, d := range r.ToNeg {
		if hostAnyHit(host, aliases, d) {
			return false
		}
	}
	if len(r.ToPos) == 0 {
		return true
	}
	for _, d := range r.ToPos {
		if hostAnyHit(host, aliases, d) {
			return true
		}
	}
	return false
}

// mediaLikeURL 用路径/查询做 $mp4 的兜底媒体判断。红果广告分片常是
// /video/tos/... 这类无扩展名地址，不能只靠后缀。
func mediaLikeURL(u *urlInfo) bool {
	p := strings.ToLower(u.path)
	for _, suf := range []string{".mp4", ".m4v", ".mov", ".webm", ".mkv", ".flv", ".ts", ".m3u8", ".mpd", ".m4s", ".aac", ".m4a", ".mp3"} {
		if strings.HasSuffix(p, suf) || strings.Contains(p, suf+"?") {
			return true
		}
	}
	for _, marker := range []string{"/video/", "/videos/", "/tos/", "/obj/", "mime_type=video", "content_type=video", "format=mp4", "video%2f"} {
		if strings.Contains(p, marker) {
			return true
		}
	}
	return false
}

// matches 判断单条网络规则。$mp4 是“返回空白视频”的重定向动作，
// 不是扩展名过滤器；这里给它加媒体门控，避免 host-only 规则误伤 JSON/API。
func (r *NetRule) matches(u *urlInfo, pageHost string, mask uint16, method string) bool {
	// 但对 host-only 规则必须加媒体门控：有 Sec-Fetch-Dest=video/audio 直接放行，
	// 否则只在路径/查询像媒体时命中，避免把同 host 的 JSON/API 重定向成空视频。
	if r.Redirect == "blank-mp4" && mask&TypeMedia == 0 && !mediaLikeURL(u) {
		return false
	}
	if !r.typeOK(mask) || !r.methodOK(method) || !r.domainOK(pageHost) || !r.thirdPartyOK(pageHost, u.host) || !r.toOK(u.host, u.aliases) {
		return false
	}
	for _, d := range r.DenyAllow {
		if hostAnyHit(u.host, u.aliases, d) {
			return false
		}
	}
	if r.Wild != nil {
		target := u.low
		if r.MatchCase {
			target = u.full
		}
		return r.Wild.MatchString(target)
	}
	if r.Host != "" {
		if !hostAnyHit(u.host, u.aliases, r.Host) {
			return false
		}
		if r.PathRe != nil {
			hay := u.path
			if r.MatchCase {
				return r.PathRe.MatchString(hay)
			}
			return r.PathRe.MatchString(strings.ToLower(hay))
		}
		if r.PathSub == "" {
			return true
		}
		hay := u.path
		needle := r.PathSub
		if !r.MatchCase {
			hay = strings.ToLower(hay)
			needle = strings.ToLower(needle)
		}
		if r.PathStart {
			return strings.HasPrefix(hay, needle)
		}
		return strings.Contains(hay, needle)
	}
	if r.Sub != "" {
		hay, needle := u.low, r.SubLow
		if needle == "" {
			needle = strings.ToLower(r.Sub)
		}
		if r.MatchCase {
			hay, needle = u.full, r.Sub
		}
		return strings.Contains(hay, needle)
	}
	return false
}

// splitDomainValue 按 | 拆分 $domain，但不拆分 /regex/ 内部的 |。
func splitDomainValue(s string) []string {
	var out []string
	var b strings.Builder
	inRe := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			b.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' {
			b.WriteByte(c)
			esc = true
			continue
		}
		if c == '/' {
			inRe = !inRe
			b.WriteByte(c)
			continue
		}
		if c == '|' && !inRe {
			if v := strings.TrimSpace(b.String()); v != "" {
				out = append(out, v)
			}
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	if v := strings.TrimSpace(b.String()); v != "" {
		out = append(out, v)
	}
	return out
}

// splitOpts 按逗号切分修饰符，但跳过 $replace=/re/str/ 里的逗号与正则花括号。
func splitOpts(s string) []string {
	var out []string
	var b strings.Builder
	reSlashes := 0 // 进入正则后已消费的未转义斜杠数：1=模式内，2=替换段
	depth := 0
	prev := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			b.WriteByte(c)
			i++
			b.WriteByte(s[i])
			prev = s[i]
			continue
		}
		if c == '/' {
			if prev == '=' {
				reSlashes = 1
			} else if reSlashes == 1 {
				reSlashes = 2
			} else if reSlashes == 2 {
				reSlashes = 0
			}
		}
		if c == '{' {
			depth++
		}
		if c == '}' && depth > 0 {
			depth--
		}
		// $hls=/regex/ 只有一个正则段，第二个未转义斜杠就是值的结尾；
		// 后面紧跟 ,domain=... 时必须切分，否则 domain 会被吞进 hls 值。
		hlsRegexEnd := reSlashes == 2 && strings.HasPrefix(strings.TrimSpace(b.String()), "hls=/")
		// $csp / $permissions 的值本身含逗号；只有后面紧跟 page-domain
		// 选项时才切分，否则会把合法的 CSP 指令列表切坏。
		softValue := false
		if v := strings.ToLower(strings.TrimSpace(b.String())); strings.HasPrefix(v, "csp=") || strings.HasPrefix(v, "permissions=") {
			softValue = true
		}
		if c == ',' && depth == 0 && softValue {
			next := strings.ToLower(strings.TrimSpace(s[i+1:]))
			// badfilter 是修饰符，不是 CSP 指令。`$csp=…,badfilter` 若不在这里
			// 切分，badfilter 会被吞进 csp 值，Finalize 的 badfilterKey 与
			// normRuleKey 对不上，导致撤销失败（双架构计数漂移）。
			nextIsBadfilter := next == "badfilter" || strings.HasPrefix(next, "badfilter,") ||
				next == "~badfilter" || strings.HasPrefix(next, "~badfilter,")
			if !strings.HasPrefix(next, "domain=") && !strings.HasPrefix(next, "~domain=") &&
				!strings.HasPrefix(next, "from=") && !strings.HasPrefix(next, "~from=") &&
				!nextIsBadfilter {
				b.WriteByte(c)
				prev = c
				continue
			}
		}
		if c == ',' && depth == 0 && (reSlashes == 0 || hlsRegexEnd) {
			out = append(out, strings.TrimSpace(b.String()))
			b.Reset()
			prev = 0
			reSlashes = 0
			continue
		}
		b.WriteByte(c)
		prev = c
	}
	if v := strings.TrimSpace(b.String()); v != "" {
		out = append(out, v)
	}
	return out
}

// parseNetRule 解析一条 ABP / uBO / AdGuard 网络规则；不支持的写法返回 nil。
// findNetOptionStart 找到真正的修饰符起点。正则规则里的 `$` 是行尾锚点，
// 不能当成 `$script` / `$domain=` 的分隔符；只有 `$` 后面确实是一条修饰符
// 列表时才切分。`$replace=/a$/b/` 的 `$` 在值里，但第一个 `$replace` 已经
// 命中，所以不会继续往后扫描。
func findNetOptionStart(s string) (int, string) {
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		rest := s[i+1:]
		if looksLikeNetOptionList(rest) {
			return i, rest
		}
	}
	return -1, ""
}

// compileRuleRegexp 统一编译规则正则。RE2 不接受 \/ 转义，
// 而订阅里常见 `https:\/\/...` 的 JavaScript 风格转义；这里把 \/ 还原成 /，
// 语义不变，但避免整条规则因为正则编译失败被静默丢弃。
func compileRuleRegexp(expr, flags string) (*regexp.Regexp, error) {
	expr = strings.ReplaceAll(expr, `\/`, `/`)
	return regexp.Compile(flags + strings.ReplaceAll(expr, `\/`, `/`))
}

func looksLikeNetOptionList(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	first := s
	if i := strings.IndexByte(first, ','); i >= 0 {
		first = first[:i]
	}
	if i := strings.IndexByte(first, '='); i >= 0 {
		first = first[:i]
	}
	first = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(first), "~"))
	if len(first) < 2 {
		return false
	}
	if !(first[0] >= 'a' && first[0] <= 'z' || first[0] >= 'A' && first[0] <= 'Z' ||
		first == "3p" || first == "1p") {
		return false
	}
	for _, r := range first {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func parseNetRule(line string) (*NetRule, bool) {
	exception := false
	body := line
	if strings.HasPrefix(body, "@@") {
		exception = true
		body = body[2:]
	}

	opts := ""
	if i, rest := findNetOptionStart(body); i >= 0 {
		opts = rest
		body = body[:i]
	}

	r := &NetRule{Src: line, Exception: exception, NetRuleOptions: emptyNetRuleOptions}
	supported := 0
	unsupported := 0

	if opts != "" {
		for _, raw := range splitOpts(opts) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			neg := false
			if strings.HasPrefix(raw, "~") {
				neg = true
				raw = raw[1:]
			}
			key, val := raw, ""
			if i := strings.Index(raw, "="); i >= 0 {
				key, val = raw[:i], raw[i+1:]
			}
			key = strings.ToLower(strings.TrimSpace(key))
			if netOptionNeedsExtras(key) {
				r.ensureOptions()
			}
			switch key {
			case "third-party", "3p":
				if neg {
					r.ThirdParty = 2
				} else {
					r.ThirdParty = 1
				}
				supported++
			case "first-party", "1p":
				if neg {
					r.ThirdParty = 1
				} else {
					r.ThirdParty = 2
				}
				supported++
			case "important":
				r.Important = !neg
				supported++
			case "match-case":
				r.MatchCase = !neg
				supported++
			case "domain", "from":
				for _, d := range splitDomainValue(val) {
					d = strings.TrimSpace(d)
					neg := false
					if strings.HasPrefix(d, "~") {
						neg = true
						d = strings.TrimSpace(d[1:])
					}
					if strings.HasPrefix(d, "/") && strings.HasSuffix(d, "/") && len(d) > 2 {
						expr := d[1 : len(d)-1]
						if _, err := compileRuleRegexp(expr, "(?i)"); err != nil {
							return nil, true
						}
						if neg {
							r.DomainsRegexNeg = append(r.DomainsRegexNeg, expr)
						} else {
							r.DomainsRegex = append(r.DomainsRegex, expr)
						}
						continue
					}
					d = strings.ToLower(strings.Trim(d, "."))
					if d == "" {
						continue
					}
					if neg {
						if dd := strings.Trim(d, "."); isDomain(dd) {
							r.DomainsNeg = append(r.DomainsNeg, dd)
						}
					} else if isDomain(d) {
						r.DomainsPos = append(r.DomainsPos, d)
					}
				}
				supported++
			case "denyallow":
				for _, d := range strings.Split(val, "|") {
					if dd := strings.Trim(strings.ToLower(d), "."); isDomain(dd) {
						r.DenyAllow = append(r.DenyAllow, dd)
					}
				}
				supported++
			case "badfilter":
				return nil, false
			case "method":
				for _, m := range strings.Split(val, "|") {
					m = strings.ToUpper(strings.TrimSpace(m))
					if m == "" {
						continue
					}
					if neg {
						r.MethodsNeg = append(r.MethodsNeg, m)
					} else {
						r.Methods = append(r.Methods, m)
					}
				}
				supported++
			case "replace":
				if rp, ok := parseReplace(val); ok {
					r.Replace = rp
					supported++
				} else {
					unsupported++
				}
			case "redirect", "redirect-rule", "rewrite":
				r.Redirect = normalizeResource(val)
				if r.Redirect == "" {
					r.Redirect = "blank-js"
				}
				r.RedirectOnly = key == "redirect-rule"
				supported++
			case "empty":
				r.Redirect = "empty"
				supported++
			case "removeparam":
				// 无值表示删掉全部查询参数；"*" 是跨 Go/Rust 的统一标记。
				if val == "" {
					r.RemoveParams = []string{"*"}
				} else {
					r.RemoveParams = splitPipeList(val)
				}
				if len(r.RemoveParams) > 0 {
					supported++
				} else {
					unsupported++
				}
			case "cookie":
				if val == "" {
					r.RemoveCookies = []string{"*"}
				} else {
					r.RemoveCookies = splitPipeList(val)
				}
				if len(r.RemoveCookies) > 0 {
					supported++
				} else {
					unsupported++
				}
			case "header", "removeheader":
				if val == "" {
					unsupported++
					continue
				}
				// 支持 request:name / response:name / response:name:value。
				// 不带前缀时保持历史行为：当作响应头删除。
				parts := strings.SplitN(val, ":", 3)
				target := "response"
				if len(parts) > 1 {
					switch strings.ToLower(strings.TrimSpace(parts[0])) {
					case "request":
						target = "request"
						parts = parts[1:]
					case "response":
						parts = parts[1:]
					}
				}
				name := strings.TrimSpace(parts[0])
				value := ""
				if len(parts) > 1 && target == "response" && key == "header" {
					value = parts[1]
				}
				if name == "" {
					unsupported++
					continue
				}
				if target == "request" {
					r.RemoveReqHdr = append(r.RemoveReqHdr, name)
				} else if value != "" {
					r.SetRespHdr = append(r.SetRespHdr, name+":"+value)
				} else {
					r.RemoveRespHdr = append(r.RemoveRespHdr, name)
				}
				supported++
			case "hls":
				if val != "" && !exception {
					if h, ok := ParseHLSSpec(val); ok {
						r.HLS = append(r.HLS, h)
						supported++
					} else {
						unsupported++
					}
				} else {
					unsupported++
				}
			case "jsonprune":
				if val != "" && !exception {
					r.JSONPrune = append(r.JSONPrune, unescapeJSONPath(val))
					supported++
				} else {
					unsupported++
				}
			case "csp":
				if val != "" {
					r.CSP = val
					supported++
				} else {
					unsupported++
				}
			case "permissions":
				if val != "" {
					r.Permissions = val
					supported++
				} else {
					unsupported++
				}
			case "urltransform":
				if rp, ok := parseReplace(val); ok {
					r.URLTransform = rp
					supported++
				} else {
					unsupported++
				}
			case "mp4":
				r.Redirect = "blank-mp4"
				supported++
			case "sni":
				// $sni 是 NetSanitizer 的握手前精确 host 标记，不改变 URL 层阻断；
				// 只有纯 host 锚点才会被 Set.SNIMatch 导出。
				r.SNI = true
				supported++
			case "inline-script":
				r.InlineScript = true
				supported++
			case "inline-font":
				r.InlineFont = true
				supported++
			case "to":
				for _, d := range strings.Split(val, "|") {
					d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
					if d == "" {
						continue
					}
					neg := strings.HasPrefix(d, "~")
					d = strings.TrimPrefix(d, "~")
					if !isDomain(d) {
						continue
					}
					if neg {
						r.ToNeg = append(r.ToNeg, d)
					} else {
						r.ToPos = append(r.ToPos, d)
					}
				}
				if len(r.ToPos) == 0 && len(r.ToNeg) == 0 {
					unsupported++
				} else {
					supported++
				}
			case "all":
				r.TypeMask |= allTypes
				supported++
			case "set-cookie":
				r.StripSetCookie = true
				if val != "" {
					r.SetCookieNames = splitPipeList(val)
				}
				supported++
			case "webrtc":
				r.WebRTC = true
				supported++
			case "app":
				// AdGuard `$app=<包名>`：路由器侧无法判定客户端包名。
				// 必须整条丢弃，不能"忽略作用域"——`|http$app=com.rock.gota` 这类
				// 规则一旦退化成纯 `|http` 前缀，会把所有 http/https 请求全部拦死
				// （实测 220/220 DNS 查询被 NXDOMAIN、web 全断）。例外同上丢弃。
				_ = appScopeDrop.Load()
				_ = exception
				unsupported++
			default:
				if mask, ok := typeNames[key]; ok {
					if neg {
						r.TypeNeg |= mask
					} else {
						r.TypeMask |= mask
					}
					supported++
					continue
				}
				// 未知修饰符：保守丢弃整条规则
				unsupported++
			}
		}
	}
	// 只要包含任何未知/不支持的修饰符，就整条丢弃。旧逻辑在“至少一个
	// 已知修饰符”时仍保留规则，导致 unsupported 条件被忽略而过拦截。
	if unsupported > 0 {
		return nil, true // 已知不支持，静默跳过
	}

	body = strings.TrimSpace(body)
	if body == "" {
		// AdGuard 允许"无 pattern、全靠 $domain= 定作用域"的修饰符规则，
		// 例如 `$csp=…,domain=kinox.to`、`$cookie=__adblocker,domain=slate.com`。
		// 语义是"在这些页面域里对所有请求生效"。只接受请求/响应动作类修饰符；
		// 资源类型列表类（`$image,script,…,domain=x`）照搬会打死整站，继续丢弃。
		if exception || r.TypeMask != 0 || r.TypeNeg != 0 {
			return nil, true
		}
		if len(r.DomainsPos) == 0 && len(r.DomainsNeg) == 0 && len(r.DomainsRegex) == 0 {
			return nil, true
		}
		// $webrtc 是页面级 WebRTC 开关（对 Rust 对齐）：纯 `$webrtc,domain=…`
		// 虽不是请求/响应动作，但要收下并走 noteWebRTC，避免双架构对这类
		// 合法规则一边丢弃一边生效。
		if !r.hasPageScopeAction() && !r.WebRTC {
			return nil, true
		}
		return r, true
	}

	// ||example.com^path：锚定域名
	if strings.HasPrefix(body, "||") {
		rest := body[2:]
		// `||*.example.com^` 只表示“该域名及其子域”，Go 的域名后缀匹配天然覆盖
		// 基域和子域，因此去掉前导 `*.`，避免 Host 里带 `*` 导致永远匹配不到。
		wildHost := strings.HasPrefix(rest, "*.")
		rest = strings.TrimPrefix(rest, "*.")
		cut := len(rest)
		for i, c := range rest {
			// 域名标签内部的 * 属于 host 通配（p*-ad-sign），不能在第一个 *
			// 处截断，否则 p6/p9 会变成 host=p 后直接丢弃。
			if c == '^' || c == '/' {
				cut = i
				break
			}
		}
		host := strings.ToLower(rest[:cut])
		tail := rest[cut:]
		if strings.HasPrefix(tail, "^") {
			tail = tail[1:]
		}
		if host == "" {
			return nil, true
		}
		host = strings.Trim(host, ".")
		if !isDomain(host) {
			return nil, true
		}
		r.Host = host
		r.HostWild = wildHost || strings.Contains(host, "*")
		if tail != "" {
			// tail 保留开头的 /。以前把它剥掉再写 PathSub，导致
			// ||example.com/ads 变成 Contains("ads")，会误中 /downloads。
			r.PathStart = strings.HasPrefix(tail, "/")
			if strings.Contains(tail, "*") {
				expr := regexp.QuoteMeta(tail)
				expr = strings.ReplaceAll(expr, `\*`, ".*")
				if r.PathStart {
					expr = "^" + expr
				}
				flags := "(?i)"
				if r.MatchCase {
					flags = ""
				}
				if re, err := compileRuleRegexp(expr, flags); err == nil {
					r.PathRe = &wildRegexp{re: re}
				}
			} else {
				r.PathSub = tail
			}
		}
		return r, true
	}

	// /regex/
	if strings.HasPrefix(body, "/") && strings.HasSuffix(body, "/") && len(body) > 2 {
		expr := body[1 : len(body)-1]
		flags := "(?i)"
		if r.MatchCase {
			flags = ""
		}
		if re, err := compileRuleRegexp(expr, flags); err == nil {
			r.Wild = &wildRegexp{re: re}
			return r, true
		}
		return nil, true
	}

	// |http:// 或 |https:// 开头的前缀规则
	if strings.HasPrefix(body, "|") {
		body = strings.TrimPrefix(body, "|")
	}
	if strings.Contains(body, "*") {
		expr := strings.ReplaceAll(regexp.QuoteMeta(body), `\*`, "(?:.*)")
		flags := "(?i)"
		if r.MatchCase {
			flags = ""
		}
		if re, err := compileRuleRegexp(expr, flags); err == nil {
			r.Wild = &wildRegexp{re: re}
			return r, true
		}
		return nil, true
	}

	// 纯域名（无修饰后缀）仍走域名表
	if strings.HasPrefix(body, "http://") || strings.HasPrefix(body, "https://") {
		r.Sub = body
		r.SubLow = strings.ToLower(body)
		return r, true
	}
	if isDomain(body) {
		r.Host = strings.ToLower(body)
		return r, true
	}
	r.Sub = body
	r.SubLow = strings.ToLower(body)
	return r, true
}
