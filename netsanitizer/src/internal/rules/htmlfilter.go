package rules

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// HTML 过滤（$$ / $@$）：在网络层直接删除命中的 DOM 节点。
// 只接受简单的复合选择器（tag/.class/#id/[attr] 与 AdGuard 专用伪类），
// 组合器与不支持的伪类整条跳过，避免误删整段页面。
//
// 1000 是“单站点交给侧车的候选选择器上限”：订阅里热门站点的 $$ 规则动辄
// 上千条，600 会截掉尾部规则，表现为“规则里明明有、页面上就是不删”。
// 侧车按 class/id 建索引，候选变多只影响建索引的一次成本（同一选择器集合
// 还有哈希缓存），不影响每个节点的匹配次数。
const maxHTMLRules = 1000

// HTML 选择器解析会编译 regexp；规则集加载后选择器字符串不再变化，
// 按字符串缓存解析结果，避免每个 HTML 页面把最多 600 条规则重新解析一遍。
var htmlSelCache sync.Map

func parseHTMLSelectorCached(sel string) (*htmlSelector, bool) {
	if v, ok := htmlSelCache.Load(sel); ok {
		x, _ := v.(*htmlSelector)
		return x, x != nil
	}
	x, ok := parseHTMLSelector(sel)
	if !ok {
		return nil, false
	}
	htmlSelCache.Store(sel, x)
	return x, true
}

func (s *Set) addHTMLFilter(line string, idx int, sep string, exc bool) bool {
	// 规则集加载期间可能追加 HTML 规则；清掉按 host 的选择器缓存，
	// 避免先访问过某个站点、后加载规则时继续用到旧结果。
	s.htmlSelHost.Reset()
	s.containerHost.Reset()
	s.htmlCacheMu.Lock()
	s.htmlCache = nil
	s.htmlCacheByte = 0
	s.htmlCacheMu.Unlock()

	hostPart := strings.TrimSpace(line[:idx])
	sel := strings.TrimSpace(line[idx+len(sep):])
	if sel == "" || len(sel) > 512 || strings.ContainsAny(sel, "{}") {
		return true
	}
	pos, neg := parseCosmeticHosts(hostPart)
	r := cssRule{Sel: sel, Pos: pos, Neg: neg}
	if exc {
		if len(pos) == 0 {
			s.htmlExcGen = append(s.htmlExcGen, r)
		} else {
			for _, d := range pos {
				s.htmlExcHost[d] = append(s.htmlExcHost[d], r)
			}
		}
		return true
	}
	if s.htmlCount >= maxHTMLRules {
		return true
	}
	if len(pos) == 0 {
		s.htmlGen = append(s.htmlGen, r)
	} else {
		for _, d := range pos {
			s.htmlHost[d] = append(s.htmlHost[d], r)
		}
	}
	s.htmlCount++
	return true
}

// CountHTML 返回已解析的 HTML 过滤规则数。
func (s *Set) CountHTML() int { return s.htmlCount }

func hostMatch(list []string, host string) bool {
	for _, d := range list {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (s *Set) htmlRulesFor(host string) []cssRule {
	out := make([]cssRule, 0, len(s.htmlGen)+8)
	for _, r := range s.htmlGen {
		if len(r.Neg) > 0 && hostMatch(r.Neg, host) {
			continue
		}
		out = append(out, r)
	}
	// htmlHost 的 key 是精确域名，按 host 的后缀逐级查表即可。
	// 旧实现每个 HTML 页面遍历 map 里全部域名，站点规则多时是固定大头。
	for start := 0; start < len(host); {
		if list, ok := s.htmlHost[host[start:]]; ok {
			out = append(out, list...)
		}
		i := strings.IndexByte(host[start:], '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	return out
}

func (s *Set) excludedHTML(host, sel string) bool {
	for _, r := range s.htmlExcGen {
		if r.Sel == sel && !hostMatch(r.Neg, host) {
			return true
		}
	}
	for start := 0; start < len(host); {
		if list, ok := s.htmlExcHost[host[start:]]; ok {
			for _, r := range list {
				if r.Sel == sel {
					return true
				}
			}
		}
		i := strings.IndexByte(host[start:], '.')
		if i < 0 {
			break
		}
		start += i + 1
	}
	return false
}

// htmlSelectorsFor 把该站点的 HTML 规则解析成选择器；结果按 host 缓存复用。
func (s *Set) htmlSelectorsFor(host string) []*htmlSelector {
	if s == nil || s.htmlCount == 0 {
		return nil
	}
	host = strings.ToLower(host)
	if v, ok := s.htmlSelHost.Get(host); ok {
		return v
	}

	rules := s.htmlRulesFor(host)
	sels := make([]*htmlSelector, 0, len(rules))
	for _, r := range rules {
		if s.excludedHTML(host, r.Sel) {
			continue
		}
		x, ok := parseHTMLSelectorCached(r.Sel)
		if !ok || !safeHTMLRemoveSelector(x) {
			continue
		}
		sels = append(sels, x)
	}
	// 缓存切片必须 cap==len：HTMLClean 会在调用方对 sels 追加 CSS 选择器，
	// 如果还有多余容量，append 会写进缓存底层数组，造成跨请求污染。
	if len(sels) < cap(sels) {
		sels = sels[:len(sels):len(sels)]
	}
	s.htmlSelHost.Put(host, sels)
	return sels
}

// HTMLFilter 删除该站点命中的 HTML 节点；未命中时返回原串。
func (s *Set) HTMLFilter(host, body string) (string, int, bool) {
	if s == nil || body == "" {
		return body, 0, false
	}
	// 非 UTF-8 页面（GBK/Shift-JIS 等，论坛站常见）不能过 x/net/html：
	// tokenizer 会把每个非法字节换成 U+FFFD，Render 出来的就是全页乱码，
	// 而响应头里的 charset 仍写着 gbk。
	if !utf8.ValidString(body) {
		return body, 0, false
	}
	sels := s.htmlSelectorsFor(host)
	if len(sels) == 0 {
		return body, 0, false
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return body, 0, false
	}
	removed := 0
	beforeN := countElements(doc)
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode {
				for _, x := range sels {
					if x.match(c) {
						n.RemoveChild(c)
						removed++
						c = nil
						break
					}
				}
			}
			if c != nil {
				walk(c)
			}
			c = next
		}
	}
	walk(doc)
	if removed == 0 {
		return body, 0, false
	}
	// 与 HTMLClean 相同的兜底：单页删除超过 256 个节点或超过总节点一半，
	// 说明规则过宽或选择器命中了骨架，整体放弃本次删除。
	if removed > 256 || (beforeN > 0 && removed*2 > beforeN) {
		return body, 0, false
	}
	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return body, 0, false
	}
	return buf.String(), removed, true
}

// DOMClean 是 HTML 层的通用广告容器识别：只删除 class/id 里带强广告语义、
// 且没有页面正文/播放器/搜索结果标记的小型节点。它比宽 CSS 隐藏更安全，
// 因为删除发生在解析后的 DOM 上，不会因为选择器命中的是整页骨架而把正文清空。
func (s *Set) DOMClean(body string) (string, int, bool) {
	if s == nil || body == "" {
		return body, 0, false
	}
	if !utf8.ValidString(body) {
		return body, 0, false
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return body, 0, false
	}
	removed := 0
	beforeN := countElements(doc)
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode && domAdNodeV2(c, "") {
				n.RemoveChild(c)
				removed++
				c = nil
			}
			if c != nil {
				walk(c)
			}
			c = next
		}
	}
	walk(doc)
	if removed == 0 {
		return body, 0, false
	}
	if removed > 256 || (beforeN > 0 && removed*2 > beforeN) {
		return body, 0, false
	}
	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return body, 0, false
	}
	return buf.String(), removed, true
}

// CSSSelectorsFor 返回该站点 CSS 规则中可用于 DOM 删除的简单选择器。
// CSS 规则数量很大，这里只接受 parseHTMLSelector 支持的简单选择器；:has、
// 组合器、属性比较等复杂规则继续留在 CSS 注入层，不参与删除。
// 同时复用 cssFor 的 #@# 例外、unsafePageHide 骨架保护与域名启用/禁用逻辑。
const maxCSSRemoveRules = 600

func (s *Set) CSSSelectorsFor(host string) []*htmlSelector {
	if s == nil {
		return nil
	}
	gen, site := s.cssFor(strings.ToLower(strings.TrimSuffix(host, ".")))
	if len(gen)+len(site) == 0 {
		return nil
	}
	out := make([]*htmlSelector, 0, maxCSSRemoveRules)
	for _, sel := range append(gen, site...) {
		if len(out) >= maxCSSRemoveRules {
			break
		}
		x, ok := parseHTMLSelectorCached(sel)
		if !ok || !safeCSSRemoveSelector(x) {
			continue
		}
		dup := false
		for _, y := range out {
			if y == x {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, x)
		}
	}
	return out
}

// safeHTMLRemoveSelector 挡住 $$ 规则里直接命中页面骨架/正文/表单的过宽选择器。
// $$ 是显式删除规则，仍然保留没有广告语义的站点选择器；只拒绝结构标签和
// 受保护语义，避免列表里的旧规则把正文整块删掉。
func safeHTMLRemoveSelector(x *htmlSelector) bool {
	if x == nil {
		return false
	}
	switch x.tag {
	case "html", "head", "body", "main", "article", "nav", "header", "footer",
		"aside", "form", "section", "table", "ul", "li", "div", "span", "a",
		"img", "input", "button", "select", "textarea", "iframe", "video",
		"audio", "canvas", "svg":
		if x.tag == "html" || x.tag == "head" || x.tag == "body" ||
			x.tag == "main" || x.tag == "article" || x.tag == "nav" ||
			x.tag == "header" || x.tag == "footer" || x.tag == "aside" ||
			x.tag == "form" || x.tag == "section" {
			return false
		}
		// 裸 div/span/a 等没有 class/id/属性/文本条件时不删；div.ad 这类仍允许。
		if x.tag == "div" || x.tag == "span" || x.tag == "a" || x.tag == "img" ||
			x.tag == "input" || x.tag == "button" || x.tag == "select" ||
			x.tag == "textarea" || x.tag == "iframe" || x.tag == "video" ||
			x.tag == "audio" || x.tag == "canvas" || x.tag == "svg" ||
			x.tag == "table" || x.tag == "ul" || x.tag == "li" {
			if !htmlSelectorSpecific(x) {
				return false
			}
		}
	}
	if x.id != "" && protectedDOMToken(x.id) && !htmlSelectorAdSignal(x) {
		return false
	}
	for _, c := range x.classes {
		if protectedDOMToken(c) && !htmlSelectorAdSignal(x) {
			return false
		}
	}
	for _, v := range x.attrs {
		if protectedDOMToken(v) && !htmlSelectorAdSignal(x) {
			return false
		}
	}
	for _, op := range x.attrOps {
		if protectedDOMToken(op.val) && !htmlSelectorAdSignal(x) {
			return false
		}
	}
	return htmlSelectorSpecific(x)
}

func htmlSelectorSpecific(x *htmlSelector) bool {
	if x == nil {
		return false
	}
	if x.id != "" || len(x.classes) > 0 || len(x.contains) > 0 || len(x.texts) > 0 || len(x.attrOps) > 0 {
		return true
	}
	for k, v := range x.attrs {
		if v != "\x00" || (k != "class" && k != "style") {
			return true
		}
	}
	return false
}

// htmlSelectorAdSignal 判断简单选择器是否带广告语义。CSS 规则用于 DOM 删除
// 时必须至少有一个明确广告信号；没有广告 token 的 .foo/.item 只保留在
// CSS 注入层做 display:none，不从 DOM 里物理删除。
func htmlSelectorAdSignal(x *htmlSelector) bool {
	if x == nil {
		return false
	}
	if hasAdToken(x.id) {
		return true
	}
	for _, c := range x.classes {
		if hasAdToken(c) {
			return true
		}
	}
	for k, v := range x.attrs {
		if hasAdToken(k) || hasAdToken(v) {
			return true
		}
	}
	for _, op := range x.attrOps {
		if hasAdToken(op.key) || hasAdToken(op.val) || hasTrackingMarker(op.val) {
			return true
		}
	}
	return false
}

func safeCSSRemoveSelector(x *htmlSelector) bool {
	if x == nil {
		return false
	}
	switch x.tag {
	case "html", "head", "body", "main", "article":
		return false
	}
	if x.id != "" && protectedDOMToken(x.id) {
		return false
	}
	for _, c := range x.classes {
		if protectedDOMToken(c) {
			return false
		}
	}
	for _, v := range x.attrs {
		if protectedDOMToken(v) {
			return false
		}
	}
	for _, op := range x.attrOps {
		if protectedDOMToken(op.val) {
			return false
		}
	}
	// CSS 规则数量大、来源杂。DOM 删除只接受选择器自身带广告语义的规则；
	// 普通 .foo/.card 继续只做 CSS 隐藏，避免列表变化后物理删掉正文。
	if !htmlSelectorAdSignal(x) {
		return false
	}
	return htmlSelectorSpecific(x)
}

func protectedDOMToken(s string) bool {
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == ':' || r == '.'
	}) {
		switch t {
		case "content", "article", "main", "search", "result", "results",
			"comment", "comments", "player", "video", "post", "detail", "story",
			"header", "footer", "nav", "navigation", "menu", "toolbar", "sidebar",
			"cover", "gallery", "product", "price", "rating",
			"review", "author", "profile", "avatar", "thumbnail", "media",
			"image", "figure", "form", "input", "button", "modal", "dialog",
			"title", "heading", "description", "summary", "logo", "icon", "brand":
			return true
		}
	}
	return false
}

// HTMLClean 在一次 html.Parse/Render 中同时应用 HTML 规则、CSS 简单选择器和
// 通用 DOM 清理。cssRemove 为 true 时，CSS 选择器命中的节点会被真正删除，
// 而不只是注入 display:none。
func (s *Set) HTMLClean(host, body string, domClean, cssRemove bool) (string, int, int, bool) {
	v, selN, domN, ok, _ := s.HTMLCleanEx(host, body, domClean, cssRemove)
	return v, selN, domN, ok
}

// HTMLCleanEx 与 HTMLClean 行为一致，额外返回跳过原因，供状态页区分
// “扫了但没命中”和“整页被保护规则跳过”：
//
//	""        真正进入解析与删除
//	"empty"   空响应体
//	"non-utf8" 非 UTF-8 页面（GBK 论坛站等），parse 会毁掉中文
//	"hydration" SSR+前端 hydration 站点，服务端删节点会让框架对不上
func (s *Set) HTMLCleanEx(host, body string, domClean, cssRemove bool) (string, int, int, bool, string) {
	if s == nil || body == "" {
		return body, 0, 0, false, "empty"
	}
	// 非 UTF-8 页面一律不做 DOM 改写：x/net/html 会把非法字节替换成 U+FFFD，
	// 一次 parse/render 就让整页中文变乱码（bbs.kafan.cn 这类 GBK 论坛站）。
	if !utf8.ValidString(body) {
		return body, 0, 0, false, "non-utf8"
	}
	sels := s.htmlSelectorsFor(host)
	if cssRemove {
		for _, x := range s.CSSSelectorsFor(host) {
			dup := false
			for _, y := range sels {
				if y == x {
					dup = true
					break
				}
			}
			if !dup {
				sels = append(sels, x)
			}
		}
	}
	// B站/YouTube 这类 SSR + 前端 hydration 的页面，服务端删 DOM 会让
	// Vue/React 对不上服务端节点（nextSibling 为空、组件重复挂载），
	// 播放器因此拿不到实例。判定改成看页面里是否真的存在框架 hydration
	// 标记，而不是靠域名名单：同一个域名下静态页可以净化，SSR 页才跳过。
	if hydrationSensitiveBody([]byte(body)) {
		return body, 0, 0, false, "hydration"
	}
	containers := s.containerSelectorsFor(host)
	cacheKey := ""
	if len(body) <= 2<<20 {
		cacheKey = htmlCacheKey(host, body, domClean, cssRemove)
		if e, ok := s.htmlCacheGet(cacheKey); ok && e.changed {
			return e.out, e.selN, e.domN, true, ""
		}
	}
	// 超宽兜底改为“按来源回滚”，而不是整页放弃：信息流页面往往同时命中
	// 几十条窄规则和一个过宽通用规则，旧逻辑因为一个选择器多删就把整页的
	// 删除全部丢弃，等于大站永不净化。现在每轮统计各来源删除量，只禁用
	// 删除量最大的那一个来源重跑，最多三轮；仍然超阈值才退回整页放弃。
	flags := &htmlCleanFlags{host: host}
	var pass htmlCleanPassResult
	cleaned := false
	for attempt := 0; attempt < 3; attempt++ {
		r, parsed := s.htmlCleanPass(body, sels, containers, domClean, flags)
		if !parsed {
			return body, 0, 0, false, ""
		}
		if !htmlCleanOverwide(r) {
			pass = r
			cleaned = true
			break
		}
		what, disabled := flags.disableWorst(r)
		if !disabled {
			break
		}
		s.noteOverwideRollback(host, what)
	}
	if !cleaned {
		return body, 0, 0, false, "overwide"
	}
	if pass.total() == 0 {
		return body, 0, 0, false, ""
	}
	if cacheKey != "" {
		s.htmlCachePut(cacheKey, htmlCacheEntry{out: pass.out, selN: pass.selectorN, domN: pass.domN, changed: true})
	}
	return pass.out, pass.selectorN, pass.domN, true, ""
}

// hydrationSensitiveBody 判断页面是否依赖“服务端 HTML + 前端框架逐节点对齐”。
// 这类页面一旦被服务端删掉节点，前端 hydration 会错位，表现为组件重复挂载、
// 播放器初始化失败、只剩音频，因此不做 HTML 节点删除。
//
// 判定只看页面内容里的框架标记，不看域名：同一域名下的静态页照常净化，
// 只有真正带 hydration 标记的响应才跳过（旧实现按域名整站禁删，覆盖面过大）。
func hydrationSensitiveBody(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	head := body
	if len(head) > 512*1024 {
		head = head[:512*1024]
	}
	for _, m := range hydrationMarkers {
		if bytes.Contains(head, m) {
			return true
		}
	}
	return false
}

// hydrationMarkers 是各框架在服务端 HTML 里留下的水合标记。
// 不含 "data-v-"（Vue scoped 样式属性，静态页也常见，单独命中噪声太大）。
var hydrationMarkers = [][]byte{
	[]byte("__NEXT_DATA__"),
	[]byte("__NUXT__"),
	[]byte("__INITIAL_STATE__"),
	[]byte("__INITIAL_DATA__"),
	[]byte("__APOLLO_STATE__"),
	[]byte("js-initialData"),
	[]byte("data-reactroot"),
	[]byte("data-server-rendered"),
	[]byte("ng-version"),
	[]byte("data-hk="),
	[]byte("data-hydrate"),
}

// HydrationSensitiveHost 是旧的按域名判定入口，保留给需要“域名级”粗判的
// 调用方；HTML 净化路径已改为 hydrationSensitiveBody（按内容判定）。
func HydrationSensitiveHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, d := range []string{
		"bilibili.com", "hdslb.com",
		"youtube.com", "youtu.be",
		"twitter.com", "x.com",
		"facebook.com", "instagram.com",
		"reddit.com", "zhihu.com", "weibo.com",
	} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func isManifestLink(n *html.Node) bool {
	if n == nil || n.Type != html.ElementNode || n.Data != "link" {
		return false
	}
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, "rel") && strings.Contains(strings.ToLower(a.Val), "manifest") {
			return true
		}
	}
	return false
}

// domAdNode 保留旧签名供内部老调用点使用；真正的判定在 domclean.go 的
// domAdNodeV2（广告词根 + 结构证据双条件，不限域名）。
func domAdNode(n *html.Node) bool { return domAdNodeV2(n, "") }

func nodeHasContentStructure(n *html.Node) bool {
	if n == nil {
		return false
	}
	found := false
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found || x == n {
			for c := x.FirstChild; c != nil && !found; c = c.NextSibling {
				walk(c)
			}
			return
		}
		if x.Type == html.ElementNode {
			switch x.Data {
			case "main", "article", "h1", "h2", "video", "audio", "form":
				found = true
				return
			}
			for _, a := range x.Attr {
				if strings.EqualFold(a.Key, "role") &&
					(strings.EqualFold(a.Val, "article") || strings.EqualFold(a.Val, "main")) {
					found = true
					return
				}
			}
		}
		for c := x.FirstChild; c != nil && !found; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return found
}

func nodeElements(n *html.Node) int {
	count := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x != n && x.Type == html.ElementNode {
			count++
			if count > 48 {
				return
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return count
}

func countElements(n *html.Node) int {
	count := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.ElementNode {
			count++
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return count
}

type htmlSelector struct {
	tag      string
	id       string
	classes  []string
	attrs    map[string]string
	attrOps  []attrOp
	contains []*regexp.Regexp
	texts    []string
	minLen   int
	maxLen   int
}

// attrOp 保存 [attr^=v]/[attr*=v]/[attr$=v] 这类操作符。
// 精确匹配和历史行为完全一致，仍放在 attrs 里，避免影响旧规则。
type attrOp struct {
	key string
	op  byte
	val string
}

func parseHTMLSelector(sel string) (*htmlSelector, bool) {
	if strings.ContainsAny(sel, ">+~,") {
		return nil, false
	}
	x := &htmlSelector{attrs: map[string]string{}}
	i := 0
	for i < len(sel) && (isHTMLName(sel[i]) || sel[i] == '-') && sel[i] != '.' && sel[i] != '#' && sel[i] != '[' && sel[i] != ':' {
		i++
	}
	if i > 0 {
		x.tag = strings.ToLower(sel[:i])
	}
	for i < len(sel) {
		switch sel[i] {
		case '.':
			j := i + 1
			for j < len(sel) && isHTMLName(sel[j]) {
				j++
			}
			if j == i+1 {
				return nil, false
			}
			x.classes = append(x.classes, sel[i+1:j])
			i = j
		case '#':
			j := i + 1
			for j < len(sel) && isHTMLName(sel[j]) {
				j++
			}
			if j == i+1 {
				return nil, false
			}
			x.id = sel[i+1 : j]
			i = j
		case '[':
			j := i + 1
			q := byte(0)
			for j < len(sel) {
				c := sel[j]
				if q != 0 {
					if c == q {
						q = 0
					}
					j++
					continue
				}
				if c == '\'' || c == '"' {
					q = c
				}
				if c == ']' {
					break
				}
				j++
			}
			if j >= len(sel) {
				return nil, false
			}
			body := strings.TrimSpace(sel[i+1 : j])
			k, v, has := strings.Cut(body, "=")
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), "\"'")
			var op byte
			if has {
				for _, c := range []byte{'^', '$', '*', '~', '|'} {
					if strings.HasSuffix(k, string(c)) {
						op = c
						k = strings.TrimSpace(strings.TrimSuffix(k, string(c)))
						break
					}
				}
			}
			switch strings.ToLower(k) {
			case "tag-content":
				if !has {
					return nil, false
				}
				x.texts = append(x.texts, v)
			case "wildcard":
				if !has {
					return nil, false
				}
				x.contains = append(x.contains, wildcardRegexp(v))
			case "min-length":
				x.minLen, _ = strconv.Atoi(v)
			case "max-length":
				x.maxLen, _ = strconv.Atoi(v)
			default:
				if op != 0 {
					x.attrOps = append(x.attrOps, attrOp{key: strings.ToLower(k), op: op, val: v})
				} else if has {
					x.attrs[k] = v
				} else {
					x.attrs[k] = "\x00"
				}
			}
			i = j + 1
		case ':':
			j := strings.Index(sel[i:], "(")
			if j < 0 {
				return nil, false
			}
			name := strings.ToLower(sel[i+1 : i+j])
			end := htmlArgEnd(sel, i+j)
			if end < 0 {
				return nil, false
			}
			arg := sel[i+j+1 : end]
			switch name {
			case "contains", "has-text":
				if len(arg) > 1 && arg[0] == '/' && arg[len(arg)-1] == '/' {
					re, err := regexp.Compile(arg[1 : len(arg)-1])
					if err != nil {
						return nil, false
					}
					x.contains = append(x.contains, re)
				} else {
					x.texts = append(x.texts, arg)
				}
			case "min-length":
				x.minLen, _ = strconv.Atoi(arg)
			case "max-length":
				x.maxLen, _ = strconv.Atoi(arg)
			default:
				return nil, false
			}
			i = end + 1
		default:
			return nil, false
		}
	}
	return x, true
}

func htmlArgEnd(s string, open int) int {
	d, q := 0, byte(0)
	for i := open; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			q = c
			continue
		}
		if c == '(' {
			d++
		} else if c == ')' {
			d--
			if d == 0 {
				return i
			}
		}
	}
	return -1
}

func wildcardRegexp(s string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?s)")
	for _, part := range strings.Split(s, "*") {
		b.WriteString(regexp.QuoteMeta(part))
		b.WriteString(".*")
	}
	re, _ := regexp.Compile(b.String())
	return re
}

func isHTMLName(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (x *htmlSelector) match(n *html.Node) bool {
	if x.tag != "" && x.tag != strings.ToLower(n.Data) {
		return false
	}
	var id string
	var cls []string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "id":
			id = a.Val
		case "class":
			cls = strings.Fields(a.Val)
		}
	}
	if x.id != "" && id != x.id {
		return false
	}
	for _, c := range x.classes {
		found := false
		for _, v := range cls {
			if v == c {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for k, v := range x.attrs {
		found := false
		for _, a := range n.Attr {
			if strings.EqualFold(a.Key, k) && (v == "\x00" || a.Val == v) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, op := range x.attrOps {
		found := false
		for _, a := range n.Attr {
			if !strings.EqualFold(a.Key, op.key) {
				continue
			}
			val := a.Val
			switch op.op {
			case '^':
				found = strings.HasPrefix(val, op.val)
			case '$':
				found = strings.HasSuffix(val, op.val)
			case '*':
				found = strings.Contains(val, op.val)
			case '~':
				for _, f := range strings.Fields(val) {
					if f == op.val {
						found = true
						break
					}
				}
			case '|':
				found = val == op.val || strings.HasPrefix(val, op.val+"-")
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(x.texts) > 0 || len(x.contains) > 0 || x.minLen > 0 || x.maxLen > 0 {
		inner := innerHTML(n)
		text := nodeText(n)
		for _, t := range x.texts {
			if !strings.Contains(inner, t) && !strings.Contains(text, t) {
				return false
			}
		}
		for _, re := range x.contains {
			if !re.MatchString(inner) && !re.MatchString(text) {
				return false
			}
		}
		if x.minLen > 0 && len(inner) < x.minLen {
			return false
		}
		if x.maxLen > 0 && len(inner) > x.maxLen {
			return false
		}
	}
	return true
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func innerHTML(n *html.Node) string {
	var b bytes.Buffer
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		_ = html.Render(&b, c)
	}
	return b.String()
}

// htmlCleanFlags 记录已经判定为“过宽”而被回滚的来源。
type htmlCleanFlags struct {
	noContainers bool
	noPreloads   bool
	noAssets     bool
	noDOM        bool
	noShells     bool
	disabledSel  map[int]bool
	// host 供通用容器识别判断外链是否跨站；空表示不做同站比较。
	host string
}

// htmlCleanPassResult 是一轮清洗的删除统计。
type htmlCleanPassResult struct {
	out        string
	selectorN  int
	domN       int
	containerN int
	preloadN   int
	assetN     int
	domNodeN   int
	shellN     int
	selHit     []int
	beforeN    int
}

func (r htmlCleanPassResult) total() int { return r.selectorN + r.domN }

// disableWorst 禁用本轮删除量最大的来源；所有来源都已禁用时返回 false。
func (f *htmlCleanFlags) disableWorst(r htmlCleanPassResult) (string, bool) {
	type cand struct {
		kind  string
		idx   int
		count int
	}
	best := cand{}
	if f.disabledSel == nil {
		f.disabledSel = map[int]bool{}
	}
	consider := func(kind string, idx, n int) {
		if n > best.count {
			best = cand{kind: kind, idx: idx, count: n}
		}
	}
	if !f.noContainers {
		consider("containers", -1, r.containerN)
	}
	if !f.noPreloads {
		consider("preloads", -1, r.preloadN)
	}
	if !f.noAssets {
		consider("assets", -1, r.assetN)
	}
	if !f.noDOM {
		consider("domnodes", -1, r.domNodeN)
	}
	if !f.noShells {
		consider("shells", -1, r.shellN)
	}
	for i, n := range r.selHit {
		if f.disabledSel[i] {
			continue
		}
		consider("selectors", i, n)
	}
	if best.count <= 0 {
		return "", false
	}
	switch best.kind {
	case "containers":
		f.noContainers = true
	case "preloads":
		f.noPreloads = true
	case "assets":
		f.noAssets = true
	case "domnodes":
		f.noDOM = true
	case "shells":
		f.noShells = true
	default:
		f.disabledSel[best.idx] = true
	}
	return best.kind + ":" + strconv.Itoa(best.count), true
}

// htmlCleanPass 执行一轮 parse→删除→render。flags 决定哪些来源参与。
func (s *Set) htmlCleanPass(body string, sels []*htmlSelector, containers []*hasSelector, domClean bool, f *htmlCleanFlags) (htmlCleanPassResult, bool) {
	var r htmlCleanPassResult
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return r, false
	}
	r.beforeN = countElements(doc)
	r.selHit = make([]int, len(sels))
	if !f.noContainers {
		if n := removeAdContainers(doc, containers); n > 0 {
			r.containerN = n
			r.domN += n
		}
	}
	if !f.noPreloads {
		if n := cleanAdPreloads(doc); n > 0 {
			r.preloadN = n
			r.domN += n
		}
	}
	// 素材属性清理可能只改 srcset/poster，不删节点；至少记 1 次变更，
	// 否则 selectorN+domN==0 会把整页结果丢掉。
	if !f.noAssets {
		if n := cleanAdAssets(doc); n > 0 {
			r.assetN = n
			r.domN++
		}
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			removed := false
			if c.Type == html.ElementNode {
				// Web App Manifest 是站点图标/安装元数据，不属于广告位。
				// 规则库里存在全局 link[rel=manifest] 选择器，命中会把
				// GitHub 等站点的 manifest 删掉，影响浏览器识别但不该由
				// 广告过滤器处理，这里直接跳过。
				structural := isManifestLink(c)
				if !structural {
					for i, x := range sels {
						if f.disabledSel[i] {
							continue
						}
						if x.match(c) {
							n.RemoveChild(c)
							r.selHit[i]++
							r.selectorN++
							removed = true
							break
						}
					}
				}
				if !removed && !structural && domClean && !f.noDOM && domAdNodeV2(c, f.host) {
					n.RemoveChild(c)
					r.domNodeN++
					r.domN++
					removed = true
				}
			}
			if !removed {
				walk(c)
			}
			c = next
		}
	}
	walk(doc)
	if !f.noShells {
		if n := cleanAdShells(doc); n > 0 {
			r.shellN = n
			r.domN += n
		}
	}
	if r.total() == 0 {
		return r, true
	}
	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return htmlCleanPassResult{}, false
	}
	r.out = buf.String()
	return r, true
}

// htmlCleanOverwide 判定一轮删除是否过宽：单页删除超过 256 个节点，
// 或删掉页面一半以上元素。GitHub 仓库页曾出现一次删除 4744 个节点的情况。
func htmlCleanOverwide(r htmlCleanPassResult) bool {
	total := r.total()
	if total > 256 {
		return true
	}
	return total > 0 && r.beforeN > 0 && total*2 > r.beforeN
}

// overwideStats 记录因过宽被回滚的来源，供状态页与排查使用。
type overwideStats struct {
	mu   sync.Mutex
	host map[string]string
	n    uint64
}

// noteOverwideRollback 记下某个站点的回滚来源（按 host 去重，最多留 512 条）。
func (s *Set) noteOverwideRollback(host, what string) {
	s.overwideMu.Lock()
	if s.overwideHost == nil {
		s.overwideHost = map[string]string{}
	}
	if _, ok := s.overwideHost[host]; !ok && len(s.overwideHost) < 512 {
		s.overwideHost[host] = what
	}
	s.overwideN++
	s.overwideMu.Unlock()
}

// OverwideRollbacks 返回累计回滚次数与按 host 记录的最后一次回滚来源。
func (s *Set) OverwideRollbacks() (uint64, map[string]string) {
	if s == nil {
		return 0, nil
	}
	s.overwideMu.Lock()
	defer s.overwideMu.Unlock()
	out := make(map[string]string, len(s.overwideHost))
	for k, v := range s.overwideHost {
		out[k] = v
	}
	return s.overwideN, out
}
