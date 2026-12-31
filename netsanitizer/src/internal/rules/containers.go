package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

// maxHasContainers 限制单页整卡删除数量，避免规则异常时把信息流清空。
const maxHasContainers = 64

// hasSelector 是受限的 A:has(B)。只接受简单复合选择器：
// 不支持嵌套 :has、兄弟/后代组合器（内层允许一个前导 > 表示直接子节点）。
// 外框必须有明确结构（class/id/属性），内层必须带广告或追踪信号。
type hasSelector struct {
	outer  *htmlSelector
	inner  *htmlSelector
	direct bool
	src    string
}

var hasSelCache sync.Map

func parseHasSelectorCached(sel string) (*hasSelector, bool) {
	sel = strings.TrimSpace(sel)
	if v, ok := hasSelCache.Load(sel); ok {
		h, _ := v.(*hasSelector)
		return h, h != nil
	}
	low := strings.ToLower(sel)
	i := strings.Index(low, ":has(")
	if i <= 0 || !strings.HasSuffix(low, ")") {
		return nil, false
	}
	// 嵌套 :has、组合器都不在支持范围。
	inside := low[i+5 : len(low)-1]
	if strings.Contains(inside, ":has(") || strings.Contains(inside, ", ") {
		return nil, false
	}
	outerStr := strings.TrimSpace(sel[:i])
	if outerStr == "" || strings.ContainsAny(outerStr, ">+~,") {
		return nil, false
	}
	innerStr := strings.TrimSpace(sel[i+5 : len(sel)-1])
	direct := false
	if strings.HasPrefix(innerStr, ">") {
		direct = true
		innerStr = strings.TrimSpace(innerStr[1:])
	}
	if innerStr == "" || strings.ContainsAny(innerStr, ">+~,") {
		return nil, false
	}
	outer, ok := parseHTMLSelectorCached(outerStr)
	if !ok {
		return nil, false
	}
	inner, ok := parseHTMLSelectorCached(innerStr)
	if !ok {
		return nil, false
	}
	if !safeHasOuter(outer) || !selectorStrongAdSignal(inner) {
		return nil, false
	}
	h := &hasSelector{outer: outer, inner: inner, direct: direct, src: sel}
	hasSelCache.Store(sel, h)
	return h, true
}

// safeHasOuter 挡住页面骨架和大容器；允许 div/span/li 这类列表卡片，
// 但必须有 class/id/属性作为具体定位条件。
func safeHasOuter(x *htmlSelector) bool {
	if x == nil {
		return false
	}
	switch x.tag {
	case "html", "head", "body", "main", "article", "nav", "header", "footer",
		"aside", "form", "section", "table":
		return false
	}
	if x.tag == "div" || x.tag == "span" || x.tag == "li" || x.tag == "a" {
		if x.id == "" && len(x.classes) == 0 && len(x.attrs) == 0 && len(x.attrOps) == 0 {
			return false
		}
	}
	return true
}

// selectorStrongAdSignal 比 htmlSelectorAdSignal 更严格：只认广告 token
// 或已知广告/追踪域名、点击参数，不把普通 href 里的 "ad" 字母当信号。
func selectorStrongAdSignal(x *htmlSelector) bool {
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
		if hasAdToken(k) || hasAdToken(v) || hasTrackingMarker(v) {
			return true
		}
	}
	for _, op := range x.attrOps {
		if hasAdToken(op.key) || hasAdToken(op.val) || hasTrackingMarker(op.val) {
			return true
		}
	}
	return x.tag == "ins" && len(x.classes) > 0
}

func hasTrackingMarker(s string) bool {
	low := strings.ToLower(s)
	for _, m := range []string{
		"cm.bilibili.com", "track_id=pbaes", "creative_id=", "cm_mark=",
		"doubleclick.net", "googlesyndication.com", "googleadservices.com",
		"adnxs.com", "adsrvr.org", "taboola.com", "outbrain.com",
		"criteo.com", "criteo.net", "scorecardresearch.com", "quantserve.com",
		"admaster.com.cn", "miaozhen.com", "adserver",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func (h *hasSelector) matchContainer(n *html.Node) bool {
	if h == nil || n == nil || !h.outer.match(n) {
		return false
	}
	if nodeElements(n) > 400 || nodeHasContentStructure(n) {
		return false
	}
	if h.direct {
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && h.inner.match(c) {
				return true
			}
		}
		return false
	}
	found := false
	count := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found || count > 600 {
			return
		}
		for c := x.FirstChild; c != nil && !found; c = c.NextSibling {
			if c.Type != html.ElementNode {
				continue
			}
			count++
			if h.inner.match(c) {
				found = true
				return
			}
			walk(c)
		}
	}
	walk(n)
	return found
}

// containerSelectorsFor 返回该站点可安全物理删除的 :has 容器规则。
func (s *Set) containerSelectorsFor(host string) []*hasSelector {
	if s == nil {
		return nil
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if v, ok := s.containerHost.Get(host); ok {
		return v
	}

	var raw []string
	gen, site := s.cssFor(host)
	raw = append(raw, site...)
	raw = append(raw, gen...)
	for _, r := range s.htmlRulesFor(host) {
		if s.excludedHTML(host, r.Sel) {
			continue
		}
		raw = append(raw, r.Sel)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]*hasSelector, 0, 8)
	for _, sel := range raw {
		if len(out) >= 48 {
			break
		}
		if seen[sel] || !strings.Contains(strings.ToLower(sel), ":has(") {
			continue
		}
		seen[sel] = true
		if h, ok := parseHasSelectorCached(sel); ok {
			out = append(out, h)
		}
	}
	s.containerHost.Put(host, out)
	return out
}

// removeAdContainers 删除“外框 + 内广告信号”的整卡。B 站信息流广告只有
// CSS 隐藏时会留下空白卡片，这里在服务端把整棵卡片删掉。
func removeAdContainers(doc *html.Node, sels []*hasSelector) int {
	if doc == nil || len(sels) == 0 {
		return 0
	}
	removed := 0
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode {
				hit := false
				for _, h := range sels {
					if h.matchContainer(c) {
						hit = true
						break
					}
				}
				if hit {
					n.RemoveChild(c)
					removed++
					if removed >= maxHasContainers {
						return
					}
					c = next
					continue
				}
			}
			walk(c)
			c = next
		}
	}
	walk(doc)
	return removed
}

// IsAdResourceURL 判断静态资源地址是否属于广告/追踪。只用于 img/srcset/
// poster/preload 这类资源属性，不参与普通导航链接判定。
func IsAdResourceURL(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "data:") || strings.HasPrefix(low, "blob:") {
		return false
	}
	u, err := url.Parse(low)
	host, pathQ := "", low
	if err == nil {
		host = strings.ToLower(u.Hostname())
		pathQ = strings.ToLower(u.Path)
		if u.RawQuery != "" {
			pathQ += "?" + strings.ToLower(u.RawQuery)
		}
	}
	for _, d := range []string{
		"doubleclick.net", "googlesyndication.com", "googleadservices.com",
		"adservice.google.com", "adnxs.com", "adsrvr.org", "taboola.com",
		"outbrain.com", "criteo.com", "criteo.net", "scorecardresearch.com",
		"quantserve.com", "admaster.com.cn", "miaozhen.com", "umeng.com",
		"cnzz.com", "hm.baidu.com", "cm.bilibili.com",
	} {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	for _, p := range []string{
		"/ad/", "/ads/", "/advert", "/adserver", "/banner/", "/promo/",
		"/track", "/pixel", "/beacon", "/log/",
	} {
		if strings.Contains(pathQ, p) {
			return true
		}
	}
	for _, q := range []string{
		"ad_id=", "adid=", "creative_id=", "cm_mark=", "track_id=pbaes",
		"utm_source=ad", "utm_medium=ad",
	} {
		if strings.Contains(pathQ, q) {
			return true
		}
	}
	return false
}

// cleanAdAssets 清理指向广告/追踪域的素材属性，并删除 1x1 追踪像素。
// srcset 只剔除命中的候选，保留正常分辨率。
func cleanAdAssets(doc *html.Node) int {
	if doc == nil {
		return 0
	}
	changed := 0
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode {
				if c.Data == "img" && trackingPixel(c) {
					n.RemoveChild(c)
					changed++
					c = next
					continue
				}
				if cleanAdAssetNode(c) {
					changed++
				}
				walk(c)
			}
			c = next
		}
	}
	walk(doc)
	return changed
}

func cleanAdAssetNode(n *html.Node) bool {
	changed := false
	keep := n.Attr[:0]
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		switch k {
		case "src", "data-src", "data-original", "data-lazy-src", "poster":
			if IsAdResourceURL(a.Val) {
				changed = true
				continue
			}
		case "srcset", "data-srcset":
			if v, ok := filterSrcset(a.Val); ok {
				changed = true
				if v == "" {
					continue
				}
				a.Val = v
				keep = append(keep, a)
				continue
			}
		}
		keep = append(keep, a)
	}
	n.Attr = keep
	return changed
}

func filterSrcset(v string) (string, bool) {
	if !strings.Contains(v, ",") {
		if IsAdResourceURL(v) {
			return "", true
		}
		return v, false
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	changed := false
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		u := strings.Fields(p)[0]
		if IsAdResourceURL(u) {
			changed = true
			continue
		}
		out = append(out, p)
	}
	if !changed {
		return v, false
	}
	return strings.Join(out, ", "), true
}

func trackingPixel(n *html.Node) bool {
	if n == nil || n.Data != "img" {
		return false
	}
	w, h := attrValue(n, "width"), attrValue(n, "height")
	style := strings.ToLower(attrValue(n, "style"))
	src := attrValue(n, "src")
	if src == "" || !IsAdResourceURL(src) {
		return false
	}
	if w == "1" && h == "1" {
		return true
	}
	if strings.Contains(style, "width:1px") && strings.Contains(style, "height:1px") {
		return true
	}
	return false
}

func attrValue(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

// cleanAdPreloads 删除指向广告/追踪域的预加载、预连接和 DNS 预取。
func cleanAdPreloads(doc *html.Node) int {
	if doc == nil {
		return 0
	}
	removed := 0
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode && c.Data == "link" && isAdPreloadLink(c) {
				n.RemoveChild(c)
				removed++
				c = next
				continue
			}
			walk(c)
			c = next
		}
	}
	walk(doc)
	return removed
}

func isAdPreloadLink(n *html.Node) bool {
	if n == nil || n.Data != "link" {
		return false
	}
	rel := strings.ToLower(attrValue(n, "rel"))
	ok := false
	for _, f := range strings.Fields(rel) {
		switch f {
		case "preload", "preconnect", "dns-prefetch", "prefetch", "modulepreload":
			ok = true
		}
	}
	if !ok {
		return false
	}
	return IsAdResourceURL(attrValue(n, "href"))
}

// cleanAdShells 回收删除广告后留下的空壳。只处理 id/class/data 明确带
// 广告位的节点，且节点内没有正文、媒体、链接或表单。
func cleanAdShells(doc *html.Node) int {
	if doc == nil {
		return 0
	}
	removed := 0
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		for c := n.FirstChild; c != nil; {
			next := c.NextSibling
			if c.Type == html.ElementNode {
				walk(c)
				if isAdShell(c) && !hasMeaningfulContent(c) {
					n.RemoveChild(c)
					removed++
					if removed >= maxHasContainers {
						return
					}
					c = next
					continue
				}
			}
			c = next
		}
	}
	walk(doc)
	return removed
}

func isAdShell(n *html.Node) bool {
	if n == nil || n.Type != html.ElementNode {
		return false
	}
	switch n.Data {
	case "html", "head", "body", "main", "article", "header", "footer", "nav", "form":
		return false
	}
	for _, a := range n.Attr {
		k := strings.ToLower(a.Key)
		if k == "id" || k == "class" {
			v := strings.ToLower(a.Val)
			if hasAdToken(v) || strings.Contains(v, "adslot") || strings.Contains(v, "ad-slot") ||
				strings.Contains(v, "ad-container") || strings.Contains(v, "ad-wrapper") ||
				strings.Contains(v, "adsbygoogle") {
				return true
			}
		}
		if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") {
			return true
		}
	}
	return false
}

func hasMeaningfulContent(n *html.Node) bool {
	if n == nil {
		return false
	}
	found := false
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found {
			return
		}
		if x.Type == html.TextNode {
			if strings.TrimSpace(x.Data) != "" {
				found = true
				return
			}
		}
		if x.Type == html.ElementNode {
			switch x.Data {
			case "img", "picture", "video", "audio", "canvas", "button", "input", "select", "textarea", "form":
				if x.Data != "img" || !trackingPixel(x) {
					found = true
					return
				}
			case "a":
				if h := attrValue(x, "href"); h != "" && !IsAdResourceURL(h) {
					found = true
					return
				}
			case "iframe":
				if s := attrValue(x, "src"); s != "" && !IsAdResourceURL(s) {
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

// htmlCacheEntry 是 HTMLClean 的短 TTL 结果缓存。
type htmlCacheEntry struct {
	out      string
	selN     int
	domN     int
	changed  bool
	at       time.Time
	sizeByte int
}

func (s *Set) htmlCacheGet(key string) (htmlCacheEntry, bool) {
	if s == nil {
		return htmlCacheEntry{}, false
	}
	s.htmlCacheMu.Lock()
	defer s.htmlCacheMu.Unlock()
	e, ok := s.htmlCache[key]
	if !ok {
		return htmlCacheEntry{}, false
	}
	if time.Since(e.at) > 3*time.Minute {
		delete(s.htmlCache, key)
		s.htmlCacheByte -= e.sizeByte
		return htmlCacheEntry{}, false
	}
	return e, true
}

func (s *Set) htmlCachePut(key string, e htmlCacheEntry) {
	if s == nil || len(e.out) == 0 {
		return
	}
	e.at = time.Now()
	e.sizeByte = len(e.out)
	s.htmlCacheMu.Lock()
	defer s.htmlCacheMu.Unlock()
	if s.htmlCache == nil {
		s.htmlCache = make(map[string]htmlCacheEntry)
	}
	if old, ok := s.htmlCache[key]; ok {
		s.htmlCacheByte -= old.sizeByte
	}
	// 先回收过期项，再按最旧淘汰，避免缓存打满后永久停止写入。
	now := time.Now()
	for k, v := range s.htmlCache {
		if now.Sub(v.at) > 3*time.Minute {
			delete(s.htmlCache, k)
			s.htmlCacheByte -= v.sizeByte
		}
	}
	// 单条最多 2MB，总量最多 16MB，条数最多 32；路由器内存优先。
	if e.sizeByte > 2<<20 {
		return
	}
	for len(s.htmlCache) >= 32 {
		oldestKey, oldestAt := "", now
		for k, v := range s.htmlCache {
			if oldestKey == "" || v.at.Before(oldestAt) {
				oldestKey, oldestAt = k, v.at
			}
		}
		if oldestKey == "" {
			break
		}
		s.htmlCacheByte -= s.htmlCache[oldestKey].sizeByte
		delete(s.htmlCache, oldestKey)
	}
	if s.htmlCacheByte+e.sizeByte > 16<<20 {
		return
	}
	s.htmlCache[key] = e
	s.htmlCacheByte += e.sizeByte
}

func htmlCacheKey(host string, body string, domClean, cssRemove bool) string {
	sum := sha256.Sum256([]byte(body))
	flags := "0"
	if domClean {
		flags += "1"
	}
	if cssRemove {
		flags += "2"
	}
	return host + "|" + flags + "|" + hex.EncodeToString(sum[:12])
}

// FilterAdPreloadLinks 裁剪响应头 Link 里指向广告/追踪域的预加载项。
// 只处理 rel=preload/preconnect/dns-prefetch/prefetch 的链接，保留其它 Link。
func FilterAdPreloadLinks(lines []string) []string {
	if len(lines) == 0 {
		return lines
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, ",")
		kept := make([]string, 0, len(parts))
		for _, p := range parts {
			item := strings.TrimSpace(p)
			if item == "" {
				continue
			}
			low := strings.ToLower(item)
			isPreload := strings.Contains(low, "rel=preload") ||
				strings.Contains(low, "rel=preconnect") ||
				strings.Contains(low, "rel=dns-prefetch") ||
				strings.Contains(low, "rel=prefetch")
			if !isPreload {
				kept = append(kept, item)
				continue
			}
			start, end := strings.IndexByte(item, '<'), strings.IndexByte(item, '>')
			if start >= 0 && end > start && IsAdResourceURL(item[start+1:end]) {
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) > 0 {
			out = append(out, strings.Join(kept, ", "))
		}
	}
	return out
}
