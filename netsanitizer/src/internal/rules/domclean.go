package rules

import (
	"strings"

	"golang.org/x/net/html"
)

// 本文件是 HTML 净化的通用容器识别（DOMClean v2）。
//
// 设计原则：判定不依赖任何域名，也不要求 class/id 精确等于某个词，
// 而是“广告词根 + 结构证据”双条件。词根负责缩小候选面，结构证据
// 负责排除正文容器，两者缺一不删。
//
// 词根分两级：
//   - strong：基本只出现在广告位上（advert/adsbygoogle/adslot/sponsor/
//     guanggao/tuiguang…），单个命中即可候选；
//   - weak：常见的普通单词或拼音缩写（ad/ads/adv/promo/banner/gg），
//     必须叠加结构证据才允许删除，避免 header/loading/radio 误伤。

// adRootStrong 是强广告词根：命中即视为广告位候选。
var adRootStrong = []string{
	"advert", "advts", "adsbygoogle", "adslot", "adunit", "adbox", "adwrap",
	"adzone", "adplace", "adholder", "adframe", "adlayer", "adlabel",
	"sponsor", "commercial", "dfp", "taboola", "outbrain", "prebid",
	"guanggao", "tuiguang", "ggzs",
}

// adRootWeak 是弱广告词根：必须叠加结构证据。
var adRootWeak = []string{
	"ad", "ads", "adv", "adx", "promo", "promos", "banner", "banners", "gg", "tj",
}

// adTokenStrong 是“单独作为一个词元就等于广告位”的词。切词后精确命中即按
// 强词根处理：class="ad" / class="ad-slot" / class="ads top" 都属这一类。
var adTokenStrong = map[string]bool{
	"ad": true, "ads": true, "adv": true, "advert": true, "adverts": true,
	"advertising": true, "advertisement": true, "advertorial": true,
	"sponsor": true, "sponsored": true, "adsbygoogle": true,
	"adslot": true, "adunit": true, "adbox": true, "adwrap": true, "adzone": true,
}

// adContentTokens 是与广告位互斥的正文语义；出现任一即放弃删除。
// 宁可漏删，也不能把正文/播放器/搜索结果当广告删掉。
var adContentTokens = map[string]bool{
	"content": true, "article": true, "main": true, "search": true,
	"result": true, "results": true, "comment": true, "comments": true,
	"player": true, "video": true, "post": true, "detail": true, "story": true,
	"header": true, "footer": true, "nav": true, "navigation": true,
	"menu": true, "toolbar": true, "sidebar": true, "cover": true,
	"gallery": true, "product": true, "price": true, "rating": true,
	"review": true, "author": true, "profile": true, "avatar": true,
	"thumbnail": true, "media": true, "image": true, "figure": true,
	"form": true, "input": true, "button": true, "modal": true,
	"dialog": true, "title": true, "heading": true, "description": true,
	"summary": true, "logo": true, "icon": true, "brand": true,
	// 中文站点常见正文类名
	"wenzhang": true, "zhengwen": true, "neirong": true, "xiangqing": true,
}

// adLabelTexts 是页面上的广告角标文字；原生广告几乎都会标注，
// 这是唯一能覆盖“class 完全没有广告词”的通用信号。
var adLabelTexts = []string{"广告", "赞助", "推广", "商业推广", "advertisement", "sponsored"}

// maxDomCleanElements 是单个候选节点的元素上限。原来的 48 太紧，
// 真实信息流广告卡动辄上百个节点；overwide 按来源回滚已能兜住误删。
// 注意：没有结构证据的节点不用这个上限，见 maxDomCleanBareElements。
const maxDomCleanElements = 256

// maxDomCleanElementsEvidence 是有强结构证据时的放宽上限。
const maxDomCleanElementsEvidence = 512

// maxDomCleanBareElements 是没有结构证据时的上限：只有明确的小壳才删，
// 中大容器一律不动（页面骨架常常也带 ad 字样，例如 id="ad-root"）。
const maxDomCleanBareElements = 32

// maxDomCleanWeakElements 是弱词根（banner/promo/gg）带证据时的上限。
const maxDomCleanWeakElements = 128

// adRootHits 统计 id/class 里的强/弱广告词根命中数。同一个词元只计一次。
func adRootHits(id, class string) (strong, weak int) {
	if strings.TrimSpace(id+class) == "" {
		return 0, 0
	}
	seen := make(map[string]bool, 8)
	toks := splitTokens(id + " " + class)
	toks = append(toks, camelTokens(class+" "+id)...)
	for _, tok := range toks {
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		isStrong := false
		for _, root := range adRootStrong {
			if strings.Contains(tok, root) {
				isStrong = true
				break
			}
		}
		if isStrong {
			strong++
			continue
		}
		// 单独词元精确等于广告词：class="ad"、"ad-slot" 里的 ad 都算强信号。
		if adTokenStrong[tok] {
			strong++
			continue
		}
		for _, root := range adRootWeak {
			if tok == root {
				weak++
				break
			}
			// 前缀形态：adbox / ads1 / ad_top → 切词后可能合成一个词元
			if len(tok) > len(root) && strings.HasPrefix(tok, root) && isDigitsOrShort(tok[len(root):]) {
				weak++
				break
			}
		}
	}
	return strong, weak
}

func isDigitsOrShort(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 3 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			// 允许 ad-top / ad-box 这类短后缀
			if r != 't' && r != 'b' && r != 's' && r != 'x' && r != 'z' {
				return false
			}
		}
	}
	return true
}

// camelTokens 按大写字母切分驼峰标识，同时保留原词。
func camelTokens(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == ':' || r == '.'
	}) {
		start := 0
		for i := 1; i < len(part); i++ {
			if part[i] >= 'A' && part[i] <= 'Z' && part[i-1] >= 'a' && part[i-1] <= 'z' {
				out = append(out, strings.ToLower(part[start:i]))
				start = i
			}
		}
		out = append(out, strings.ToLower(part[start:]))
	}
	return out
}

// domEvidence 是结构证据的位图。
type domEvidence struct {
	foreignLink bool // 含指向非本站域的 <a href>
	adUnit      bool // 含 iframe / ins / amp-ad / embed
	dataAttr    bool // 含 data-ad* / data-google-query-id / data-sponsored
	adLabel     bool // 含“广告/赞助/推广/Sponsored”角标文字
	any         bool
}

func (e domEvidence) count() int {
	n := 0
	for _, v := range []bool{e.foreignLink, e.adUnit, e.dataAttr, e.adLabel} {
		if v {
			n++
		}
	}
	return n
}

// collectDomEvidence 扫描候选节点（含自身属性）内部的广告结构证据。
func collectDomEvidence(n *html.Node, host string) domEvidence {
	var ev domEvidence
	checkAttr := func(el *html.Node) {
		for _, a := range el.Attr {
			k := strings.ToLower(a.Key)
			if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") ||
				strings.HasPrefix(k, "data-sponsored") || strings.HasPrefix(k, "data-promoted") {
				ev.dataAttr = true
			}
			if el.Data == "a" && k == "href" && isForeignAdLink(a.Val, host) {
				ev.foreignLink = true
			}
		}
	}
	// 容器自身的 data-ad* 就是强证据，不用再往子节点找。
	checkAttr(n)
	var walk func(*html.Node, int)
	walk = func(x *html.Node, depth int) {
		if depth > 12 {
			return
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.TextNode {
				t := strings.TrimSpace(c.Data)
				if t != "" && len(t) <= 24 {
					lt := strings.ToLower(t)
					for _, lab := range adLabelTexts {
						if strings.Contains(lt, lab) {
							ev.adLabel = true
							break
						}
					}
				}
			}
			if c.Type != html.ElementNode {
				walk(c, depth)
				continue
			}
			switch c.Data {
			case "iframe", "ins", "embed", "amp-ad", "object":
				ev.adUnit = true
			}
			checkAttr(c)
			walk(c, depth+1)
		}
	}
	walk(n, 0)
	ev.any = ev.count() > 0
	return ev
}

// isForeignAdLink 判断链接是否指向站外（相对链接/同站链接一律不算证据）。
func isForeignAdLink(href, host string) bool {
	h := strings.TrimSpace(strings.ToLower(href))
	if h == "" || strings.HasPrefix(h, "#") || strings.HasPrefix(h, "javascript:") ||
		strings.HasPrefix(h, "mailto:") || strings.HasPrefix(h, "/") || strings.HasPrefix(h, "?") {
		return false
	}
	idx := strings.Index(h, "://")
	if idx < 0 {
		return false
	}
	rest := h[idx+3:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, ":"); i > 0 {
		rest = rest[:i]
	}
	rest = strings.TrimPrefix(rest, "www.")
	if rest == "" {
		return false
	}
	if host == "" {
		return true
	}
	host = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(host, "."), "www."))
	return !suffixHit(host, rest) && !suffixHit(rest, host)
}

// hasContentToken 判断 id/class 是否带正文语义。
func hasContentToken(id, class string) bool {
	for _, tok := range splitTokens(id + " " + class) {
		if adContentTokens[tok] {
			return true
		}
	}
	for _, tok := range camelTokens(id + " " + class) {
		if adContentTokens[tok] {
			return true
		}
	}
	return false
}

// domAdNodeV2 是 DOMClean 的通用判定：广告词根 + 结构证据 + 无正文语义。
// host 用于判断外链是否跨站；传空表示不做同站判断（任何绝对外链都算证据）。
func domAdNodeV2(n *html.Node, host string) bool {
	if n == nil || n.Type != html.ElementNode {
		return false
	}
	switch n.Data {
	case "html", "head", "body", "main", "article", "script", "style", "meta", "link",
		"video", "audio", "form", "header", "footer", "nav":
		return false
	}
	var id, class string
	for _, a := range n.Attr {
		switch strings.ToLower(a.Key) {
		case "id":
			id = a.Val
		case "class":
			class = a.Val
		case "role":
			if strings.EqualFold(a.Val, "main") || strings.EqualFold(a.Val, "search") ||
				strings.EqualFold(a.Val, "banner") || strings.EqualFold(a.Val, "navigation") {
				return false
			}
		}
	}
	strong, weak := adRootHits(id, class)
	if strong == 0 && weak == 0 {
		return false
	}
	// 正文语义优先：宁可漏删。
	if hasContentToken(id, class) || nodeHasContentStructure(n) {
		return false
	}
	ev := collectDomEvidence(n, host)
	// 纯弱词根：必须有结构证据，且证据不能只有“跨站链接”（导航/推荐位也常跨站）。
	if strong == 0 {
		if !ev.adUnit && !ev.dataAttr && !ev.adLabel {
			return false
		}
		return nodeElementsLimit(n, maxDomCleanWeakElements) <= maxDomCleanWeakElements
	}
	// 强词根：有证据时按放宽上限处理（信息流广告卡节点多）。
	if ev.any {
		return nodeElementsLimit(n, maxDomCleanElementsEvidence) <= maxDomCleanElementsEvidence
	}
	// 强词根但没有任何证据：只处理明确的小壳，中大容器视为骨架。
	if nodeElementsLimit(n, maxDomCleanBareElements) > maxDomCleanBareElements {
		return false
	}
	return !nodeHasMedia(n)
}

// nodeHasMedia 判断节点内是否有真实媒体/交互元素。追踪像素不算。
func nodeHasMedia(n *html.Node) bool {
	found := false
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found {
			return
		}
		if x.Type == html.ElementNode {
			switch x.Data {
			case "video", "audio", "canvas", "button", "input", "select", "textarea", "form":
				found = true
				return
			case "img":
				if !trackingPixel(x) {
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

// nodeElementsLimit 统计子元素数量，超过 limit 立即返回 limit+1。
func nodeElementsLimit(n *html.Node, limit int) int {
	count := 0
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if count > limit {
			return
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode {
				count++
				if count > limit {
					return
				}
			}
			walk(c)
		}
	}
	walk(n)
	return count
}
