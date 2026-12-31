package main

import (
	"bytes"
	"strings"
)

// 通用模式（generic）让侧车在没有该站点的 CSS 选择器规则时也能参与净化：
// 不再依赖“域名 → 选择器”映射，而是按 class/id 里的广告词根 + 页面结构证据
// 判定候选，命中后整段删除。
//
// 与 internal/rules 的 DOMClean v2 保持同一套口径（词根表/正文排除/证据），
// 但这里是字节级实现，无法做完整 DOM 遍历，所以额外用 inner 的 "<" 数量
// 近似元素数、用 inner 里的 feature 字符串做结构证据。

// genStrongRoots 是强广告词根：命中即候选。
var genStrongRoots = []string{
	"advert", "adsbygoogle", "adslot", "adunit", "adbox", "adwrap", "adzone",
	"adplace", "adholder", "adframe", "adlayer", "adlabel", "sponsor",
	"commercial", "dfp", "taboola", "outbrain", "prebid", "guanggao", "tuiguang",
}

// genTokenStrong 是“单独词元就等于广告位”的词。
var genTokenStrong = map[string]bool{
	"ad": true, "ads": true, "adv": true, "advert": true, "adverts": true,
	"advertising": true, "advertisement": true, "advertorial": true,
	"sponsor": true, "sponsored": true, "adsbygoogle": true,
	"adslot": true, "adunit": true, "adbox": true, "adwrap": true, "adzone": true,
}

// genWeakRoots 需要叠加结构证据。
var genWeakRoots = map[string]bool{
	"promo": true, "promos": true, "banner": true, "banners": true, "gg": true, "adx": true, "tj": true,
}

// genContentTokens 是正文语义；出现任一即放弃，宁可漏删。
var genContentTokens = map[string]bool{
	"content": true, "article": true, "main": true, "search": true, "result": true,
	"results": true, "comment": true, "comments": true, "player": true, "video": true,
	"post": true, "detail": true, "story": true, "header": true, "footer": true,
	"nav": true, "navigation": true, "menu": true, "toolbar": true, "sidebar": true,
	"cover": true, "gallery": true, "product": true, "price": true, "rating": true,
	"review": true, "author": true, "profile": true, "avatar": true, "thumbnail": true,
	"media": true, "image": true, "figure": true, "form": true, "input": true,
	"button": true, "modal": true, "dialog": true, "title": true, "heading": true,
	"description": true, "summary": true, "logo": true, "icon": true, "brand": true,
	"wenzhang": true, "zhengwen": true, "neirong": true, "xiangqing": true,
}

// genTags 是允许作为广告容器被删除的标签。
var genTags = map[string]bool{
	"div": true, "section": true, "aside": true, "li": true, "ul": true,
	"figure": true, "ins": true, "iframe": true, "amp-ad": true, "span": true,
	"a": true, "p": true, "picture": true, "object": true, "embed": true,
}

// generic 模式的体积上限：没有证据时只处理小壳；有证据时放宽。
const (
	genBareLimit     = 16 * 1024
	genEvidenceLimit = 512 * 1024
	genWeakLimit     = 128 * 1024
	genBareNodes     = 32
)

// genHydrationMarkers 是各前端框架在服务端 HTML 里留下的水合标记。
// 命中任一即认为该页是 SSR + hydration 页面：服务端删节点会让前端对不齐，
// 表现为组件重复挂载、播放器拿不到实例，所以整页跳过。
var genHydrationMarkers = [][]byte{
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

// hasHydrationMarkers 按内容判定水合页，不再依赖域名名单：
// 同一域名下静态页照常净化，只有真带水合标记的响应才跳过。
func hasHydrationMarkers(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	head := body
	if len(head) > 512*1024 {
		head = head[:512*1024]
	}
	for _, m := range genHydrationMarkers {
		if bytes.Contains(head, m) {
			return true
		}
	}
	return false
}

// genEvidence 判断 inner 里是否存在广告结构证据。
func genEvidence(inner []byte) bool {
	if len(inner) == 0 {
		return false
	}
	low := bytes.ToLower(inner)
	for _, m := range []string{"<iframe", "<ins", "<amp-ad", "data-ad", "data-google-query", "data-sponsored"} {
		if bytes.Contains(low, []byte(m)) {
			return true
		}
	}
	for _, m := range []string{"广告", "赞助", "推广"} {
		if bytes.Contains(inner, []byte(m)) {
			return true
		}
	}
	return false
}

// genCountNodes 用 "<" 出现次数近似子元素数量。
func genCountNodes(inner []byte) int {
	return bytes.Count(inner, []byte("<"))
}

// genericHit 判断一个开始标签是否可作为通用广告容器删除。
func genericHit(t startTag, inner []byte, host string) bool {
	if !genTags[t.name] {
		return false
	}
	class := ""
	if v, ok := t.attrs["class"]; ok && v != "\x00" {
		class = v
	}
	id := ""
	if v, ok := t.attrs["id"]; ok && v != "\x00" {
		id = v
	}
	if class == "" && id == "" {
		// 纯 data-ad* 不用 class/id 也成立。
		for k := range t.attrs {
			if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") {
				return len(inner) <= genBareLimit && genCountNodes(inner) <= genBareNodes
			}
		}
		return false
	}
	strong, weak := genRootHits(id, class)
	if strong == 0 && weak == 0 {
		return false
	}
	for _, tok := range genTokens(id + " " + class) {
		if genContentTokens[tok] {
			return false
		}
	}
	ev := false
	for k := range t.attrs {
		if strings.HasPrefix(k, "data-ad") || strings.HasPrefix(k, "data-google-query") ||
			strings.HasPrefix(k, "data-sponsored") || strings.HasPrefix(k, "data-promoted") {
			ev = true
		}
	}
	if !ev {
		ev = genEvidence(inner)
	}
	nodes := genCountNodes(inner)
	if strong == 0 {
		// 弱词根：必须有证据。
		if !ev || len(inner) > genWeakLimit || nodes > genBareNodes*4 {
			return false
		}
		return true
	}
	if ev {
		return len(inner) <= genEvidenceLimit
	}
	// 强词根但没有证据：只删明确的小壳，避免误伤页面骨架。
	return len(inner) <= genBareLimit && nodes <= genBareNodes
}

func genTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == ':' || r == '.'
	})
}

func genRootHits(id, class string) (strong, weak int) {
	seen := map[string]bool{}
	for _, tok := range genTokens(id + " " + class) {
		if tok == "" || seen[tok] {
			continue
		}
		seen[tok] = true
		if genTokenStrong[tok] {
			strong++
			continue
		}
		hit := false
		for _, root := range genStrongRoots {
			if strings.Contains(tok, root) {
				strong++
				hit = true
				break
			}
		}
		if hit {
			continue
		}
		if genWeakRoots[tok] {
			weak++
		}
	}
	return strong, weak
}
