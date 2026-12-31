package rules

import (
	"strings"
)

// cssRule 是一条元素隐藏规则：selector 命中 pos 中任一域名后缀时对该站点生效。
// pos 为空表示通用规则；neg 中的域名后缀在本次请求中排除该规则。
type cssRule struct {
	Sel string
	Pos []string
	Neg []string
}

// cosmetic 存放解析后的元素隐藏规则。数量有限制，避免恶意列表把注入撑爆。
const (
	maxGenericCSS  = 1200
	maxCSSSelector = 512
	maxGenericKB   = 48
)

// cosmeticSeps 是支持的元素隐藏分隔符，长分隔符必须先匹配。
var cosmeticSeps = []struct {
	sep string
	exc bool
}{
	{"#@$#", true},
	{"#$#", false},
	{"#@%#", true},
	{"#%#", false},
	// uBO extended CSS：`#$?#` / `#@$?#`（:has/:contains/:upward 等）。
	// 缺这两项会让整行落到 parseNetRule 被误当网络规则，污染 netCount。
	{"#@$?#", true},
	{"#$?#", false},
	{"#@?#", true},
	{"#?#", false},
	{"#@#", true},
	{"##", false},
}

type scriptletRule struct {
	Raw string // +js(...) 括号内的参数原文，如 "set-constant,foo,false"
}

// addCosmetic 解析一行元素隐藏规则，返回是否已消费该行。
func (s *Set) addCosmetic(line string) bool {
	// HTML 过滤：$$ 删除节点，$@$ 为对应例外；必须在 ## 等分隔符之前判断。
	if i := strings.Index(line, "$@$"); i >= 0 {
		return s.addHTMLFilter(line, i, "$@$", true)
	}
	if i := strings.Index(line, "$$"); i >= 0 {
		return s.addHTMLFilter(line, i, "$$", false)
	}
	// 样式/脚本注入规则：#$# 自定义 CSS，#%# 自定义 JS
	hasSep := false
	for _, c := range cosmeticSeps {
		if strings.Contains(line, c.sep) {
			hasSep = true
			break
		}
	}
	if !hasSep {
		return false
	}

	exc := false
	sep := ""
	idx := -1
	for _, c := range cosmeticSeps {
		if i := strings.Index(line, c.sep); i >= 0 {
			idx, sep, exc = i, c.sep, c.exc
			break
		}
	}
	if idx < 0 {
		return false
	}
	hostPart := strings.TrimSpace(line[:idx])
	sel := strings.TrimSpace(line[idx+len(sep):])

	// #$# 自定义 CSS，原样注入；#%# 自定义 JS / //scriptlet(...)
	if sep == "#$#" || sep == "#@$#" || sep == "#%#" || sep == "#@%#" {
		if sel == "" {
			return true
		}
		pos, neg := parseCosmeticHosts(hostPart)
		if sep == "#$#" || sep == "#@$#" {
			if len(sel) > 2048 || strings.Contains(strings.ToLower(sel), "</style") {
				return true
			}
			if sep == "#@$#" {
				s.addRawCSSException(pos, sel)
			} else {
				s.addRawCSS(pos, neg, sel)
			}
			return true
		}
		if strings.Contains(strings.ToLower(sel), "</script") {
			return true
		}
		if sep == "#@%#" {
			if raw, ok := adguardScriptlet(sel); ok {
				s.addScriptletException(pos, scriptletRule{Raw: raw})
			} else {
				s.addRawScriptException(pos, sel)
			}
			return true
		}
		if raw, ok := adguardScriptlet(sel); ok {
			s.addScriptlet(pos, neg, scriptletRule{Raw: raw})
			return true
		}
		s.addRawScript(pos, neg, sel)
		return true
	}

	// ##+js(...) scriptlet：收集后在 HTML 里注入轻量运行时执行
	if strings.HasPrefix(sel, "+js(") && strings.HasSuffix(sel, ")") {
		raw := strings.TrimSpace(sel[4 : len(sel)-1])
		if raw == "" || exc {
			return true
		}
		pos, neg := parseCosmeticHosts(hostPart)
		s.addScriptlet(pos, neg, scriptletRule{Raw: raw})
		return true
	}

	if sel == "" || len(sel) > maxCSSSelector {
		return true
	}
	// AdGuard 的 { remove: true; } 之类 style 块无法表达成固定 display:none
	if strings.Contains(sel, "{") || strings.Contains(sel, "}") {
		return true
	}
	if !validSelector(sel) {
		return true
	}

	var pos, neg []string
	if hostPart != "" {
		for _, d := range strings.Split(hostPart, ",") {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" || d == "*" {
				continue
			}
			if strings.HasPrefix(d, "~") {
				if dd := strings.Trim(d[1:], "."); isDomain(dd) {
					neg = append(neg, dd)
				}
				continue
			}
			d = strings.Trim(d, ".")
			if isDomain(d) {
				pos = append(pos, d)
			}
		}
	}

	rule := cssRule{Sel: sel, Pos: pos, Neg: neg}
	if exc {
		if len(pos) == 0 {
			s.cssExcGen = append(s.cssExcGen, rule)
		} else {
			for _, d := range pos {
				s.cssExcHost[d] = append(s.cssExcHost[d], rule)
			}
		}
		return true
	}

	if len(pos) == 0 {
		if len(s.cssGen) < maxGenericCSS {
			s.cssGen = append(s.cssGen, rule)
			s.cssCount++
		}
	} else {
		for _, d := range pos {
			s.cssHost[d] = append(s.cssHost[d], rule)
			s.cssCount++
		}
	}
	return true
}

// validSelector 挡掉非 CSS 语法和浏览器不支持的伪类，避免整条样式失效。
// parseCosmeticHosts 解析 ## 左侧的域名列表，支持 ~ 取反。
func parseCosmeticHosts(hostPart string) (pos, neg []string) {
	for _, d := range strings.Split(hostPart, ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || d == "*" {
			continue
		}
		if strings.HasPrefix(d, "~") {
			if dd := strings.Trim(d[1:], "."); isDomain(dd) {
				neg = append(neg, dd)
			}
			continue
		}
		d = strings.Trim(d, ".")
		if isDomain(d) {
			pos = append(pos, d)
		}
	}
	return pos, neg
}

// addRawCSS 保存 #$# 的自定义样式，随站点一起注入。neg 中的域名在
// 输出时排除，支持 AdGuard 的 ~domain 语义。
func (s *Set) addRawCSS(pos, neg []string, css string) {
	if len(pos) == 0 {
		if len(s.cssRawGen) < 300 {
			s.cssRawGen = append(s.cssRawGen, css)
		}
	} else {
		for _, d := range pos {
			if len(s.cssRawHost[d]) < 100 {
				s.cssRawHost[d] = append(s.cssRawHost[d], css)
			}
		}
	}
	for _, d := range neg {
		if len(s.cssRawNegHost[d]) < 100 {
			s.cssRawNegHost[d] = append(s.cssRawNegHost[d], css)
		}
	}
}

// addRawCSSException 保存 #@$# 例外；输出时按 CSS 原文精确撤销。
func (s *Set) addRawCSSException(pos []string, css string) {
	if len(pos) == 0 {
		if len(s.cssRawExcGen) < 300 {
			s.cssRawExcGen = append(s.cssRawExcGen, css)
		}
		return
	}
	for _, d := range pos {
		if len(s.cssRawExcHost[d]) < 100 {
			s.cssRawExcHost[d] = append(s.cssRawExcHost[d], css)
		}
	}
}

// addRawScript 保存 #%# 裸 JS；是否真正注入由运行时开关决定。
func (s *Set) addRawScript(pos, neg []string, js string) {
	if len(pos) == 0 {
		if len(s.rawScriptGen) < 100 {
			s.rawScriptGen = append(s.rawScriptGen, js)
		}
	} else {
		for _, d := range pos {
			if len(s.rawScriptHost[d]) < 100 {
				s.rawScriptHost[d] = append(s.rawScriptHost[d], js)
			}
		}
	}
	for _, d := range neg {
		if len(s.rawScriptNegHost[d]) < 100 {
			s.rawScriptNegHost[d] = append(s.rawScriptNegHost[d], js)
		}
	}
}

// addRawScriptException 保存 #@%# 裸 JS 例外；pos 为空表示全局撤销。
func (s *Set) addRawScriptException(pos []string, js string) {
	if len(pos) == 0 {
		if len(s.rawScriptExcGen) < 300 {
			s.rawScriptExcGen = append(s.rawScriptExcGen, js)
		}
		return
	}
	for _, d := range pos {
		if len(s.rawScriptExcHost[d]) < 100 {
			s.rawScriptExcHost[d] = append(s.rawScriptExcHost[d], js)
		}
	}
}

// addScriptletException 保存 #@%# 的 //scriptlet(...) 例外。
func (s *Set) addScriptletException(pos []string, r scriptletRule) {
	if len(pos) == 0 {
		if len(s.scriptExcGen) < 200 {
			s.scriptExcGen = append(s.scriptExcGen, r)
		}
		return
	}
	for _, d := range pos {
		if len(s.scriptExcHost[d]) < 100 {
			s.scriptExcHost[d] = append(s.scriptExcHost[d], r)
		}
	}
}

func (s *Set) addScriptlet(pos, neg []string, r scriptletRule) {
	if len(pos) == 0 {
		if len(s.scriptGen) < 200 {
			s.scriptGen = append(s.scriptGen, r)
		}
	} else {
		for _, d := range pos {
			s.scriptHost[d] = append(s.scriptHost[d], r)
		}
	}
	for _, d := range neg {
		s.scriptNegHost[d] = append(s.scriptNegHost[d], r)
	}
}

// adguardScriptlet 把 //scriptlet('name', 'arg') 转成内部 "name, arg" 形式。
func adguardScriptlet(body string) (string, bool) {
	const prefix = "//scriptlet("
	if !strings.HasPrefix(strings.ToLower(body), prefix) || !strings.HasSuffix(body, ")") {
		return "", false
	}
	inner := strings.TrimSpace(body[len(prefix) : len(body)-1])
	var out []string
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(inner) {
				i++
				b.WriteByte(inner[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ',':
			out = append(out, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	if quote != 0 {
		return "", false
	}
	out = append(out, strings.TrimSpace(b.String()))
	if len(out) == 0 || out[0] == "" {
		return "", false
	}
	return strings.Join(out, ", "), true
}

// unsafePageHide 拦掉会命中页面骨架/内容容器整段子元素的过宽隐藏规则。
// 典型是 AdGuard 移动端列表里的 Baidu 规则：
//
//	#content_left > [class][style]:not([id])
//	#content_left > div[class][style]:not([id])
//	#content_left > [style*="important"]
//
// 这些规则会把搜索结果的直接子项整批 display:none，表现就是搜索页空白。
func unsafePageHide(sel string) bool {
	low := strings.ToLower(strings.TrimSpace(sel))
	switch low {
	case "html", "body", "*", ":root", "html, body", "body, html":
		return true
	}
	parts := strings.Split(low, ">")
	if len(parts) < 2 {
		return false
	}
	base := strings.TrimSpace(parts[0])
	if !isPageContainer(base) {
		return false
	}
	target := strings.TrimSpace(parts[1])
	if isGenericTarget(target) {
		return true
	}
	// 形如 #content_left > [class] > [id*="00"] > div：
	// 第一层就是泛化容器，最后一层又是无 class/id 的 div，也按骨架保护。
	if len(parts) >= 3 && isGenericTarget(target) && isGenericTarget(strings.TrimSpace(parts[len(parts)-1])) {
		return true
	}
	return false
}

func isPageContainer(s string) bool {
	s = strings.TrimSpace(s)
	for _, p := range []string{
		"#content_left", "#content_right", "#results", "#main", "#wrapper",
		"#app", "#root", "#container", ".container", "#__next", "body", "html",
		"#search", "#rso", "#b_results", "#b_content", "main", "article", "[role=\"main\"]",
	} {
		if s == p || strings.HasPrefix(s, p+" ") || strings.HasPrefix(s, p+"[") ||
			strings.HasPrefix(s, p+":") || strings.HasPrefix(s, p+".") {
			return true
		}
	}
	return false
}

func isGenericTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return true
	}
	// :not(...) 里的 .result/.result-op 只是排除条件，不代表目标本身是具体的
	// 结果容器。先剥掉否定条件，避免把
	// #results > div[class]:not(.result):not(.result-op)
	// 误判成“只隐藏广告”的精确规则。
	s = stripNegation(s)
	// 去掉标签名后，若没有正向 class/id/数据属性，只剩 [class]/[style]/:not() 这类泛化条件，就视为宽规则。
	base := s
	for _, tag := range []string{"div", "tbody", "ul", "li", "section", "main", "article"} {
		if strings.HasPrefix(base, tag) {
			base = strings.TrimSpace(base[len(tag):])
			break
		}
	}
	if strings.Contains(base, ".") || strings.Contains(base, "#") ||
		strings.Contains(base, "[data-") || strings.Contains(base, ":has(") {
		return false
	}
	return true
}

// stripNegation 去掉选择器里的 :not(...) 片段，支持括号嵌套但不处理引号内的
// 极端情况；用于安全判断，不影响真正交给浏览器的原始选择器。
func stripNegation(s string) string {
	for {
		i := strings.Index(s, ":not(")
		if i < 0 {
			return strings.TrimSpace(s)
		}
		open := i + 5
		depth := 1
		j := open
		for j < len(s) && depth > 0 {
			switch s[j] {
			case '(':
				depth++
			case ')':
				depth--
			}
			j++
		}
		if depth != 0 {
			return strings.TrimSpace(s)
		}
		s = s[:i] + s[j:]
	}
}

// unsafeContentChildHide 拦住“内容模块 > 通用卡片”这种把模块内所有卡片一起
// 隐藏的规则。腾讯视频的 .video-card-module > .card-wrap 就是典型：目标
// class 没有任何广告语义，却会隐藏该模块下的全部视频卡。
func unsafeContentChildHide(sel string) bool {
	low := strings.ToLower(strings.TrimSpace(sel))
	low = stripNegation(low)
	if strings.Contains(low, ":has(") {
		return false
	}
	parts := strings.Split(low, ">")
	if len(parts) != 2 {
		return false
	}
	base := strings.TrimSpace(parts[0])
	target := strings.TrimSpace(parts[1])
	if !contentModule(base) {
		return false
	}
	if !strings.HasPrefix(target, ".") {
		return false
	}
	cls := strings.TrimPrefix(target, ".")
	if cls == "" || strings.ContainsAny(cls, " [.:#") {
		return false
	}
	return !hasAdToken(cls)
}

// cssStructuralSelector 拦掉直接命中页面结构、表单或通用标签的隐藏规则。
// 这类规则通常来自过时的通用列表：命中后不是隐藏广告，而是把导航、正文或
// 整个交互区域一起 display:none。
func cssStructuralSelector(sel string) bool {
	low := strings.ToLower(strings.TrimSpace(sel))
	if low == "" {
		return true
	}
	if strings.HasPrefix(low, "*") {
		return true
	}
	// 取选择器最左侧的标签名；以 . # [ : 开头的规则没有标签名，交给后面的
	// class/id/属性判断。
	i := 0
	for i < len(low) && (isHTMLName(low[i]) || low[i] == '-') {
		i++
	}
	if i == 0 {
		if strings.Contains(low, "[role=") {
			for _, role := range []string{"main", "search", "banner", "navigation", "contentinfo", "complementary"} {
				if strings.Contains(low, `[role="`+role+`"]`) || strings.Contains(low, `[role=`+role+`]`) ||
					strings.Contains(low, `[role='`+role+`']`) {
					return true
				}
			}
		}
		return false
	}
	switch low[:i] {
	case "html", "body", "head", "main", "article", "nav", "header", "footer",
		"aside", "form", "section", "dialog", "menu", "table", "ul", "li",
		"div", "span", "a", "img", "input", "button", "select", "textarea",
		"iframe", "video", "audio", "canvas", "svg":
		// 只有裸标签才算宽；div.ad、header.ad-banner 这类带具体 class/id 的
		// 规则仍交给后面的语义判断。
		rest := strings.TrimSpace(low[i:])
		if rest == "" || rest == "*" || strings.HasPrefix(rest, ">") {
			return true
		}
	}
	return false
}

// cssProtectedToken 判断选择器是否命中正文/导航/播放器等受保护语义。
func cssProtectedToken(sel string) bool {
	for _, t := range cssTokens(sel) {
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

func cssTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// selectorAdSignal 判断选择器自身是否带有明确的广告语义。通用规则必须
// 有这种信号才允许注入；只靠 .banner、.card、[class] 这类泛化选择器的
// 规则一律丢弃，避免列表过时后把正常内容隐藏。
func selectorAdSignal(sel string) bool {
	return hasAdToken(strings.Join(cssTokens(sel), " "))
}

// splitSelectorList 按顶层逗号拆分选择器列表；括号、方括号和引号内的逗号
// 不拆。规则里常见的 `##.ad, .content` 必须逐项判断，不能因为有 .ad 就把
// 后面的正文选择器一并放行。
func splitSelectorList(s string) []string {
	var out []string
	start, depth := 0, 0
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote && (i == 0 || s[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

// unsafeCSSSelector 是 CSS 注入和 DOM 删除共用的保守判断。
// generic=true 时额外要求选择器带广告语义；站点专属规则只做骨架/结构保护，
// 以免把站点自定义的非广告命名（如 .gg-floor-module）全部误杀。
func unsafeCSSSelector(sel string, generic bool) bool {
	low := strings.ToLower(strings.TrimSpace(sel))
	parts := splitSelectorList(low)
	if len(parts) > 1 {
		for _, p := range parts {
			if unsafeCSSSelector(p, generic) {
				return true
			}
		}
		return false
	}
	if unsafePageHide(low) || unsafeContentChildHide(low) {
		return true
	}
	if cssStructuralSelector(low) {
		return true
	}
	ad := selectorAdSignal(low)
	if ad {
		return false
	}
	if cssProtectedToken(low) {
		return true
	}
	return generic
}

func contentModule(s string) bool {
	tokens := splitTokens(s)
	for _, t := range tokens {
		if hasAdToken(t) {
			return false
		}
	}
	for _, t := range tokens {
		switch t {
		case "video", "card", "module", "feed", "list", "content", "container",
			"search", "result", "player", "article", "story", "post", "item", "grid":
			return true
		}
	}
	return false
}

func hasAdToken(s string) bool {
	for _, t := range splitTokens(s) {
		switch t {
		case "ad", "ads", "advert", "adverts", "advertising", "advertisement",
			"sponsor", "sponsored", "promo", "promotion", "promoted",
			"adsbygoogle", "adslot", "adunit", "dfp", "taboola", "outbrain",
			"prebid", "vast", "popup", "interstitial":
			return true
		}
	}
	return false
}

func splitTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == ':' || r == '.'
	})
}

func validSelector(sel string) bool {
	bad := []string{
		":has-text", ":-abp-", ":style(", ":remove(", ":upward", ":xpath",
		":matches-", ":watch-attr", "##", ":contains(", "+js(",
		":matches-css", ":nth-ancestor", ":if(", ":if-not(", ":min-text-length",
		":remove-attr", ":remove-class", "\\"}
	low := strings.ToLower(sel)
	for _, b := range bad {
		if strings.Contains(low, b) {
			return false
		}
	}
	if strings.HasPrefix(sel, "^") || strings.HasPrefix(sel, "!") {
		return false
	}
	return true
}

// antiAdblockTrigger 判断这条隐藏规则是否会触发 B 站的“反广告拦截”检测。
//
// B 站首页会遍历 a[href*="cm.bilibili.com"]，只要其中任意一个的
// getComputedStyle().display == "none"，就把页面判定为装了拦截插件，
// 然后在广告位/卡片上盖一层「该内容被AdGuard/AdBlock类插件屏蔽」的提示。
// 因此这类直接隐藏 cm 链接的规则必须丢掉，改由隐藏整卡/整壳实现。
func antiAdblockTrigger(sel string) bool {
	low := strings.ToLower(sel)
	if !strings.Contains(low, "cm.bilibili.com") {
		return false
	}
	// 通过 :has() 隐藏「包含 cm 链接的容器」不会让链接自身 display:none，是安全的；
	// 只有直接命中 <a> 本体的规则才触发检测。
	return !strings.Contains(low, ":has(")
}

func suffixOff(m map[string]bool, host string) bool {
	if len(m) == 0 {
		return false
	}
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels); i++ {
		if m[strings.Join(labels[i:], ".")] {
			return true
		}
	}
	return false
}

func (s *Set) cssFor(host string) (gen, site []string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	excluded := map[string]bool{}

	applyExc := func(list []cssRule) {
		for _, r := range list {
			if cssRuleApplies(r, host, nil) {
				excluded[r.Sel] = true
			}
		}
	}
	applyExc(s.cssExcGen)
	for _, d := range hostSuffixes(host) {
		applyExc(s.cssExcHost[d])
	}

	appendSels := func(list []cssRule, allowGeneric bool, dst *[]string) {
		for _, r := range list {
			if !allowGeneric && len(r.Pos) == 0 {
				continue
			}
			if excluded[r.Sel] || antiAdblockTrigger(r.Sel) {
				continue
			}
			// 一些移动端列表会写出 #content_left > [class][style]:not([id])
			// 这类“把内容容器下所有带 class/style 的直接子元素都隐藏”的规则。
			// 它会把搜索结果/正文整段抹掉，表现就是页面空白，必须当页面骨架保护起来。
			if unsafeCSSSelector(r.Sel, len(r.Pos) == 0) {
				continue
			}
			if cssRuleApplies(r, host, nil) {
				*dst = append(*dst, r.Sel)
			}
		}
	}
	if !suffixOff(s.genOff, host) {
		appendSels(s.cssGen, true, &gen)
	}

	// 内置站点规则：列表更新慢或规则写法过时导致的漏网容器，随引擎一起兜底。
	// 放在站点规则之前，避免被 48KB/64KB 截断丢掉。
	for _, d := range hostSuffixes(host) {
		if extra, ok := builtinCosmetic[d]; ok {
			for _, sel := range extra {
				if !excluded[sel] {
					site = append(site, sel)
				}
			}
		}
	}

	if !suffixOff(s.specOff, host) {
		for _, d := range hostSuffixes(host) {
			appendSels(s.cssHost[d], false, &site)
		}
	}
	return gen, site
}

// builtinCosmetic 是随程序内置的站点隐藏规则（选择器直接写死，不再解析列表）。
var builtinCosmetic = map[string][]string{
	"bilibili.com": {
		// 广告卡本身 + 外层栅格容器一起隐藏，避免卡片消失后留下空白占位
		`.feed-card:has(.bili-video-card__info--ad)`,
		`.bili-feed-card:has(.bili-video-card__info--ad)`,
		`.bili-video-card:has(.bili-video-card__info--ad)`,
		`.bili-video-card:has(.bili-video-card__info--creative-ad)`,
		`.feed-card:has(.bili-video-card__info--creative-ad)`,
		`.bili-feed-card:has(.bili-video-card__info--creative-ad)`,
		`.floor-single-card:has(.bili-video-card__info--ad)`,
		`.video-card-common:has(.bili-video-card__info--ad)`,
		`.bili-dyn-ads`,
		`.ad-report`,
		`.slide_ad`,
		// 首页顶部横幅广告位：SSR 里就是一个空的 __scale-wrap 壳 + cm 链接，
		// 只隐藏 <a> 会留下整条等比高度空白，必须连壳一起收掉
		`.bili-video-card__wrap.__scale-wrap:has(> a[href^="//cm.bilibili.com"])`,
		`.__scale-wrap:has(> a[href^="//cm.bilibili.com"])`,
		`.bili-video-card__wrap:has(> a[href^="//cm.bilibili.com"])`,
		`.bili-video-card__image:has(a[href^="//cm.bilibili.com"])`,
		// 推广位容器（广告区域内嵌 iframe/DOM 被拦后留框）
		`.bili-video-card__wrap:has(a[href*="cm.bilibili.com"])`,
		// 2026-12 首页信息流实测：广告卡没有 info--ad 标记，只有右下角
		// “广告”文字；唯一稳定特征是落地链接带 pbaes 广告追踪或 creative_id。
		// 命中后连 .feed-card 栅格单元一起隐藏，避免留下空格。
		`.feed-card:has(a[href*="track_id=pbaes"])`,
		`.bili-feed-card:has(a[href*="track_id=pbaes"])`,
		`.feed-card:has(a[href*="creative_id="])`,
		`.bili-feed-card:has(a[href*="creative_id="])`,
		`.bili-video-card:has(a[href*="track_id=pbaes"])`,
		`.bili-video-card:has(a[href*="creative_id="])`,
		`#slide_ad`,
		`.gg-floor-module`,
		// B 站自带的“检测到插件”提示条，即使误判也不让它露出来
		`.adblock-tips`,
		`.adblock-tip`,
		// 广告接口（x/web-show/res/locs、x/vip/ads/materials）被过滤后，B 站首页
		// 右侧推荐楼层会留下写着“加载失败”的空壳容器，占掉首屏一大块位置。
		// 这是广告位加载失败的残留占位，不是内容被误删，按内容特征整块隐藏。
		// 只能命中 .recommended-swipe 这一层；祖先 .recommended-container_floor-aside
		// 装着整条首页信息流（实测 95 张卡片全在里面），隐藏祖先会把首页清空。
		`.recommended-swipe:has(.recommended-swipe-body-error)`,
		`.recommended-swipe-body-error`,
	},
	"kafan.cn": {
		`#content_top`,
		`.comeing_show_box`,
	},
}

// hostSuffixes 返回 host 及其所有父级后缀：www.a.com → [www.a.com a.com com]
func hostSuffixes(host string) []string {
	labels := strings.Split(host, ".")
	out := make([]string, 0, len(labels))
	for i := range labels {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// cssRuleApplies 判断规则是否作用于该 host；pos 为空时按通用规则处理。
func cssRuleApplies(r cssRule, host string, _ map[string]bool) bool {
	for _, n := range r.Neg {
		if suffixHit(host, n) {
			return false
		}
	}
	if len(r.Pos) == 0 {
		return true
	}
	for _, d := range r.Pos {
		if suffixHit(host, d) {
			return true
		}
	}
	return false
}

// rawCSSFor 返回通用与站点专属的 #$# 自定义样式。
func (s *Set) rawCSSFor(host string) []string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	out := append([]string{}, s.cssRawGen...)
	for _, suf := range hostSuffixes(host) {
		out = append(out, s.cssRawHost[suf]...)
	}
	// 撤销 #@$# 例外与 ~domain 排除。
	exc := map[string]bool{}
	neg := map[string]bool{}
	for _, css := range s.cssRawExcGen {
		exc[css] = true
	}
	for _, suf := range hostSuffixes(host) {
		for _, css := range s.cssRawExcHost[suf] {
			exc[css] = true
		}
		for _, css := range s.cssRawNegHost[suf] {
			neg[css] = true
		}
	}
	if len(exc) == 0 && len(neg) == 0 {
		return out
	}
	keep := out[:0]
	for _, css := range out {
		if exc[css] || neg[css] {
			continue
		}
		keep = append(keep, css)
	}
	return keep
}

// RawScriptJS 返回 #%# 裸脚本；调用方需自行确认 raw_scriptlets 开关。
func (s *Set) RawScriptJS(host string, max int) string {
	if max <= 0 {
		max = 4096
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	var list []string
	list = append(list, s.rawScriptGen...)
	neg := map[string]bool{}
	for _, js := range s.rawScriptExcGen {
		neg[js] = true
	}
	for _, suf := range hostSuffixes(host) {
		list = append(list, s.rawScriptHost[suf]...)
		for _, js := range s.rawScriptNegHost[suf] {
			neg[js] = true
		}
		for _, js := range s.rawScriptExcHost[suf] {
			neg[js] = true
		}
	}
	var b strings.Builder
	n := 0
	for _, js := range list {
		js = strings.TrimSpace(js)
		if js == "" || neg[js] {
			continue
		}
		if b.Len()+len(js) > max {
			break
		}
		b.WriteString("try{(function(){")
		b.WriteString(js)
		b.WriteString("\n})()}catch(e){}\n")
		n++
	}
	return b.String()
}

// SanitizeCSS 对已经拼好的 "selector{...}" CSS 再做一次骨架保护。
// Rust 主引擎的 CSS 由其内部规则集直接返回，不经过 Go 的 cssFor 过滤；
// 注入前统一过这一层，避免两套引擎在宽规则上出现安全差异。
// host 可选：传入时允许命中该站点内置规则的非广告命名选择器，避免把
// .gg-floor-module 这类已知广告容器当成泛化规则丢掉。
func SanitizeCSS(css string, hostOpt ...string) (string, int) {
	host := ""
	if len(hostOpt) > 0 {
		host = strings.ToLower(strings.TrimSuffix(hostOpt[0], "."))
	}
	allow := builtinCSSAllow(host)
	var b strings.Builder
	n := 0
	for len(css) > 0 {
		end := strings.IndexByte(css, '}')
		if end < 0 {
			break
		}
		chunk := css[:end+1]
		rest := css[end+1:]
		sel := chunk
		if i := strings.IndexByte(chunk, '{'); i >= 0 {
			sel = chunk[:i]
		}
		sel = strings.TrimSpace(sel)
		// @media / @supports 等块原样保留，交给浏览器处理。
		if strings.HasPrefix(sel, "@") || allow[sel] || !unsafeCSSSelector(sel, true) {
			b.WriteString(chunk)
			n++
		}
		css = rest
	}
	return b.String(), n
}

// builtinCSSAllow 返回该站点内置隐藏规则的选择器集合。这些规则是随程序
// 维护的，目标明确，允许它们绕过“通用选择器必须有广告 token”的检查。
func builtinCSSAllow(host string) map[string]bool {
	allow := map[string]bool{}
	if host == "" {
		return allow
	}
	for _, d := range hostSuffixes(host) {
		for _, sel := range builtinCosmetic[d] {
			allow[sel] = true
		}
	}
	return allow
}

// CSSFor 返回该站点应注入的 CSS 选择器集合，受 maxBytes 限制。
// 返回值附带被采纳的选择器数量，便于统计。
type cssEntry struct {
	css string
	n   int
}

func (s *Set) CSSFor(host string, maxBytes int) (string, int) {
	if maxBytes <= 0 {
		maxBytes = 1500 * 1024
	}
	if suffixOff(s.hideOff, strings.ToLower(strings.TrimSuffix(host, "."))) {
		return "", 0
	}

	if v, ok := s.cssCache.Get(host); ok {
		return v.css, v.n
	}

	// 通用选择器只保留前 48KB，避免每页注入上百 KB CSS：既拖慢首屏，
	// 也容易在样式表被截断时把页面样式搞乱；站点专属规则再单独追加。
	gen, site := s.cssFor(host)
	var b strings.Builder
	n := 0
	genCap := maxGenericKB * 1024
	for _, sel := range gen {
		piece := sel + "{display:none!important}"
		if b.Len()+len(piece) > genCap {
			break
		}
		b.WriteString(piece)
		n++
	}
	for _, sel := range site {
		piece := sel + "{display:none!important}"
		if b.Len()+len(piece) > maxBytes {
			break
		}
		b.WriteString(piece)
		n++
	}
	// #$# 自定义 CSS 原样追加，不受选择器数量限制，但仍受总字节上限保护
	for _, raw := range s.rawCSSFor(host) {
		if b.Len()+len(raw) > maxBytes {
			break
		}
		b.WriteString(raw)
		n++
	}
	css := b.String()

	s.cssCache.Put(host, cssEntry{css: css, n: n})
	return css, n
}

// CSSRemoveSelectors 返回可交给 Rust HTML cleaner 的简单强广告选择器。
// 只保留能解析成单复合选择器、且通过安全闸的规则；复杂选择器继续留在
// CSS 注入层，`$$` 规则由 HTMLClean 的全量 DOM 路径处理。
func (s *Set) CSSRemoveSelectors(host string) []string {
	if s == nil {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if v, ok := s.htmlRustHost.Get(host); ok {
		return v
	}

	gen, site := s.cssFor(host)
	seen := make(map[string]bool, 64)
	out := make([]string, 0, 64)
	add := func(list []string) {
		for _, sel := range list {
			if len(out) >= maxHTMLRules || seen[sel] {
				continue
			}
			x, ok := parseHTMLSelectorCached(sel)
			if !ok || !safeCSSRemoveSelector(x) {
				continue
			}
			seen[sel] = true
			out = append(out, sel)
		}
	}
	add(gen)
	add(site)

	s.htmlRustHost.Put(host, out)
	return out
}
