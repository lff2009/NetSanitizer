package semantic

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
)

// 这一层解决“广告数据不在 XHR 里”的问题。
//
// 现在大量站点把首屏数据直接内联进 HTML：
//   - Next.js：<script id="__NEXT_DATA__" type="application/json">{...}</script>
//   - Nuxt：window.__NUXT__ = {...} 或 <script id="__NUXT_DATA__">
//   - 各站自定义：window.__INITIAL_STATE__ / __PRELOADED_STATE__ / __APOLLO_STATE__
//   - 通用：<script type="application/json">...</script>
//
// 这些 JSON 在页面里就是普通文本，规则引擎看不到、CSS 也藏不掉，
// 不在这里剪掉就只能等页面渲染出来再遮。

const (
	// maxHTMLPage 是整页处理上限；超过这个体积的页面直接放弃，
	// 避免为了极少数巨型页面在响应路径上做多次全页扫描。
	maxHTMLPage = 2 << 20
	// maxHTMLRegions 限制单页处理的 JSON 区域数：广告内联数据通常只有 1-2 块，
	// 超过说明这页是数据看板类页面，继续扫只是浪费 CPU。
	maxHTMLRegions = 8
)

// IsHTML 判断 content-type 是否是 HTML 页面。
func IsHTML(ctype string) bool {
	return strings.Contains(strings.ToLower(ctype), "text/html")
}

type htmlRegion struct {
	start int // JSON 值起始偏移
	end   int // JSON 值结束偏移（不含）
	kind  string
	// payload 非空时表示这块数据不是原页面的一段，而是从 JS 字符串里
	// 反转义出来的副本；回写时要重新转义并替换 quoteStart:quoteEnd。
	payload    []byte
	quoteStart int
	quoteEnd   int
	// full/payloadStart 用于 JS 字符串里只改 JSON 片段、保留前后缀
	// （例如 Remix 的 "data: {...}"）。payload 是 full[payloadStart:] 的前缀。
	full         []byte
	payloadStart int
	quote        byte
}

// scriptIDs 是各框架约定的数据脚本 id（小写比较）。
var scriptIDs = []string{
	"__next_data__", "__nuxt_data__", "__apollo_state__",
	"__preloaded_state__", "__initial_state__", "__data__",
	"__remixcontext", "__sveltekit", "astro-island-props",
}

// assignMarkers 是挂在 window/self 上的状态赋值；命中后从等号右侧解析 JSON。
var assignMarkers = []string{
	"window.__INITIAL_STATE__", "self.__INITIAL_STATE__",
	"window.__PRELOADED_STATE__", "window.__APOLLO_STATE__",
	"window.__NUXT__", "self.__NUXT__", "window.__DATA__", "window.__PINIA__",
	"self.__INITIAL_STATE__", "self.__PRELOADED_STATE__",
	"window.__remixContext", "self.__remixContext",
	"window.__astro", "self.__astro",
	"window.__qwik", "self.__qwik",
}

// assignPrefixes 是变量名带随机后缀的框架状态，例如 SvelteKit 的
// __sveltekit_1a2b3c = {...}。只接受前缀后紧跟 = 的形式。
var assignPrefixes = []string{"__sveltekit_"}

// RewriteHTML 从 HTML 里抽取内联 JSON 走同一套剪枝逻辑，再回写页面。
// 影子模式下只产出候选，不改页面（由 Rewrite 内部保证）。
func (e *Engine) RewriteHTML(host string, page []byte) Result {
	res := Result{Body: page, Engine: "go"}
	if e == nil {
		return res
	}
	if e.scorer != nil {
		res.Threshold = e.scorer.ThresholdFor(host)
	}
	if !e.Enabled(host) || len(page) == 0 || len(page) > maxHTMLPage {
		return res
	}
	regions := findJSONRegions(page)
	res.Regions = len(regions)
	if len(regions) == 0 {
		return res
	}
	out := page
	dropped := 0
	changed := false
	var cands []Candidate
	// 从后往前替换，前面的偏移才不会失效。
	for i := len(regions) - 1; i >= 0; i-- {
		r := regions[i]
		if r.payload == nil && (r.start < 0 || r.end > len(out) || r.end <= r.start) {
			continue
		}
		if r.payload != nil && (r.quoteStart < 0 || r.quoteEnd > len(out) || r.quoteEnd <= r.quoteStart) {
			continue
		}
		var chunk []byte
		if r.payload != nil {
			chunk = r.payload
		} else {
			chunk = out[r.start:r.end]
		}
		if !mayContainAd(chunk) && !e.mayContainCustom(chunk) {
			continue
		}
		rr := e.Rewrite(host, chunk)
		res.Scanned += rr.Scanned
		if rr.MaxScore > res.MaxScore {
			res.MaxScore = rr.MaxScore
			res.TopPath = r.kind + rr.TopPath
			res.TopReasons = rr.TopReasons
		}
		cands = append(cands, rr.Candidates...)
		if !rr.Changed || len(rr.Body) == 0 {
			continue
		}
		start, end, repl := r.start, r.end, rr.Body
		if r.payload != nil {
			if r.full != nil {
				full := make([]byte, 0, len(r.full)+len(rr.Body))
				full = append(full, r.full[:r.payloadStart]...)
				full = append(full, rr.Body...)
				if tail := r.payloadStart + len(r.payload); tail < len(r.full) {
					full = append(full, r.full[tail:]...)
				}
				if strings.HasPrefix(r.kind, "atob:") {
					q := r.quote
					if q != '\'' {
						q = '"'
					}
					b64 := base64.StdEncoding.EncodeToString(full)
					repl = make([]byte, 0, len(b64)+2)
					repl = append(repl, q)
					repl = append(repl, b64...)
					repl = append(repl, q)
					start, end = r.quoteStart, r.quoteEnd
				} else {
					enc, err := json.Marshal(string(full))
					if err != nil {
						continue
					}
					start, end, repl = r.quoteStart, r.quoteEnd, enc
				}
			} else {
				// 回写到 JS 字符串内部：必须重新做 JSON 字符串转义，
				// 否则正文里的引号会截断 Next.js 的 flight 数据。
				enc, err := json.Marshal(string(rr.Body))
				if err != nil {
					continue
				}
				start, end, repl = r.quoteStart, r.quoteEnd, enc
			}
		}
		next := make([]byte, 0, len(out)-(end-start)+len(repl))
		next = append(next, out[:start]...)
		next = append(next, repl...)
		next = append(next, out[end:]...)
		out = next
		dropped += rr.Dropped
		changed = true
	}
	res.Candidates = cands
	if changed {
		res.Body = out
		res.Dropped = dropped
		res.Changed = true
	}
	return res
}

// findJSONRegions 找出页面里值得处理的内联 JSON 块。
// 只看已知容器，不做通用“找第一个 {”：误伤脚本字符串的代价远高于漏几块。
func findJSONRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	for _, r := range scriptRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	for _, r := range assignRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	for _, r := range rscRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	for _, r := range prefixAssignRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	for _, r := range remixStreamRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	for _, r := range atobRegions(page) {
		out = append(out, r)
		if len(out) >= maxHTMLRegions {
			return out
		}
	}
	return out
}

// scriptRegions 处理 <script ...>JSON</script> 形式的数据块。
func scriptRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	lower := asciiLower(page)
	for off := 0; ; {
		i := bytes.Index(lower[off:], []byte("<script"))
		if i < 0 {
			break
		}
		tagStart := off + i
		gt := bytes.IndexByte(page[tagStart:], '>')
		if gt < 0 {
			break
		}
		tagEnd := tagStart + gt
		attr := lower[tagStart:tagEnd]
		off = tagEnd + 1
		if !scriptIsData(attr) {
			continue
		}
		close := bytes.Index(lower[off:], []byte("</script"))
		if close < 0 {
			break
		}
		bodyStart := off
		bodyEnd := off + close
		if v := trimJSONSpan(page, bodyStart, bodyEnd); v != nil {
			out = append(out, *v)
		}
		off = bodyEnd
	}
	return out
}

func scriptIsData(attr []byte) bool {
	if bytes.Contains(attr, []byte(`application/json`)) || bytes.Contains(attr, []byte(`+json`)) ||
		bytes.Contains(attr, []byte(`qwik/json`)) || bytes.Contains(attr, []byte(`text/x-json`)) {
		return true
	}
	for _, id := range scriptIDs {
		if bytes.Contains(attr, []byte(id)) {
			return true
		}
	}
	return false
}

// asciiLower 只转换 ASCII 字母，保证返回切片与原文等长——
// 后续所有偏移都直接作用在原页面上，bytes.ToLower 对非 ASCII
// 字符可能改变字节长度，会把切割位置带偏。
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + ('a' - 'A')
		}
	}
	return out
}

// assignRegions 处理 window.__INITIAL_STATE__ = {...} 这类赋值。
func assignRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	for _, m := range assignMarkers {
		off := 0
		for {
			i := bytes.Index(page[off:], []byte(m))
			if i < 0 {
				break
			}
			pos := off + i + len(m)
			off = pos
			// 跳过空白与等号；不是赋值语句就继续找下一处。
			p := pos
			for p < len(page) && isSpace(page[p]) {
				p++
			}
			if p >= len(page) || page[p] != '=' {
				continue
			}
			p++
			for p < len(page) && isSpace(page[p]) {
				p++
			}
			if p >= len(page) {
				break
			}
			end := scanJSONValue(page, p)
			if end < 0 {
				continue
			}
			out = append(out, htmlRegion{start: p, end: end, kind: m + ":"})
			off = end
		}
	}
	return out
}

// prefixAssignRegions 处理变量名带随机后缀的赋值，例如
// __sveltekit_1a2b3c = {"url":...}。
func prefixAssignRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	for _, p := range assignPrefixes {
		off := 0
		for {
			i := bytes.Index(page[off:], []byte(p))
			if i < 0 {
				break
			}
			pos := off + i + len(p)
			off = pos
			q := pos
			for q < len(page) && q < pos+80 && (isNameByte(page[q]) || page[q] == '_' || page[q] == '$') {
				q++
			}
			for q < len(page) && isSpace(page[q]) {
				q++
			}
			if q >= len(page) || page[q] != '=' {
				continue
			}
			q++
			for q < len(page) && isSpace(page[q]) {
				q++
			}
			if q >= len(page) {
				break
			}
			end := scanJSONValue(page, q)
			if end < 0 {
				continue
			}
			out = append(out, htmlRegion{start: q, end: end, kind: p + ":"})
			off = end
		}
	}
	return out
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// remixStreamRegions 处理 Remix 流式注入：
// window.__remixContext.streamController.enqueue("...{\"ad\":...}...")
func remixStreamRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	needle := []byte(".streamController.enqueue(")
	for off := 0; off < len(page); {
		i := bytes.Index(page[off:], needle)
		if i < 0 {
			break
		}
		p := off + i + len(needle)
		for p < len(page) && isSpace(page[p]) {
			p++
		}
		if p >= len(page) || (page[p] != '"' && page[p] != '\'') {
			off = p
			continue
		}
		endQuote := jsStringEnd(page, p)
		if endQuote < 0 {
			off = p
			continue
		}
		body := unescapeJSString(page[p : endQuote+1])
		start := bytes.IndexAny(body, "{[")
		if start < 0 {
			off = endQuote + 1
			continue
		}
		end := scanJSONValue(body, start)
		if end <= start {
			off = endQuote + 1
			continue
		}
		out = append(out, htmlRegion{
			start: 0, end: len(body), kind: "remix:",
			payload: body[start:end], quoteStart: p, quoteEnd: endQuote + 1,
			full: body, payloadStart: start,
		})
		off = endQuote + 1
	}
	return out
}

// atobRegions 处理 atob("base64") 里藏的 JSON。只接受解码后是完整 JSON
// 且长度有界的字符串，避免把普通 base64 图片当数据解析。
func atobRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	needle := []byte("atob(")
	for off := 0; off < len(page) && len(out) < 8; {
		i := bytes.Index(page[off:], needle)
		if i < 0 {
			break
		}
		p := off + i + len(needle)
		for p < len(page) && isSpace(page[p]) {
			p++
		}
		if p >= len(page) || (page[p] != '"' && page[p] != '\'') {
			off = p
			continue
		}
		endQuote := jsStringEnd(page, p)
		if endQuote < 0 || endQuote-p > 1<<20 {
			off = p
			continue
		}
		raw := unescapeJSString(page[p : endQuote+1])
		b64 := strings.TrimSpace(string(raw))
		if len(b64) < 24 {
			off = endQuote + 1
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(b64)
		}
		if err != nil || len(decoded) == 0 || len(decoded) > 1<<20 {
			off = endQuote + 1
			continue
		}
		start := bytes.IndexAny(decoded, "{[")
		if start < 0 {
			off = endQuote + 1
			continue
		}
		end := scanJSONValue(decoded, start)
		if end <= start {
			off = endQuote + 1
			continue
		}
		out = append(out, htmlRegion{
			start: 0, end: len(decoded), kind: "atob:",
			payload: decoded[start:end], quoteStart: p, quoteEnd: endQuote + 1,
			full: decoded, payloadStart: start, quote: page[p],
		})
		off = endQuote + 1
	}
	return out
}

// jsStringEnd 返回 JS 字符串字面量的结束引号下标。
func jsStringEnd(page []byte, start int) int {
	if start >= len(page) {
		return -1
	}
	q := page[start]
	escaped := false
	for i := start + 1; i < len(page); i++ {
		c := page[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == q {
			return i
		}
	}
	return -1
}

//	self.__next_f.push([1,"...{\"adData\":...}..."])
//
// 载荷是转义后的 JS 字符串，这里反转义出 JSON 片段，回写时再转义回去。
func rscRegions(page []byte) []htmlRegion {
	var out []htmlRegion
	needle := []byte("self.__next_f.push(")
	for off := 0; off < len(page); {
		i := bytes.Index(page[off:], needle)
		if i < 0 {
			break
		}
		p := off + i + len(needle)
		// 只接受 push([...,"..."]
		q := p
		for q < len(page) && q < p+64 && page[q] != '"' {
			q++
		}
		if q >= len(page) || page[q] != '"' {
			off = p
			continue
		}
		quoteStart := q
		q++
		escaped := false
		for q < len(page) {
			c := page[q]
			if escaped {
				escaped = false
				q++
				continue
			}
			if c == '\\' {
				escaped = true
				q++
				continue
			}
			if c == '"' {
				q++
				break
			}
			q++
		}
		if q <= quoteStart+1 {
			off = p
			continue
		}
		body := unescapeJSString(page[quoteStart:q])
		start := bytes.IndexAny(body, "{[")
		if start < 0 {
			off = q
			continue
		}
		end := scanJSONValue(body, start)
		if end <= start {
			off = q
			continue
		}
		out = append(out, htmlRegion{
			start: 0, end: len(body), kind: "rsc:",
			payload: body[start:end], quoteStart: quoteStart, quoteEnd: q,
			full: body, payloadStart: start,
		})
		off = q
	}
	return out
}

// unescapeJSString 把 "..." 形式的 JS 字符串还原为原始文本。
// 先用 strconv.Unquote；失败时退回最小替换，宁可漏也不把页面改坏。
func unescapeJSString(raw []byte) []byte {
	s := strings.ReplaceAll(string(raw), `\/`, `/`)
	if v, err := strconv.Unquote(s); err == nil {
		return []byte(v)
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\r`, "\r", `\t`, "\t")
	return []byte(r.Replace(s))
}

// trimJSONSpan 去掉首尾空白，并确认区间是 JSON 对象/数组。
func trimJSONSpan(page []byte, start, end int) *htmlRegion {
	for start < end && isSpace(page[start]) {
		start++
	}
	for end > start && isSpace(page[end-1]) {
		end--
	}
	if end <= start {
		return nil
	}
	if c := page[start]; c != '{' && c != '[' {
		return nil
	}
	// 允许末尾多一个分号（window.X = {...}; 已在 scanJSONValue 里切掉，
	// script 块里可能出现 JSON + 换行，这里同样兜一下）。
	return &htmlRegion{start: start, end: end, kind: "script:"}
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// scanJSONValue 从 start（必须是 { 或 [）开始，按括号配对找到 JSON 值结尾。
// 字符串里的括号、转义引号都要跳过；找不到配对的右括号时返回 -1。
func scanJSONValue(page []byte, start int) int {
	if start >= len(page) {
		return -1
	}
	switch page[start] {
	case '{', '[':
	default:
		return -1
	}
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(page); i++ {
		c := page[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}
