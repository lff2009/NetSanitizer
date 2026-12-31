// netsanitizer-html 是 HTML 物理净化侧车：Go 边缘把已解压的 HTML 通过 Unix socket
// 送过来，按“简单强广告选择器”单遍删除节点/脚本/iframe，再把改好的 HTML 原样
// 回传。协议与 src/internal/htmlclean/client.go 对齐：
//
//	u32 header_len | header_json | u32 body_len | body      （大端）
//	header: {"host":"…","selectors":["div.ad",".ad-banner",…]}
//	reply : {"ok":true,"removed":2,"changed":true,"ms":3}
//
// 设计要点：
//   - 不做 DOM 树重建，直接在原始字节上定位元素起止，保证排版/属性/注释原样保留；
//   - 选择器只支持单复合选择器（tag/.class/#id/[attr]/[attr=v]/:contains/min-length…），
//     组合器与其它伪类在解析阶段直接丢弃，与 Go 侧 CSSRemoveSelectors 的安全闸一致；
//   - 命中元素后整段跳过，不进入子树扫描，避免同一块嵌套广告被重复计数；
//   - 体积保护：单页 >2MB 直接 aborted（Go 侧按 skip 处理），单条删除超过页面 3/4
//     或累计删除超过 80% 时放弃该条，宁可漏删不误伤整页。
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxHeader = 256 * 1024
	maxBody   = 4 * 1024 * 1024

	maxRemove = 400
	// maxHide 是“删不掉的容器转 CSS 隐藏”的上限：一个页面最多回传这么多
	// 条隐藏选择器，避免把整页 class 都写进 <style>。
	maxHide = 24
)

var (
	buildVersion = "dev"
	buildCommit  = "dev"
	// 超过这个体积直接 aborted，交给 Go 兜底；可用 --max-bytes 覆盖。
	maxAbortBytes = 2 * 1024 * 1024
)

type request struct {
	Host      string   `json:"host,omitempty"`
	Selectors []string `json:"selectors"`
	// Generic 为 true 时，除选择器外还按通用广告词根 + 结构证据识别容器，
	// 让没有站点规则的页面也能被净化（不依赖域名名单）。
	Generic bool `json:"generic,omitempty"`
}

type response struct {
	OK      bool   `json:"ok"`
	Removed int    `json:"removed"`
	Changed bool   `json:"changed"`
	Aborted string `json:"aborted,omitempty"`
	Error   string `json:"error,omitempty"`
	MS      uint64 `json:"ms"`
	// Hide 是“命中广告但不好物理删除”的容器选择器（正文过多/段落过多），
	// 由调用方注入 CSS 隐藏。物理删除优先，删不了才退回隐藏。
	Hide []string `json:"hide,omitempty"`
}

// selector 是一个单复合选择器。空字段表示不限制。
type selector struct {
	raw      string
	tag      string
	id       string
	classes  []string
	attrs    map[string]string // "\x00" 表示只要求属性存在
	texts    []string
	patterns []*regexp.Regexp
	minLen   int
	maxLen   int
}

var voidTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

var protectedTags = map[string]bool{
	"html": true, "head": true, "body": true, "main": true, "article": true,
}

// rawTextTags 的内容按文本处理，里面出现的 "<div>"、"</div>" 不算标签。
// 扫描子树时必须整段跳过，否则脚本字符串里的 </div> 会被当成结束标签，
// 把广告 div 只删掉一半，留下 `";</script>` 这类残渣。
var rawTextTags = map[string]bool{
	"script": true, "style": true, "textarea": true, "title": true,
	"xmp": true, "noembed": true, "noframes": true,
}

// ---------- 选择器解析 ----------

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func wildcardRegexp(s string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?is)")
	for i, part := range strings.Split(s, "*") {
		if i > 0 {
			b.WriteString(".*")
		}
		b.WriteString(regexp.QuoteMeta(part))
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

func argEnd(s string, open int) int {
	depth, quote := 0, byte(0)
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// topLevelClean 判断选择器是否只由单个复合选择器构成：括号/引号内的空格、
// 逗号等字符是属性值的一部分，不能当组合器拒绝；只有顶层出现组合器或空格
// 才丢弃（与 Go 侧 parseHTMLSelector 的安全闸保持一致）。
func topLevelClean(sel string) bool {
	depth := 0
	quote := byte(0)
	for i := 0; i < len(sel); i++ {
		c := sel[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[', '(':
			depth++
		case ']', ')':
			if depth > 0 {
				depth--
			}
		case '>', '+', '~', ',', '{', '}':
			if depth == 0 {
				return false
			}
		case ' ', '\t', '\n', '\r':
			if depth == 0 {
				return false
			}
		}
	}
	return true
}

func parseSelector(sel string) *selector {
	sel = strings.TrimSpace(sel)
	if sel == "" || len(sel) > 512 || !topLevelClean(sel) {
		return nil
	}
	x := &selector{raw: sel, attrs: map[string]string{}}
	i := 0
	for i < len(sel) && (isNameByte(sel[i]) || sel[i] == '-') {
		i++
	}
	if i > 0 {
		x.tag = strings.ToLower(sel[:i])
	}
	for i < len(sel) {
		switch sel[i] {
		case '.':
			j := i + 1
			for j < len(sel) && isNameByte(sel[j]) {
				j++
			}
			if j == i+1 {
				return nil
			}
			x.classes = append(x.classes, sel[i+1:j])
			i = j
		case '#':
			j := i + 1
			for j < len(sel) && isNameByte(sel[j]) {
				j++
			}
			if j == i+1 {
				return nil
			}
			x.id = sel[i+1 : j]
			i = j
		case '[':
			j, quote := i+1, byte(0)
			for j < len(sel) {
				c := sel[j]
				if quote != 0 {
					if c == quote {
						quote = 0
					}
					j++
					continue
				}
				if c == '\'' || c == '"' {
					quote = c
				}
				if c == ']' {
					break
				}
				j++
			}
			if j >= len(sel) {
				return nil
			}
			body := strings.TrimSpace(sel[i+1 : j])
			k, v, has := strings.Cut(body, "=")
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.Trim(strings.TrimSpace(v), "\"'")
			switch k {
			case "tag-content":
				if !has {
					return nil
				}
				x.texts = append(x.texts, v)
			case "wildcard":
				if !has {
					return nil
				}
				if re := wildcardRegexp(v); re != nil {
					x.patterns = append(x.patterns, re)
				}
			case "min-length":
				x.minLen = atoi(v)
			case "max-length":
				x.maxLen = atoi(v)
			default:
				if has {
					x.attrs[k] = v
				} else {
					x.attrs[k] = "\x00"
				}
			}
			i = j + 1
		case ':':
			j := strings.IndexByte(sel[i:], '(')
			if j < 0 {
				return nil
			}
			name := strings.ToLower(sel[i+1 : i+j])
			end := argEnd(sel, i+j)
			if end < 0 {
				return nil
			}
			arg := sel[i+j+1 : end]
			// :contains("ad") 的引号只是语法，不参与文本比较，否则永远匹配不到。
			if len(arg) > 1 && (arg[0] == '"' || arg[0] == '\'') && arg[len(arg)-1] == arg[0] {
				arg = arg[1 : len(arg)-1]
			}
			switch name {
			case "contains", "has-text":
				if len(arg) > 1 && arg[0] == '/' && arg[len(arg)-1] == '/' {
					re, err := regexp.Compile("(?is)" + arg[1:len(arg)-1])
					if err != nil {
						return nil
					}
					x.patterns = append(x.patterns, re)
				} else {
					x.texts = append(x.texts, arg)
				}
			case "min-length":
				x.minLen = atoi(arg)
			case "max-length":
				x.maxLen = atoi(arg)
			default:
				return nil
			}
			i = end + 1
		default:
			return nil
		}
	}
	return x
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			break
		}
		n = n*10 + int(s[i]-'0')
		if n > 1<<30 {
			break
		}
	}
	return n
}

// ---------- 选择器索引 ----------

type selIndex struct {
	byTag   map[string][]*selector
	byClass map[string][]*selector
	byID    map[string][]*selector
	generic []*selector
	all     []*selector
}

func newIndex(list []string) *selIndex {
	ix := &selIndex{
		byTag:   map[string][]*selector{},
		byClass: map[string][]*selector{},
		byID:    map[string][]*selector{},
	}
	for _, raw := range list {
		s := parseSelector(raw)
		if s == nil {
			continue
		}
		ix.all = append(ix.all, s)
		// 只有“纯标签选择器”（无 class/id）才进 byTag。带 class 的选择器如果也
		// 进 byTag，每个同类元素都要拿全部规则逐条比，600 条 div 规则 × 3000 个
		// div 会把单页耗时从亚毫秒推到几十毫秒；按 class/id 精确取候选即可。
		if s.tag != "" && s.id == "" && len(s.classes) == 0 {
			ix.byTag[s.tag] = append(ix.byTag[s.tag], s)
		}
		if s.id != "" {
			ix.byID[s.id] = append(ix.byID[s.id], s)
		}
		for _, c := range s.classes {
			ix.byClass[c] = append(ix.byClass[c], s)
		}
		if s.tag == "" && s.id == "" && len(s.classes) == 0 {
			ix.generic = append(ix.generic, s)
		}
	}
	return ix
}

func (ix *selIndex) candidates(tag string, attrs map[string]string) []*selector {
	var out []*selector
	var seen map[*selector]bool
	add := func(list []*selector) {
		for _, s := range list {
			if seen == nil {
				seen = make(map[*selector]bool, 8)
			}
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	add(ix.byTag[tag])
	add(ix.generic)
	if id := attrs["id"]; id != "" {
		add(ix.byID[id])
	}
	if cls := attrs["class"]; cls != "" {
		for _, c := range strings.Fields(cls) {
			add(ix.byClass[c])
		}
	}
	return out
}

func (s *selector) matchAttrs(tag string, attrs map[string]string) bool {
	if s.tag != "" && s.tag != tag {
		return false
	}
	if s.id != "" && attrs["id"] != s.id {
		return false
	}
	if len(s.classes) > 0 {
		cls := strings.Fields(attrs["class"])
		for _, want := range s.classes {
			found := false
			for _, c := range cls {
				if c == want {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	for k, v := range s.attrs {
		got, ok := attrs[k]
		if !ok {
			return false
		}
		if v != "\x00" && got != v {
			return false
		}
	}
	return true
}

func (s *selector) matchContent(inner []byte, lowered *[]byte, lowDone *bool) bool {
	if s.minLen > 0 && len(inner) < s.minLen {
		return false
	}
	if s.maxLen > 0 && len(inner) > s.maxLen {
		return false
	}
	if len(s.texts) > 0 && !*lowDone {
		// 同一元素上可能有多条选择器都要做文本比较，降一次大小写复用。
		b := make([]byte, len(inner))
		for i, c := range inner {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b[i] = c
		}
		*lowered = b
		*lowDone = true
	}
	for _, t := range s.texts {
		if len(t) == 0 {
			continue
		}
		if !bytes.Contains(*lowered, []byte(strings.ToLower(t))) {
			return false
		}
	}
	for _, re := range s.patterns {
		if !re.Match(inner) {
			return false
		}
	}
	return true
}

// ---------- HTML 扫描 ----------

type startTag struct {
	name      string
	attrs     map[string]string
	end       int // '>' 之后的位置
	selfClose bool
}

// parseStartTag 解析 buf[i]=='<' 处的开始标签；失败返回 ok=false。
func parseStartTag(buf []byte, i int) (startTag, bool) {
	var t startTag
	j := i + 1
	if j >= len(buf) || !isNameByte(buf[j]) {
		return t, false
	}
	k := j
	for k < len(buf) && (isNameByte(buf[k]) || buf[k] == '-' || buf[k] == ':') {
		k++
	}
	t.name = strings.ToLower(string(buf[j:k]))
	t.attrs = make(map[string]string, 8)
	for k < len(buf) {
		for k < len(buf) && isSpace(buf[k]) {
			k++
		}
		if k >= len(buf) {
			return t, false
		}
		if buf[k] == '>' {
			t.end = k + 1
			return t, true
		}
		if buf[k] == '/' {
			if k+1 < len(buf) && buf[k+1] == '>' {
				t.selfClose = true
				t.end = k + 2
				return t, true
			}
			k++
			continue
		}
		nameStart := k
		for k < len(buf) && !isSpace(buf[k]) && buf[k] != '=' && buf[k] != '>' && buf[k] != '/' {
			k++
		}
		name := strings.ToLower(string(buf[nameStart:k]))
		for k < len(buf) && isSpace(buf[k]) {
			k++
		}
		if k >= len(buf) {
			return t, false
		}
		if buf[k] != '=' {
			if name != "" {
				t.attrs[name] = "\x00"
			}
			continue
		}
		k++
		for k < len(buf) && isSpace(buf[k]) {
			k++
		}
		if k >= len(buf) {
			return t, false
		}
		var val []byte
		if buf[k] == '"' || buf[k] == '\'' {
			q := buf[k]
			k++
			s := k
			for k < len(buf) && buf[k] != q {
				k++
			}
			val = buf[s:k]
			if k < len(buf) {
				k++
			}
		} else {
			s := k
			for k < len(buf) && !isSpace(buf[k]) && buf[k] != '>' {
				// <div data-x=1/> 的 "/>" 属于自闭合标记，不能并进属性值，
				// 否则会被当成未闭合元素而整条漏删。
				if buf[k] == '/' && k+1 < len(buf) && buf[k+1] == '>' {
					break
				}
				k++
			}
			val = buf[s:k]
			if k+1 < len(buf) && buf[k] == '/' && buf[k+1] == '>' {
				t.selfClose = true
				t.end = k + 2
				if name != "" {
					t.attrs[name] = string(val)
				}
				return t, true
			}
		}
		if name != "" {
			t.attrs[name] = string(val)
		}
	}
	return t, false
}

// indexFold 在 b[from:] 里做 ASCII 大小写不敏感查找，命中返回绝对下标。
func indexFold(b []byte, from int, needle string) int {
	n := len(needle)
	if n == 0 || from < 0 {
		return -1
	}
	for i := from; i+n <= len(b); i++ {
		if hasPrefixFold(b, i, needle) {
			return i
		}
	}
	return -1
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func hasPrefixFold(buf []byte, i int, s string) bool {
	if i+len(s) > len(buf) {
		return false
	}
	for k := 0; k < len(s); k++ {
		c := buf[i+k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[k] {
			return false
		}
	}
	return true
}

// elementEnd 从开始标签之后（from）开始，找到与之配对的结束标签之后的位置。
// 未闭合时返回 ok=false，调用方放弃该条删除，避免把整页吞掉。
func elementEnd(buf []byte, from int, name string) (int, int, bool) {
	depth := 1
	i := from
	for i < len(buf) {
		lt := bytes.IndexByte(buf[i:], '<')
		if lt < 0 {
			return 0, 0, false
		}
		lt += i
		if lt+1 >= len(buf) {
			return 0, 0, false
		}
		if buf[lt+1] == '/' {
			// 结束标签
			j := lt + 2
			k := j
			for k < len(buf) && isNameByte(buf[k]) {
				k++
			}
			if strings.ToLower(string(buf[j:k])) == name {
				if gt := bytes.IndexByte(buf[k:], '>'); gt >= 0 {
					depth--
					end := k + gt + 1
					if depth == 0 {
						return k, end, true // k 是结束标签起点
					}
					i = end
					continue
				}
				return 0, 0, false
			}
			if gt := bytes.IndexByte(buf[k:], '>'); gt >= 0 {
				i = k + gt + 1
				continue
			}
			return 0, 0, false
		}
		if buf[lt+1] == '!' {
			if hasPrefixFold(buf, lt, "<!--") {
				if e := bytes.Index(buf[lt+4:], []byte("-->")); e >= 0 {
					i = lt + 4 + e + 3
					continue
				}
			}
			if gt := bytes.IndexByte(buf[lt:], '>'); gt >= 0 {
				i = lt + gt + 1
				continue
			}
			return 0, 0, false
		}
		t, ok := parseStartTag(buf, lt)
		if !ok {
			i = lt + 1
			continue
		}
		if rawTextTags[t.name] && !t.selfClose {
			// script/style/textarea/title 内部是纯文本，跳过整段。
			if e := indexFold(buf, t.end, "</"+t.name); e >= 0 {
				if gt := bytes.IndexByte(buf[e:], '>'); gt >= 0 {
					i = e + gt + 1
					continue
				}
			}
			return 0, 0, false
		}
		if t.name == name && !t.selfClose && !voidTags[name] {
			depth++
		}
		i = t.end
	}
	return 0, 0, false
}

type span struct{ start, end int }

// nodeTooRich 判断一个容器是否“不好物理删除”：正文文字多、段落多，
// 删掉可能带走正文内容。这类容器不退化成不处理，而是交给 CSS 隐藏。
// 注意：图片/视频不算“富内容”—— 广告位本身就是 img/iframe，删掉才是目的。
func nodeTooRich(inner []byte) bool {
	text := 0
	inTag := false
	for _, c := range inner {
		switch {
		case c == '<':
			inTag = true
		case c == '>':
			inTag = false
		case !inTag && c != ' ' && c != '\n' && c != '\r' && c != '\t':
			text++
		}
		if text > 400 {
			return true
		}
	}
	if bytes.Count(inner, []byte("<p")) >= 4 {
		return true
	}
	if bytes.Contains(inner, []byte("<article")) {
		return true
	}
	return false
}

// hideSelector 从开始标签生成一条最简 CSS 选择器，用于“不删只隐藏”。
// 只接受纯 name 字符，避免把属性值里的特殊字符拼进 style 造成语法破坏。
func hideSelector(t startTag) string {
	nameOK := func(s string) bool {
		if s == "" || len(s) > 64 {
			return false
		}
		for i := 0; i < len(s); i++ {
			if !isNameByte(s[i]) {
				return false
			}
		}
		return true
	}
	if id := t.attrs["id"]; nameOK(id) {
		return "#" + id
	}
	cls := strings.Fields(t.attrs["class"])
	sel := ""
	for _, c := range cls {
		if !nameOK(c) {
			continue
		}
		sel += "." + c
		if strings.Count(sel, ".") >= 2 {
			break
		}
	}
	return sel
}

// clean 在原始字节上单遍删除命中元素，返回新页面、删除计数与“转隐藏”选择器。
func clean(body []byte, ix *selIndex, generic bool) (out []byte, removed int, changed bool, aborted string, hide []string) {
	if len(body) == 0 {
		return body, 0, false, "", nil
	}
	if len(body) > maxAbortBytes {
		return nil, 0, false, "too-large", nil
	}
	// 水合页（SSR + 前端框架逐节点对齐）删节点会让前端错位：按内容判定后跳过。
	if hasHydrationMarkers(body) {
		return body, 0, false, "hydration", nil
	}
	if (ix == nil || len(ix.all) == 0) && !generic {
		return body, 0, false, "", nil
	}
	var spans []span
	var removedBytes int
	i := 0
	for i < len(body) {
		lt := bytes.IndexByte(body[i:], '<')
		if lt < 0 {
			break
		}
		lt += i
		if lt+1 >= len(body) {
			break
		}
		c := body[lt+1]
		if c == '!' {
			if hasPrefixFold(body, lt, "<!--") {
				if e := bytes.Index(body[lt+4:], []byte("-->")); e >= 0 {
					i = lt + 4 + e + 3
					continue
				}
			}
			if gt := bytes.IndexByte(body[lt:], '>'); gt >= 0 {
				i = lt + gt + 1
				continue
			}
			break
		}
		if c == '/' {
			if gt := bytes.IndexByte(body[lt:], '>'); gt >= 0 {
				i = lt + gt + 1
				continue
			}
			break
		}
		t, ok := parseStartTag(body, lt)
		if !ok {
			i = lt + 1
			continue
		}
		// script/style 等纯文本元素内部不参与扫描：字符串里的 "<div class=ad>"
		// 不该被当成节点，也不该被当成结束标签。
		if rawTextTags[t.name] && !t.selfClose {
			if e := indexFold(body, t.end, "</"+t.name); e >= 0 {
				if gt := bytes.IndexByte(body[e:], '>'); gt >= 0 {
					i = e + gt + 1
					continue
				}
			}
		}
		if len(spans) >= maxRemove || removedBytes*4 > len(body)*3 {
			break
		}
		cands := ix.candidates(t.name, t.attrs)
		if protectedTags[t.name] {
			i = t.end
			continue
		}
		if len(cands) == 0 && !generic {
			i = t.end
			continue
		}
		matched := false
		var low []byte
		var lowDone bool
		for _, s := range cands {
			if !s.matchAttrs(t.name, t.attrs) {
				continue
			}
			var end, closeStart int
			if voidTags[t.name] || t.selfClose {
				end, closeStart = t.end, t.end
			} else {
				var closed bool
				closeStart, end, closed = elementEnd(body, t.end, t.name)
				if !closed {
					continue
				}
			}
			if end-lt > len(body)*3/4 {
				// 单条删除超过整页 3/4：宁可漏删，不吞页面。
				continue
			}
			if !s.matchContent(body[t.end:closeStart], &low, &lowDone) {
				continue
			}
			// 命中广告容器但内容太“重”（正文文字多/段落多）：物理删除有带走
			// 正文的风险，改成 CSS 隐藏。删得掉的一律先删，这是优先级顺序。
			if nodeTooRich(body[t.end:closeStart]) {
				if len(hide) < maxHide {
					hide = appendHide(hide, s.raw)
				}
				matched = true
				i = t.end
				break
			}
			spans = append(spans, span{start: lt, end: end})
			removedBytes += end - lt
			removed++
			i = end
			matched = true
			break
		}
		if matched {
			continue
		}
		// 没有站点选择器命中时走通用识别：词根 + 结构证据，不依域名。
		if generic && genTags[t.name] {
			var end, closeStart int
			if voidTags[t.name] || t.selfClose {
				end, closeStart = t.end, t.end
			} else {
				var closed bool
				closeStart, end, closed = elementEnd(body, t.end, t.name)
				if !closed {
					i = t.end
					continue
				}
			}
			// 整页比例护栏放在函数末尾统一判定：这里只看词根 + 证据。
			if genericHit(t, body[t.end:closeStart], "") {
				if nodeTooRich(body[t.end:closeStart]) {
					// 通用识别出的“大块容器”多半是正文外壳，不删，退成隐藏。
					if h := hideSelector(t); h != "" && len(hide) < maxHide {
						hide = appendHide(hide, h)
					}
					i = t.end
					continue
				}
				spans = append(spans, span{start: lt, end: end})
				removedBytes += end - lt
				removed++
				i = end
				continue
			}
		}
		i = t.end
	}
	if len(spans) == 0 {
		return body, 0, false, "", hide
	}
	// 页面级护栏：通用模式一次删掉整页 3/4 以上，说明词根判定跑飞了，
	// 宁可整页放弃（回原页）也不能把正文吞掉。
	if generic && removedBytes > len(body)*3/4 {
		return body, 0, false, "too-much", nil
	}
	out = make([]byte, 0, len(body))
	prev := 0
	for _, sp := range spans {
		out = append(out, body[prev:sp.start]...)
		prev = sp.end
	}
	out = append(out, body[prev:]...)
	return out, removed, true, "", hide
}

// appendHide 去重后追加，保持顺序稳定（同一容器被多条规则命中只隐藏一次）。
func appendHide(list []string, sel string) []string {
	if sel == "" {
		return list
	}
	for _, s := range list {
		if s == sel {
			return list
		}
	}
	return append(list, sel)
}

// ---------- socket 服务 ----------

func readFrame(r io.Reader, max int) ([]byte, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(b[:]))
	if n < 0 || n > max {
		return nil, fmt.Errorf("frame too large: %d", n)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func writeFrame(w io.Writer, header, body []byte) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(header)))
	if _, err := w.Write(b[:]); err != nil {
		return err
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(b[:], uint32(len(body)))
	if _, err := w.Write(b[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

var reqCount atomic.Uint64

// 同一站点的选择器集合通常连续多页不变，解析 600 条规则本身也要几百微秒；
// 只缓存最近一次（按选择器内容哈希），命中就复用索引。
var idxCache struct {
	sync.Mutex
	key uint64
	ix  *selIndex
}

func indexFor(selectors []string) *selIndex {
	h := fnv.New64a()
	for _, s := range selectors {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	key := h.Sum64()
	idxCache.Lock()
	if idxCache.ix != nil && idxCache.key == key {
		ix := idxCache.ix
		idxCache.Unlock()
		return ix
	}
	idxCache.Unlock()
	ix := newIndex(selectors)
	idxCache.Lock()
	idxCache.key, idxCache.ix = key, ix
	idxCache.Unlock()
	return ix
}

func handle(conn net.Conn) {
	defer conn.Close()
	// 读+净化+写的总预算：Go 侧 80ms 就取消，这里留足余量，避免 2MB 页在
	// 机器抖动时被自己的 120ms 读超时误判成 sidecar 故障。
	_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	h, err := readFrame(conn, maxHeader)
	if err != nil {
		return
	}
	var req request
	if err := json.Unmarshal(h, &req); err != nil {
		writeFrame(conn, mustJSON(response{Error: "bad header: " + err.Error()}), nil)
		return
	}
	body, err := readFrame(conn, maxBody)
	if err != nil {
		return
	}
	start := time.Now()
	ix := indexFor(req.Selectors)
	out, removed, changed, aborted, hide := clean(body, ix, req.Generic)
	resp := response{OK: true, Removed: removed, Changed: changed,
		Aborted: aborted, MS: uint64(time.Since(start).Microseconds() / 1000), Hide: hide}
	if out == nil {
		out = body
	}
	reqCount.Add(1)
	writeFrame(conn, mustJSON(resp), out)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"ok":false,"error":"marshal"}`)
	}
	return b
}

func serve(socket string) error {
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		log.Printf("chmod %s: %v", socket, err)
	}
	log.Printf("netsanitizer-html listening on %s (version=%s commit=%s)", socket, buildVersion, buildCommit)
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go handle(conn)
	}
}

const selfTestHTML = `<!doctype html><html><head><title>t</title></head><body>
<div class="ad-banner">buy</div>
<div class="content"><span>keep</span></div>
<div data-ad="1"><p>ad block</p></div>
<script>var a="<div class=ad-banner>";</script>
</body></html>`

func selfTest() int {
	ix := newIndex([]string{"div.ad-banner", "div[data-ad]", ".ad-banner"})
	out, n, changed, aborted, _ := clean([]byte(selfTestHTML), ix, false)
	log.Printf("selftest: removed=%d changed=%v aborted=%q out=%d bytes", n, changed, aborted, len(out))
	if n != 2 || !changed || aborted != "" {
		log.Printf("selftest FAILED\n%s", out)
		return 1
	}
	if bytes.Contains(out, []byte("buy")) || bytes.Contains(out, []byte("ad block")) {
		log.Printf("selftest FAILED: matched text still present\n%s", out)
		return 1
	}
	if !bytes.Contains(out, []byte("keep")) {
		log.Printf("selftest FAILED: content removed\n%s", out)
		return 1
	}
	if !bytes.Contains(out, []byte("<div class=ad-banner>")) {
		log.Printf("selftest FAILED: script string was modified\n%s", out)
		return 1
	}
	log.Printf("selftest OK")
	return 0
}

func main() {
	socket := flag.String("socket", "/tmp/netsanitizer-html.sock", "unix socket path")
	verbose := flag.Bool("v", false, "log each request")
	st := flag.Bool("selftest", false, "run built-in self test and exit")
	maxBytes := flag.Int("max-bytes", maxAbortBytes, "abort pages larger than this (bytes)")
	ver := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *ver {
		fmt.Printf("%s %s\n", buildVersion, buildCommit)
		return
	}
	if *st {
		os.Exit(selfTest())
	}
	if *maxBytes > 0 {
		maxAbortBytes = *maxBytes
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		_ = os.Remove(*socket)
		os.Exit(0)
	}()
	if *verbose {
		log.Printf("verbose mode")
	}
	_ = verbose
	if err := serve(*socket); err != nil {
		log.Printf("fatal: %v", err)
		os.Exit(1)
	}
}
