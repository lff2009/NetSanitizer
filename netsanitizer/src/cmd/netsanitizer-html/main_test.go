package main

import (
	"bytes"
	"strings"
	"testing"
)

func runClean(t *testing.T, html string, sels []string) (string, int) {
	t.Helper()
	out, n, _, aborted, _ := clean([]byte(html), newIndex(sels), false)
	if aborted != "" {
		t.Fatalf("unexpected abort: %s", aborted)
	}
	return string(out), n
}

// 广告 div 里内嵌 script，字符串里出现 </div>：必须按真实结构删到最后一个 </div>，
// 不能把脚本里的 </div> 当结束标签，否则会留下半截 HTML。
func TestScriptStringClosingTag(t *testing.T) {
	src := `<html><body><div class="ad"><script>var s="</div>";</script>buy now</div><p>keep</p></body></html>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 {
		t.Fatalf("removed=%d want 1; out=%s", n, out)
	}
	if strings.Contains(out, "buy now") || strings.Contains(out, `var s=`) {
		t.Fatalf("partial removal left garbage: %s", out)
	}
	if !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("content lost: %s", out)
	}
}

// 广告 div 里有注释包着 </div>，同样不能提前结束。
func TestCommentClosingTag(t *testing.T) {
	src := `<body><div class="ad"><!-- </div> -->x</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 || strings.Contains(out, "<!--") || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 嵌套同名 div：只删外层，且删得干净。
func TestNestedSameTag(t *testing.T) {
	src := `<body><div class="ad"><div class="ad">inner</div>tail</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 || strings.Contains(out, "inner") || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 属性值里带空格的选择器不能被整条丢掉。
func TestQuotedAttrWithSpace(t *testing.T) {
	src := `<body><div data-ad="a b">x</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{`div[data-ad="a b"]`})
	if n != 1 || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// :contains 带引号应按去引号后的文本匹配。
func TestContainsQuoted(t *testing.T) {
	src := `<body><div class="box">Sponsored content</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{`div.box:contains("Sponsored")`})
	if n != 1 || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 未闭合的广告元素必须跳过，不能吞掉整页。
func TestUnclosedSkipped(t *testing.T) {
	src := `<body><div class="ad">x<p>keep</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 0 || !strings.Contains(out, "keep") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 顶层的 <title>/<textarea> 文本里出现 "<div class=ad>" 不能被当节点删。
func TestRawTextAtTopLevel(t *testing.T) {
	src := `<html><head><title>a <div class="ad"> b</title></head><body><div class="ad">x</div></body></html>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 || !strings.Contains(out, `a <div class="ad"> b`) {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 元素内 textarea/title 是纯文本，里面的 </div> 不能当结束标签。
func TestTextareaClosingTag(t *testing.T) {
	src := `<body><div class="ad"><textarea></div></textarea>x</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 || strings.Contains(out, "</textarea>") || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 未加引号的属性值 + 自闭合斜杠：不能被当成“值里带 /”而漏删。
func TestUnquotedSelfClose(t *testing.T) {
	src := `<body><div class="ad" data-x=1/><p>keep</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 1 || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 属性等号两侧带空格、值带空格。
func TestAttrSpaces(t *testing.T) {
	src := `<body><div data-ad = "a b">x</div><p>keep</p></body>`
	out, n := runClean(t, src, []string{`div[data-ad = "a b"]`})
	if n != 1 || !strings.Contains(out, "<p>keep</p>") {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 选择器组合器仍必须被拒绝（不能因为“括号内允许空格”就放进来）。
func TestCombinatorRejected(t *testing.T) {
	if parseSelector("div.ad > p") != nil {
		t.Fatal("combinator selector should be rejected")
	}
	if parseSelector("div .ad") != nil {
		t.Fatal("descendant selector should be rejected")
	}
	if parseSelector(`div[data-ad="a b"]`) == nil {
		t.Fatal("quoted attr with space should be accepted")
	}
}

// 只读文件体内出现被规则命中的元素，说明 index/缓存没有问题。
func TestUnchangedKeepsBytes(t *testing.T) {
	src := `<body><p>ok</p></body>`
	out, n := runClean(t, src, []string{"div.ad"})
	if n != 0 || !bytes.Equal([]byte(out), []byte(src)) {
		t.Fatalf("removed=%d out=%s", n, out)
	}
}

// 命中广告选择器但容器里正文很多：不能物理删除（会带走正文），
// 必须回传选择器让调用方用 CSS 隐藏。
func TestRichContainerFallsBackToHide(t *testing.T) {
	var body strings.Builder
	body.WriteString(`<div class="ad-wrap">`)
	for i := 0; i < 10; i++ {
		body.WriteString("<p>这是一段正文内容，用来把容器填充到正文级别。</p>")
	}
	body.WriteString(`</div>`)
	html := `<html><body><div class="post">` +
		strings.Repeat("<p>正常正文段落，用来把页面撑大。</p>", 40) + `</div>` +
		body.String() + `<div class="ad-banner">buy</div></body></html>`
	out, n, changed, aborted, hide := clean([]byte(html), newIndex([]string{"div.ad-wrap", "div.ad-banner"}), false)
	if aborted != "" {
		t.Fatalf("unexpected abort: %s", aborted)
	}
	if n != 1 {
		t.Fatalf("want 1 removed (the small banner), got %d: %s", n, out)
	}
	if !changed || strings.Contains(string(out), "ad-banner") {
		t.Fatalf("small ad banner should be physically removed: %s", out)
	}
	if len(hide) != 1 || hide[0] != "div.ad-wrap" {
		t.Fatalf("rich container must fall back to hide, got %v", hide)
	}
	if !strings.Contains(string(out), "这是一段正文内容") {
		t.Fatalf("rich content must be kept: %s", out)
	}
}

// 通用识别出的大块正文外壳也不能删，只隐藏。
func TestGenericRichContainerHidden(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><div class="ad-card">`)
	for i := 0; i < 10; i++ {
		b.WriteString("<p>正文段落内容，用来让容器超过正文阈值。</p>")
	}
	b.WriteString(`</div></body></html>`)
	out, n, _, aborted, hide := clean([]byte(b.String()), newIndex(nil), true)
	if aborted != "" {
		t.Fatalf("unexpected abort: %s", aborted)
	}
	if n != 0 {
		t.Fatalf("rich container must not be removed, got %d", n)
	}
	if len(hide) != 1 || hide[0] != ".ad-card" {
		t.Fatalf("want .ad-card hidden, got %v", hide)
	}
	if !strings.Contains(string(out), "正文段落内容") {
		t.Fatalf("content lost: %s", out)
	}
}

func BenchmarkClean600(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`<html><body>`)
	for i := 0; i < 3000; i++ {
		sb.WriteString(`<div class="wrap"><div class="ad-banner">buy</div><p>text text text</p></div>`)
	}
	sb.WriteString(`</body></html>`)
	body := []byte(sb.String())
	var sels []string
	for i := 0; i < 600; i++ {
		sels = append(sels, "div.ad-slot-"+itoa(i))
	}
	sels = append(sels, "div.ad-banner")
	ix := newIndex(sels)
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clean(body, ix, false)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
