package rules

import (
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func parseBody(t *testing.T, s string) *html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader("<html><body>" + s + "</body></html>"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return doc
}

// findFirstByClass 找到 class 含给定词的第一个元素。
func findFirstByClass(n *html.Node, word string) *html.Node {
	var found *html.Node
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if found != nil {
			return
		}
		if x.Type == html.ElementNode {
			for _, a := range x.Attr {
				if a.Key == "class" && strings.Contains(a.Val, word) {
					found = x
					return
				}
			}
		}
		for c := x.FirstChild; c != nil && found == nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return found
}

func TestAdRootHits(t *testing.T) {
	cases := []struct {
		class      string
		wantStrong int
		wantWeak   int
	}{
		{"ad-banner-wrap", 1, 1},   // ad 精确词元算强，banner 仍算弱
		{"advertorial-card", 1, 0}, // advert 强词根
		{"adsbygoogle", 1, 0},      // 强词根
		{"header", 0, 0},           // 不能因含 ad 子串命中
		{"loading", 0, 0},          // 同上
		{"radio-group", 0, 0},      // 同上
		{"guanggao-box", 1, 0},     // 拼音强词根
		{"tuiguang_list", 1, 0},    // 拼音强词根
		{"feedAdCard", 1, 0},       // 驼峰切出 ad，精确词元算强
		{"AdBannerSlot", 1, 1},     // Ad 强 + Banner 弱
		{"content-body", 0, 0},     // 正文
		{"gg-box", 0, 1},           // 弱词根 gg
	}
	for _, c := range cases {
		strong, weak := adRootHits("", c.class)
		if strong != c.wantStrong || weak != c.wantWeak {
			t.Errorf("adRootHits(%q) = strong %d weak %d, want strong %d weak %d",
				c.class, strong, weak, c.wantStrong, c.wantWeak)
		}
	}
}

func TestDomAdNodeStrongWithEvidence(t *testing.T) {
	body := `<div class="advertorial-card"><ins class="adsbygoogle"></ins><p>赞助内容</p></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "advertorial-card")
	if n == nil {
		t.Fatal("node not found")
	}
	if !domAdNodeV2(n, "example.com") {
		t.Fatal("强词根 + ins 广告单元，应判定为广告位")
	}
}

func TestDomAdNodeWeakNeedsEvidence(t *testing.T) {
	// 弱词根（banner 无 ad token）且没有任何结构证据：不能删。
	body := `<div class="banner-wrap"><span>hello</span></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "banner-wrap")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "example.com") {
		t.Fatal("弱词根无证据，不应删除")
	}
}

func TestDomAdNodeWeakWithForeignLink(t *testing.T) {
	// 弱词根 + 唯一证据是跨站链接：导航/推荐位常带跨站链接，不能删。
	body := `<div class="banner-wrap"><a href="https://other.example.net/x">go</a></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "banner-wrap")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("弱词根只有跨站链接，不应删除")
	}
}

func TestDomAdNodeWeakWithDataAttr(t *testing.T) {
	body := `<div class="banner-wrap" data-ad-slot="123"><div>图</div></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "banner-wrap")
	if n == nil {
		t.Fatal("node not found")
	}
	if !domAdNodeV2(n, "site.com") {
		t.Fatal("data-ad 属性是强证据，应删除")
	}
}

func TestDomAdNodeAdLabel(t *testing.T) {
	// 原生广告卡：class 只有 feed-card，但卡内带“广告”角标和跨站落地页。
	body := `<div class="feed-card"><a href="https://ad.example.cn/landing"><img src="https://ad.example.cn/a.jpg"></a><span>广告</span></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "feed-card")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("没有广告词根时不应删除（角标由语义/容器层处理）")
	}
}

func TestDomAdNodeContentTokenBlocks(t *testing.T) {
	body := `<div class="ad-banner content-body"><ins class="adsbygoogle"></ins></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "ad-banner")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("带 content 语义的容器不能删")
	}
}

func TestDomAdNodeHeadingBlocks(t *testing.T) {
	body := `<div class="ad-slot"><h2>正文标题</h2><p>段落</p></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "ad-slot")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("嵌了 h2 的容器应按正文保护")
	}
}

func TestDomAdNodeLargeShell(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<div class="ad-slot">`)
	for i := 0; i < 300; i++ {
		b.WriteString("<span>x</span>")
	}
	b.WriteString(`</div>`)
	doc := parseBody(t, b.String())
	n := findFirstByClass(doc, "ad-slot")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("超过元素上限且无证据，应放弃删除")
	}
}

func TestDomAdNodeLargeWithEvidence(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<div class="advertorial"><ins class="adsbygoogle"></ins>`)
	for i := 0; i < 300; i++ {
		b.WriteString("<span>x</span>")
	}
	b.WriteString(`</div>`)
	doc := parseBody(t, b.String())
	n := findFirstByClass(doc, "advertorial")
	if n == nil {
		t.Fatal("node not found")
	}
	if !domAdNodeV2(n, "site.com") {
		t.Fatal("强证据下 300 元素仍在放宽上限内，应删除")
	}
}

func TestDomAdNodeRoleGuard(t *testing.T) {
	body := `<div class="ad-banner" role="main"><ins class="adsbygoogle"></ins></div>`
	doc := parseBody(t, body)
	n := findFirstByClass(doc, "ad-banner")
	if n == nil {
		t.Fatal("node not found")
	}
	if domAdNodeV2(n, "site.com") {
		t.Fatal("role=main 是骨架，不能删")
	}
}

func TestIsForeignAdLink(t *testing.T) {
	cases := []struct {
		href, host string
		want       bool
	}{
		{"https://ad.example.net/x", "site.com", true},
		{"//ad.example.net/x", "site.com", false}, // 协议相对链接保守处理
		{"/local/path", "site.com", false},
		{"#anchor", "site.com", false},
		{"javascript:void(0)", "site.com", false},
		{"https://www.site.com/a", "site.com", false},
		{"https://sub.site.com/a", "site.com", false},
		{"https://SITE.com:8443/a", "site.com", false},
		{"https://ad.example.net/x", "", true},
	}
	for _, c := range cases {
		if got := isForeignAdLink(c.href, c.host); got != c.want {
			t.Errorf("isForeignAdLink(%q, %q) = %v, want %v", c.href, c.host, got, c.want)
		}
	}
}

func TestDomCleanV2RemovesGenericAdSlot(t *testing.T) {
	body := `<html><body><div class="wrap"><div class="ad-slot" data-ad-slot="7"><a href="https://ads.example.net/c">广告</a></div><div class="post">正文</div></div></body></html>`
	s := &Set{}
	out, n, ok := s.DOMClean(body)
	if !ok || n != 1 {
		t.Fatalf("DOMClean 应删除 1 个广告位，got n=%d ok=%v out=%s", n, ok, out)
	}
	if strings.Contains(out, "ad-slot") {
		t.Fatalf("广告位未被删除: %s", out)
	}
	if !strings.Contains(out, "post") {
		t.Fatalf("正文被误删: %s", out)
	}
}
