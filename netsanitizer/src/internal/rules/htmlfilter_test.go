package rules

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestHTMLFilterTagContentAndException(t *testing.T) {
	s := New()
	s.addCosmetic(`example.com$$script[tag-content="banner"]`)
	s.addCosmetic(`example.com$@$div:contains(keep)`)
	s.addCosmetic(`example.com$$div:contains(remove)`)
	body := `<html><body><script>var banner=1;</script><div>keep</div><div>remove me</div></body></html>`
	out, n, ok := s.HTMLFilter("example.com", body)
	if !ok || n != 2 {
		t.Fatalf("ok=%v n=%d", ok, n)
	}
	if strings.Contains(out, "banner") || strings.Contains(out, "remove me") {
		t.Fatalf("unexpected output: %s", out)
	}
	if !strings.Contains(out, "keep") {
		t.Fatalf("exception failed: %s", out)
	}
}

func TestDOMCleanRemovesAdContainerKeepsSkeleton(t *testing.T) {
	s := New()
	body := `<html><body><main id="main"><div class="search-results">正常搜索结果</div>` +
		`<div class="ad-slot"><span>广告</span></div>` +
		`<div id="player" class="video-ad">播放器</div>` +
		`<article class="sponsor"><p>正文</p></article></main></body></html>`
	out, n, ok := s.DOMClean(body)
	if !ok || n != 1 {
		t.Fatalf("ok=%v n=%d out=%s", ok, n, out)
	}
	if strings.Contains(out, "ad-slot") || strings.Contains(out, "广告") {
		t.Fatalf("ad container not removed: %s", out)
	}
	if !strings.Contains(out, "正常搜索结果") || !strings.Contains(out, "播放器") || !strings.Contains(out, "正文") {
		t.Fatalf("protected content was removed: %s", out)
	}
}

func TestDOMCleanSkipsLargeAndPageNodes(t *testing.T) {
	s := New()
	body := `<html><body><div id="ad-root">` + strings.Repeat(`<div>item</div>`, 60) + `</div></body></html>`
	if out, n, ok := s.DOMClean(body); ok || n != 0 || out != body {
		t.Fatalf("large page node should not be removed: ok=%v n=%d", ok, n)
	}
	if out, n, ok := s.DOMClean(`<html><head><meta name="ad" content="1"></head><body>x</body></html>`); ok || n != 0 {
		t.Fatalf("head/meta should be protected: ok=%v n=%d out=%s", ok, n, out)
	}
}

func TestHTMLCleanCombinesSelectorAndDOM(t *testing.T) {
	s := New()
	s.addCosmetic(`example.com$$div:contains(remove)`)
	body := `<html><body><div>remove me</div><div class="ad-slot"><span>广告</span></div><p>keep</p></body></html>`
	out, selN, domN, ok := s.HTMLClean("example.com", body, true, false)
	if !ok || selN != 1 || domN != 1 {
		t.Fatalf("ok=%v sel=%d dom=%d out=%s", ok, selN, domN, out)
	}
	if strings.Contains(out, "remove me") || strings.Contains(out, "ad-slot") || !strings.Contains(out, "keep") {
		t.Fatalf("unexpected output: %s", out)
	}
	if out2, sel2, dom2, ok2 := s.HTMLClean("example.com", body, false, false); !ok2 || sel2 != 1 || dom2 != 0 {
		t.Fatalf("dom_clean off should only apply selectors: ok=%v sel=%d dom=%d out=%s", ok2, sel2, dom2, out2)
	}
}

func TestHTMLCleanRemovesSimpleCSSSelector(t *testing.T) {
	s := New()
	s.AddLine(`example.com##.ad-banner`)
	s.AddLine(`example.com##div[class]`)
	s.AddLine(`example.com##.content`)
	body := `<html><body><div class="ad-banner">广告</div><div class="content">正文</div><div class="other">保留</div></body></html>`
	out, selN, domN, ok := s.HTMLClean("example.com", body, false, true)
	if !ok || selN != 1 || domN != 0 {
		t.Fatalf("ok=%v sel=%d dom=%d out=%s", ok, selN, domN, out)
	}
	if strings.Contains(out, "ad-banner") || !strings.Contains(out, "正文") || !strings.Contains(out, "保留") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestHTMLRulesForSuffixLookup(t *testing.T) {
	s := New()
	s.addCosmetic(`example.com$$div:contains(a)`)
	s.addCosmetic(`other.com$$div:contains(b)`)
	for _, host := range []string{"example.com", "sub.example.com"} {
		got := s.htmlRulesFor(host)
		if len(got) != 1 || got[0].Sel != "div:contains(a)" {
			t.Fatalf("%s: got %d rules, want only example.com rule", host, len(got))
		}
	}
	for _, host := range []string{"badexample.com", "example.com.evil"} {
		if got := s.htmlRulesFor(host); len(got) != 0 {
			t.Fatalf("%s: matched a non-suffix domain: %+v", host, got)
		}
	}
}

func TestHTMLSelectorsForCacheHasNoSpareCapacity(t *testing.T) {
	s := New()
	s.addCosmetic(`example.com$$div:contains(remove)`)
	got := s.htmlSelectorsFor("example.com")
	if len(got) != 1 {
		t.Fatalf("got %d selectors, want 1", len(got))
	}
	if cap(got) != len(got) {
		t.Fatalf("cached selector slice cap=%d len=%d; append in HTMLClean could race", cap(got), len(got))
	}
}

// GBK 等非 UTF-8 页面不能进 x/net/html：parse/render 会把每个中文字节换成
// U+FFFD，而响应头 charset 仍是 gbk，浏览器就整页乱码（bbs.kafan.cn 实测）。
func TestHTMLCleanSkipsNonUTF8Body(t *testing.T) {
	s := New()
	s.addCosmetic(`example.com##.ad-slot`)
	s.addCosmetic(`example.com$$div:contains(广告)`)
	gbk := []byte("<html><body><div class=\"ad-slot\">")
	gbk = append(gbk, 0xd6, 0xd0, 0xce, 0xc4) // “中文”GBK
	gbk = append(gbk, []byte("</div></body></html>")...)
	body := string(gbk)
	if out, _, _, ok := s.HTMLClean("example.com", body, true, true); ok || out != body {
		t.Fatalf("HTMLClean must pass non-UTF8 body through: ok=%v", ok)
	}
	if out, _, ok := s.HTMLFilter("example.com", body); ok || out != body {
		t.Fatalf("HTMLFilter must pass non-UTF8 body through: ok=%v", ok)
	}
	if out, _, ok := s.DOMClean(body); ok || out != body {
		t.Fatalf("DOMClean must pass non-UTF8 body through: ok=%v", ok)
	}
	if utf8.ValidString(body) {
		t.Fatal("fixture must be non-UTF-8")
	}
}
