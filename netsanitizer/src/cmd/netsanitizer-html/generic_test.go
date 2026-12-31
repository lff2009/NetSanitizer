package main

import (
	"bytes"
	"strings"
	"testing"
)

func runGeneric(t *testing.T, html string) (string, int) {
	t.Helper()
	ix := newIndex(nil)
	out, n, _, aborted, _ := clean([]byte(html), ix, true)
	if aborted != "" {
		t.Fatalf("unexpected abort: %s", aborted)
	}
	return string(out), n
}

func TestGenericRemovesAdSlot(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="wrap"><div class="ad-slot">buy</div><div class="post">keep</div></div></body></html>`)
	if n != 1 {
		t.Fatalf("want 1 removed, got %d: %s", n, out)
	}
	if strings.Contains(out, "ad-slot") || strings.Contains(out, "buy") {
		t.Fatalf("ad slot not removed: %s", out)
	}
	if !strings.Contains(out, "keep") {
		t.Fatalf("content removed: %s", out)
	}
}

func TestGenericKeepsWeakWithoutEvidence(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="banner-wrap"><span>hello</span></div></body></html>`)
	if n != 0 || !strings.Contains(out, "hello") {
		t.Fatalf("weak root without evidence must be kept: n=%d out=%s", n, out)
	}
}

func TestGenericWeakWithIframe(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="banner-wrap"><iframe src="https://ads.example/x"></iframe></div></body></html>`)
	if n != 1 || strings.Contains(out, "banner-wrap") {
		t.Fatalf("weak root with iframe should be removed: n=%d out=%s", n, out)
	}
}

func TestGenericDataAdAttr(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="promo-box" data-ad-slot="9"><span>x</span></div></body></html>`)
	if n != 1 || strings.Contains(out, "promo-box") {
		t.Fatalf("data-ad attr should make it removable: n=%d out=%s", n, out)
	}
}

func TestGenericProtectsContentTokens(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="ad content"><p>正文</p></div></body></html>`)
	if n != 0 || !strings.Contains(out, "正文") {
		t.Fatalf("content token must block removal: n=%d out=%s", n, out)
	}
}

func TestGenericProtectsArticle(t *testing.T) {
	out, n := runGeneric(t, `<html><body><article class="ad-slot"><p>正文</p></article></body></html>`)
	if n != 0 || !strings.Contains(out, "正文") {
		t.Fatalf("article must be protected: n=%d out=%s", n, out)
	}
}

func TestGenericIgnoresScriptStrings(t *testing.T) {
	out, n := runGeneric(t, `<html><body><script>var a="<div class=ad-slot>";</script><p>keep</p></body></html>`)
	if n != 0 {
		t.Fatalf("script string must not be treated as node: n=%d out=%s", n, out)
	}
	if !strings.Contains(out, "ad-slot") {
		t.Fatalf("script content was mangled: %s", out)
	}
}

func TestGenericSkipsLargeBareNode(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><div class="ad">`)
	for i := 0; i < 300; i++ {
		b.WriteString("<span>x</span>")
	}
	b.WriteString(`</div></body></html>`)
	out, n := runGeneric(t, b.String())
	if n != 0 {
		t.Fatalf("large bare node must be kept: n=%d len=%d", n, len(out))
	}
}

func TestGenericRemovesWithAdLabel(t *testing.T) {
	out, n := runGeneric(t, `<html><body><div class="layout"><div class="feed-ad-card"><a href="https://ad.example.cn/x"><img src="https://ad.example.cn/a.jpg"></a><span>广告</span></div><div class="post"><h1>标题</h1><p>这是一段足够长的正文内容，用来保证整页删除比例不会超过护栏阈值，从而验证单个广告卡片的删除行为。</p></div></div></body></html>`)
	if n != 1 || strings.Contains(out, "feed-ad-card") {
		t.Fatalf("node with ad label should be removed: n=%d out=%s", n, out)
	}
}

func TestGenericWithoutFlagDoesNothing(t *testing.T) {
	html := `<html><body><div class="ad-slot">buy</div></body></html>`
	ix := newIndex(nil)
	out, n, _, aborted, _ := clean([]byte(html), ix, false)
	if n != 0 || aborted != "" || !bytes.Equal(out, []byte(html)) {
		t.Fatalf("generic off must be a no-op: n=%d out=%s", n, out)
	}
}
