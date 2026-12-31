package rules

import (
	"strings"
	"testing"
)

func TestUnsafePageHide(t *testing.T) {
	bad := []string{
		`#content_left > [class][style]:not([id])`,
		`#content_left > div[class][style]:not([id])`,
		`#content_left > [style*="important"]`,
		`#content_left > [class] > [id*="00"] > div`,
		`#content_left > div:not([class]) > div[data-placeid]`,
		`#results > div[class]:not(.result):not(.result-op)`,
		`#content_left > [id*="00"]:not(.result):not(.result-op) > div`,
		`body > div`,
		`html`,
	}
	for _, sel := range bad {
		if !unsafePageHide(sel) {
			t.Fatalf("selector should be unsafe: %s", sel)
		}
	}

	good := []string{
		`#content_left > div.result`,
		`#content_left > div:has(.ec-tuiguang)`,
		`#content_left > div.result[data-cost]:has(.c-row > a[target="_blank"])`,
		`#results > div.result`,
		`.ad-card`,
		`body > div#app`,
	}
	for _, sel := range good {
		if unsafePageHide(sel) {
			t.Fatalf("selector should be safe: %s", sel)
		}
	}
}

func TestSanitizeCSS(t *testing.T) {
	in := `#content_left > div[class][style]:not([id]){display:none!important}` +
		`#content_left > [style*="important"]{display:none!important}` +
		`.ad-card{display:none!important}`
	out, n := SanitizeCSS(in)
	if n != 1 || out != `.ad-card{display:none!important}` {
		t.Fatalf("sanitize failed: n=%d out=%s", n, out)
	}
}

func TestUnsafeContentChildHide(t *testing.T) {
	bad := []string{
		`.video-card-module > .card-wrap`,
		`.feed-list > .item`,
		`.search-results > .result-card`,
	}
	for _, sel := range bad {
		if !unsafeContentChildHide(sel) {
			t.Fatalf("selector should be unsafe: %s", sel)
		}
	}
	good := []string{
		`.video-card-module > .ad-card`,
		`.video-card-module > div[dt-params*="ad_creative_id="]`,
		`.ad-container > .item`,
		`.foo > .bar`,
	}
	for _, sel := range good {
		if unsafeContentChildHide(sel) {
			t.Fatalf("selector should be safe: %s", sel)
		}
	}
}

func TestHTMLCleanAbortsWhenTooManyNodesRemoved(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 60; i++ {
		b.WriteString(`<div class="ad small">ad</div>`)
	}
	for i := 0; i < 40; i++ {
		b.WriteString(`<div class="content">keep</div>`)
	}
	b.WriteString("</body></html>")
	body := b.String()
	s := &Set{}
	out, selN, domN, ok := s.HTMLClean("example.com", body, true, false)
	if ok || selN != 0 || domN != 0 || out != body {
		t.Fatalf("over-removal should abort: ok=%v sel=%d dom=%d outLen=%d", ok, selN, domN, len(out))
	}

	// 少量广告节点仍然允许删除
	b.Reset()
	b.WriteString("<html><body>")
	for i := 0; i < 8; i++ {
		b.WriteString(`<div class="ad small">ad</div>`)
	}
	for i := 0; i < 40; i++ {
		b.WriteString(`<div class="content">keep</div>`)
	}
	b.WriteString("</body></html>")
	body = b.String()
	out, selN, domN, ok = s.HTMLClean("example.com", body, true, false)
	if !ok || selN+domN != 8 || strings.Contains(out, "class=\"ad small\"") {
		t.Fatalf("small removal should proceed: ok=%v sel=%d dom=%d", ok, selN, domN)
	}
}

func TestGenericCSSRequiresAdSignal(t *testing.T) {
	s := &Set{cssGen: []cssRule{
		{Sel: ".banner"},
		{Sel: ".content-card"},
		{Sel: ".ad, .content"},
		{Sel: ".ad-banner"},
		{Sel: ".ad-slot"},
	}}
	gen, site := s.cssFor("example.com")
	if len(site) != 0 {
		t.Fatalf("unexpected site rules: %v", site)
	}
	if len(gen) != 2 || gen[0] != ".ad-banner" || gen[1] != ".ad-slot" {
		t.Fatalf("generic CSS should keep only ad signals: %v", gen)
	}
}

func TestSanitizeCSSBroadSelectors(t *testing.T) {
	in := `.banner{display:none!important}` +
		`.ad, .content{display:none!important}` +
		`.ad-card{display:none!important}` +
		`body{display:none!important}` +
		`.gg-floor-module{display:none!important}`
	out, n := SanitizeCSS(in, "bilibili.com")
	if n != 2 || !strings.Contains(out, ".ad-card") || !strings.Contains(out, ".gg-floor-module") {
		t.Fatalf("sanitize broad failed: n=%d out=%s", n, out)
	}
	if strings.Contains(out, ".banner") || strings.Contains(out, "body{") || strings.Contains(out, ".content{") {
		t.Fatalf("broad selectors should be removed: %s", out)
	}
}

func TestCSSSelectorsOnlyAdSignal(t *testing.T) {
	s := &Set{cssGen: []cssRule{
		{Sel: ".item"},
		{Sel: ".foo > .bar"},
		{Sel: ".ad-slot"},
	}}
	sels := s.CSSSelectorsFor("example.com")
	if len(sels) != 1 {
		t.Fatalf("only ad selector should be deletable: got %d", len(sels))
	}
}

func TestDOMCleanSkipsContentShells(t *testing.T) {
	body := `<html><body>` +
		`<div class="ad-banner"><article>keep</article></div>` +
		`<div class="ad-slot"><h2>keep title</h2></div>` +
		`<div class="ad-slot">buy</div>` +
		`</body></html>`
	s := &Set{}
	out, n, ok := s.DOMClean(body)
	if !ok || n != 1 || !strings.Contains(out, "keep title") || strings.Contains(out, "buy") {
		t.Fatalf("DOM clean content shell failed: ok=%v n=%d out=%s", ok, n, out)
	}
}

func TestHTMLFilterAbortsBroadRemoval(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 300; i++ {
		b.WriteString(`<div class="ad">ad</div>`)
	}
	b.WriteString("</body></html>")
	body := b.String()
	s := &Set{htmlGen: []cssRule{{Sel: ".ad"}}, htmlCount: 1}
	out, n, ok := s.HTMLFilter("example.com", body)
	if ok || n != 0 || out != body {
		t.Fatalf("broad HTML filter should abort: ok=%v n=%d", ok, n)
	}
}
