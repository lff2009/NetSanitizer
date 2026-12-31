package rules

import (
	"strings"
	"testing"
)

func TestRawCSSInjection(t *testing.T) {
	s := New()
	s.AddLine(`example.com#$#.ad-banner{display:none!important}`)
	css, _ := s.CSSFor("example.com", 4096)
	if !strings.Contains(css, ".ad-banner{display:none!important}") {
		t.Fatalf("raw css missing: %q", css)
	}
	css, _ = s.CSSFor("other.com", 4096)
	if strings.Contains(css, ".ad-banner") {
		t.Fatalf("raw css leaked to other host: %q", css)
	}
}

func TestAdguardScriptletAndRawScript(t *testing.T) {
	s := New()
	s.AddLine(`example.com#%#//scriptlet('set-constant', 'foo', 'false')`)
	s.AddLine(`example.com#%#window.__raw = 1`)
	js := s.RawScriptJS("example.com", 4096)
	if !strings.Contains(js, "window.__raw = 1") {
		t.Fatalf("raw script missing: %q", js)
	}
	// //scriptlet 形式应转进受限运行时，而不是裸脚本
	if strings.Contains(js, "set-constant") {
		t.Fatalf("scriptlet leaked into raw script: %q", js)
	}
	sjs := s.ScriptletJS("example.com", 64)
	if !strings.Contains(sjs, `k="foo"`) || !strings.Contains(sjs, "v=false") {
		t.Fatalf("scriptlet not compiled with args: %q", sjs)
	}
}

func TestURLTransform(t *testing.T) {
	s := New()
	s.AddLine(`||example.com/api/v1/video$urltransform=/v1\/video/v2\/video/`)
	res := s.MatchRequest("example.com", "https://example.com/api/v1/video?id=1", "", "", "GET")
	if res.URLTransform == nil {
		t.Fatal("urltransform not parsed")
	}
	re := res.URLTransform.Regexp()
	if re == nil {
		t.Fatal("regexp invalid")
	}
	got := re.ReplaceAllString("https://example.com/api/v1/video?id=1", res.URLTransform.Repl)
	if got != "https://example.com/api/v2/video?id=1" {
		t.Fatalf("unexpected transform: %s", got)
	}
}

func TestMP4AndInlineCSP(t *testing.T) {
	s := New()
	s.AddLine(`||ads.example.com/video.mp4$mp4`)
	res := s.MatchRequest("ads.example.com", "https://ads.example.com/video.mp4", "", "", "GET")
	if !res.Block || res.Redirect != "blank-mp4" {
		t.Fatalf("mp4 redirect wrong: %+v", res)
	}

	s2 := New()
	s2.AddLine(`||example.com^$inline-script,inline-font`)
	res2 := s2.MatchRequest("example.com", "https://example.com/", "document", "", "GET")
	if !res2.InlineScript || !res2.InlineFont {
		t.Fatalf("inline flags missing: %+v", res2)
	}
}
