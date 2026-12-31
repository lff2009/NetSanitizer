package mitm

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
)

func TestResultFromRustKeepsReplaceAndModifiers(t *testing.T) {
	r := rustengine.MatchResult{
		Block: true, Rule: "||ads.example.com^", Redirect: "noop.js",
		Cached: true, Replace: &rustengine.ReplaceResult{Src: "foo", Repl: "bar"},
		URLTransform: &rustengine.ReplaceResult{Src: "a", Repl: "b"},
		RemoveParams: []string{"utm_source"}, CSP: "script-src 'self'",
		StripSetCookie: true, SetCookieNames: []string{"track"},
	}
	g := resultFromRust(r)
	if !g.Block || g.Rule != r.Rule || g.Redirect != r.Redirect || !g.Cached {
		t.Fatalf("basic fields lost: %+v", g)
	}
	if g.Replace == nil || g.Replace.Src != "foo" || g.Replace.Repl != "bar" {
		t.Fatalf("replace lost: %+v", g.Replace)
	}
	if g.URLTransform == nil || g.URLTransform.Src != "a" {
		t.Fatalf("url transform lost: %+v", g.URLTransform)
	}
	if len(g.RemoveParams) != 1 || !g.StripSetCookie || len(g.SetCookieNames) != 1 || g.CSP == "" {
		t.Fatalf("modifiers lost: %+v", g)
	}
}

func TestRustModeFallsBackToGoWithoutClient(t *testing.T) {
	rs := rules.New()
	// 带 $script 条件的规则不能走纯域名快速阻断，否则测不到 Rust 回退。
	rs.AddLine("||ads.example.com^$script")
	rs.Finalize()
	s := &Server{cfg: &config.Runtime{EngineMode: "rust"}}
	got, usedRust := s.matchRequest(rs, "ads.example.com", "https://ads.example.com/a.js", "script", "", "GET")
	if usedRust || !got.Block {
		t.Fatalf("expected Go fallback block, usedRust=%v block=%v", usedRust, got.Block)
	}
	if s.rustMatchFB.Load() != 1 {
		t.Fatalf("fallback counter=%d", s.rustMatchFB.Load())
	}
}

func TestQuickBlockBypassesRust(t *testing.T) {
	rs := rules.New()
	rs.AddLine("||ads.example.com^")
	rs.Finalize()
	s := &Server{cfg: &config.Runtime{EngineMode: "rust"}}
	got, usedRust := s.matchRequest(rs, "ads.example.com", "https://ads.example.com/a.js", "script", "", "GET")
	if usedRust || !got.Block {
		t.Fatalf("expected quick block, usedRust=%v block=%v", usedRust, got.Block)
	}
	if s.quickBlocks.Load() != 1 {
		t.Fatalf("quick counter=%d", s.quickBlocks.Load())
	}
	if s.rustMatchFB.Load() != 0 {
		t.Fatalf("fallback should be skipped, got=%d", s.rustMatchFB.Load())
	}
}

func TestQuickBlockHonorsGenericException(t *testing.T) {
	rs := rules.New()
	rs.AddLine("||ads.example.com^")
	rs.AddLine("@@/allow.js")
	rs.Finalize()
	s := &Server{cfg: &config.Runtime{EngineMode: "rust"}}
	got, usedRust := s.matchRequest(rs, "ads.example.com", "https://ads.example.com/allow.js", "script", "", "GET")
	if usedRust || got.Block {
		t.Fatalf("generic exception ignored: usedRust=%v block=%v", usedRust, got.Block)
	}
	if s.quickBlocks.Load() != 0 {
		t.Fatalf("quick block should be skipped, got=%d", s.quickBlocks.Load())
	}
	got, usedRust = s.matchRequest(rs, "ads.example.com", "https://ads.example.com/other.js", "script", "", "GET")
	if usedRust || !got.Block {
		t.Fatalf("quick block on other path failed: usedRust=%v block=%v", usedRust, got.Block)
	}
	if s.quickBlocks.Load() != 1 {
		t.Fatalf("quick counter=%d", s.quickBlocks.Load())
	}
}
