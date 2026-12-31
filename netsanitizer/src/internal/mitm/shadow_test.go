package mitm

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
)

func TestMatchEqual(t *testing.T) {
	g := rules.Result{
		Block: true, Rule: "||ads.example^", Redirect: "1x1.gif",
		RemoveParams: []string{"utm_source"}, RemoveCookies: []string{"ad"},
		CSP: "script-src 'self'", Permissions: "geolocation=()",
		InlineScript: true, InlineFont: true, StripSetCookie: true, WebRTC: true,
	}
	r := rustengine.MatchResult{
		Block: true, Rule: "||ads.example^", Redirect: "1x1.gif",
		RemoveParams: []string{"utm_source"}, RemoveCookies: []string{"ad"},
		CSP: "script-src 'self'", Permissions: "geolocation=()",
		InlineScript: true, InlineFont: true, StripSetCookie: true, WebRTC: true,
	}
	if !matchEqual(g, r) {
		t.Fatal("expected equal")
	}
	r.Rule = "||other^"
	if matchEqual(g, r) {
		t.Fatal("expected diff")
	}
	// nil 和空切片在 Go 里语义相同，shadow 不应把它记成差异。
	r.Rule = "||ads.example^"
	r.RemoveParams = nil
	g.RemoveParams = []string{}
	if !matchEqual(g, r) {
		t.Fatal("nil and empty slices should be equal")
	}
}

func TestJSONEqualKeyOrder(t *testing.T) {
	a := []byte(`{"a":1,"b":[2,3]}`)
	b := []byte(`{"b":[2,3],"a":1}`)
	if !jsonEqual(a, b) {
		t.Fatal("key order should not matter")
	}
	if jsonEqual(a, []byte(`{"a":1,"b":[2,4]}`)) {
		t.Fatal("value diff should be detected")
	}
}
