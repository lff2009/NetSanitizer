package rules

import (
	"strings"
	"testing"
)

func TestParseReplaceRule(t *testing.T) {
	r, ok := parseNetRule("||example.com^$replace=/f(o+)o/ba$1r/")
	if !ok || r == nil || r.Replace == nil {
		t.Fatalf("replace rule not parsed: ok=%v r=%+v", ok, r)
	}
	if got := string(r.Replace.Apply([]byte("xxfoorzz"))); got != "xxbarzz" {
		t.Fatalf("apply = %q", got)
	}
}

func TestRedirectRule(t *testing.T) {
	r, ok := parseNetRule("||ads.example.com^$redirect=noop.js")
	if !ok || r.Redirect != "blank-js" {
		t.Fatalf("redirect = %q ok=%v", r.Redirect, ok)
	}
}

func TestMatchRequestReplaceAndRedirect(t *testing.T) {
	s := New()
	s.AddLine("||example.com^$replace=/foo/bar/")
	s.AddLine("||ads.example.com^$redirect=1x1.gif")

	res := s.MatchRequest("example.com", "https://example.com/page", "document", "", "GET")
	if res.Block || res.Replace == nil {
		t.Fatalf("replace result = %+v", res)
	}
	res = s.MatchRequest("ads.example.com", "https://ads.example.com/a.js", "script", "", "GET")
	if !res.Block || res.Redirect != "1x1.gif" {
		t.Fatalf("redirect result = %+v", res)
	}
	// 第二次命中应走缓存且结论一致
	res2 := s.MatchRequest("ads.example.com", "https://ads.example.com/a.js", "script", "", "GET")
	if res2.Block != res.Block || res2.Redirect != res.Redirect || res2.Rule != res.Rule {
		t.Fatalf("cache mismatch: %+v vs %+v", res, res2)
	}
}

func TestHeaderAndParamRules(t *testing.T) {
	s := New()
	s.AddLine("||track.example.com^$removeparam=utm_source|utm_medium")
	s.AddLine("||track.example.com^$cookie=uid|~sid")
	s.AddLine("||track.example.com^$header=x-ad-debug")
	s.AddLine("||track.example.com^$csp=script-src 'self'")
	s.AddLine("||track.example.com^$permissions=camera=()")

	res := s.MatchRequest("track.example.com", "https://track.example.com/a?utm_source=x&keep=1", "script", "", "GET")
	if res.Block || len(res.RemoveParams) != 2 || len(res.RemoveCookies) != 2 ||
		len(res.RemoveRespHdr) != 1 || res.CSP == "" || res.Permissions == "" {
		t.Fatalf("modifier result = %+v", res)
	}
}

func TestScriptletParse(t *testing.T) {
	s := New()
	s.AddLine("bilibili.com##+js(set-constant,foo.bar,false)")
	if js := s.ScriptletJS("www.bilibili.com", 8); !strings.Contains(js, "Object.defineProperty") {
		t.Fatalf("scriptlet js = %q", js)
	}
	s.AddLine("bilibili.com##+js(set-constant, __MIRROR_REPORT__, {})")
	js := s.ScriptletJS("www.bilibili.com", 8)
	if strings.Contains(js, "__MIRROR_REPORT__") {
		t.Fatalf("B站播放器保护未生效: %q", js)
	}
	// 同一对象字面量语法在普通站点仍必须保留，不能被安全例外
	// 误实现为字符串或 false。
	other := New()
	other.AddLine("example.com##+js(set-constant,foo,{})")
	js = other.ScriptletJS("example.com", 8)
	if !strings.Contains(js, "v={}") || strings.Contains(js, `v="{}"`) {
		t.Fatalf("object literal not preserved: %q", js)
	}
}

func TestRemoveParamCookieWildcard(t *testing.T) {
	r, ok := parseNetRule("||t.example^$removeparam")
	if !ok || r == nil || len(r.RemoveParams) != 1 || r.RemoveParams[0] != "*" {
		t.Fatalf("empty removeparam = %+v ok=%v", r, ok)
	}
	r, ok = parseNetRule("||t.example^$cookie")
	if !ok || r == nil || len(r.RemoveCookies) != 1 || r.RemoveCookies[0] != "*" {
		t.Fatalf("empty cookie = %+v ok=%v", r, ok)
	}
	r, ok = parseNetRule("||t.example^$removeparam=/^utm_|^ref$/")
	if !ok || r == nil || len(r.RemoveParams) != 1 || r.RemoveParams[0] != "/^utm_|^ref$/" {
		t.Fatalf("regex pipe split = %+v ok=%v", r, ok)
	}
}

func TestMatchRequestAliases(t *testing.T) {
	s := New()
	s.AddLine("||ads.tracker.net^")
	s.AddLine("||cdn.bad.example^$script")
	res := s.MatchRequestAliases("www.clean.com", "https://www.clean.com/a.js", "script", "", "GET",
		[]string{"edge.clean.com", "ads.tracker.net"})
	if !res.Block || res.Rule == "" {
		t.Fatalf("block table alias result = %+v", res)
	}
	res = s.MatchRequestAliases("www.clean.com", "https://www.clean.com/a.js", "script", "", "GET",
		[]string{"cdn.bad.example"})
	if !res.Block {
		t.Fatalf("host anchored alias result = %+v", res)
	}
	res = s.MatchRequestAliases("www.clean.com", "https://www.clean.com/a.js", "script", "", "GET", nil)
	if res.Block {
		t.Fatalf("alias should not leak: %+v", res)
	}
}

func TestRemoveHeaderAlias(t *testing.T) {
	r, ok := parseNetRule("||example.com^$removeheader=X-Ad")
	if !ok || r == nil || len(r.RemoveRespHdr) != 1 || r.RemoveRespHdr[0] != "X-Ad" {
		t.Fatalf("removeheader not parsed: ok=%v r=%+v", ok, r)
	}
}
