package rules

import "testing"

func TestToModifier(t *testing.T) {
	s := New()
	s.AddLine(`/ads$to=evil.com|evil.org`)
	if r := s.MatchRequest("evil.com", "https://evil.com/ads", "", "", "GET"); r.Block == false {
		t.Fatal("to positive should match")
	}
	if r := s.MatchRequest("other.com", "https://other.com/ads", "", "", "GET"); r.Block {
		t.Fatal("to positive should not match other host")
	}

	s2 := New()
	s2.AddLine(`||example.com^$to=~good.example.com`)
	if r := s2.MatchRequest("example.com", "https://example.com/a", "", "", "GET"); !r.Block {
		t.Fatal("to negative base should match")
	}
	if r := s2.MatchRequest("good.example.com", "https://good.example.com/a", "", "", "GET"); r.Block {
		t.Fatal("to negative excluded host should not match")
	}
}

func TestAllModifier(t *testing.T) {
	s := New()
	s.AddLine(`||ads.example.com^$all`)
	for _, dest := range []string{"image", "script", "document", "xhr", "media"} {
		if r := s.MatchRequest("ads.example.com", "https://ads.example.com/a", dest, "", "GET"); !r.Block {
			t.Fatalf("$all should block dest=%s", dest)
		}
	}
}

func TestSetCookieModifier(t *testing.T) {
	s := New()
	s.AddLine(`||example.com^$set-cookie=foo`)
	r := s.MatchRequest("example.com", "https://example.com/", "", "", "GET")
	if !r.StripSetCookie || len(r.SetCookieNames) != 1 || r.SetCookieNames[0] != "foo" {
		t.Fatalf("set-cookie not parsed: %+v", r)
	}
}

func TestWebRTCModifier(t *testing.T) {
	s := New()
	s.AddLine(`||rtc.example.com^$webrtc,domain=page.com`)
	if !s.WebRTCFor("page.com") || !s.WebRTCFor("sub.page.com") {
		t.Fatal("webrtc page not registered")
	}
	if s.WebRTCFor("other.com") {
		t.Fatal("webrtc leaked to other page")
	}
	s.AddLine(`@@||rtc.example.com^$webrtc,domain=ok.page.com`)
	if s.WebRTCFor("ok.page.com") {
		t.Fatal("webrtc exception ignored")
	}
	s.AddLine(`@@*$webrtc,domain=all.page.com`)
	if s.WebRTCFor("all.page.com") {
		t.Fatal("webrtc wildcard exception ignored")
	}
}

func TestBlockWinsOverModifier(t *testing.T) {
	s := New()
	s.AddLine(`*$doc,removeparam=/^(sp|ut|fro?)m(_|\b)/`)
	s.AddLine(`||ads.example.com^`)
	s.AddLine(`||ads.example.com/mixer`)
	s.Finalize()
	for _, u := range []string{
		"https://ads.example.com/",
		"https://ads.example.com/mixer?d=1",
	} {
		r := s.MatchRequest("ads.example.com", u, "", "", "GET")
		if !r.Block {
			t.Fatalf("block rule swallowed by modifier for %s: %+v", u, r)
		}
	}
}
