package rules

import "testing"

func TestPageControlFlags(t *testing.T) {
	s := New()
	s.AddLine("@@||example.com^$content,jsinject")
	s.AddLine("@@||video.example.com^$network")
	s.AddLine("@@||shop.example.com^$genericblock")
	s.AddLine("@@||track.example.com^$stealth=3p-cookie")
	if got := s.PageFlags("www.example.com"); got&(PageContentOff|PageJSInjectOff) == 0 {
		t.Fatalf("content/jsinject not inherited: %d", got)
	}
	if got := s.PageFlags("video.example.com"); got&PageNetworkOff == 0 {
		t.Fatalf("network flag missing: %d", got)
	}
	if got := s.PageFlags("a.shop.example.com"); got&PageGenericBlockOff == 0 {
		t.Fatalf("genericblock flag missing: %d", got)
	}
	if got := s.PageFlags("track.example.com"); got&PageStealth3P == 0 {
		t.Fatalf("stealth 3p-cookie flag missing: %d", got)
	}
}

func TestJSONPrune(t *testing.T) {
	body := []byte(`{"advertisements":[{"advertisementId":1,"x":2},{"x":3}],"one":1,"two":{"two three":23,"four five":45}}`)
	out, n, ok := PruneJSON(body, []string{`$.advertisements[?(has advertisementId)]`, `$..[one, "two three"]`})
	if !ok || n != 3 {
		t.Fatalf("prune n=%d ok=%v out=%s", n, ok, out)
	}
	if string(out) != `{"advertisements":[{"x":3}],"two":{"four five":45}}` {
		t.Fatalf("unexpected out: %s", out)
	}
}
