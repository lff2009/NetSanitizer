package rules

import "testing"

func TestNetOptionStartKeepsRegexDollar(t *testing.T) {
	body := `||example.com/video/foo?er=0&eid=1&ds=3(&|#|$)$doc,removeparam=foo`
	i, opts := findNetOptionStart(body)
	if i < 0 || opts == "" {
		t.Fatalf("option not found: i=%d opts=%q", i, opts)
	}
	if body[i] != '$' || opts != "doc,removeparam=foo" {
		t.Fatalf("wrong split: i=%d opts=%q body[:i]=%q", i, opts, body[:i])
	}
}

func TestRuleRegexpSlashEscape(t *testing.T) {
	r, ok := parseNetRule(`/https:\/\/ads\.example\.com\/.*\.m3u8/`)
	if !ok || r == nil || r.Wild == nil {
		t.Fatalf("escaped slash regex should compile: ok=%v rule=%+v", ok, r)
	}
	if !r.Wild.MatchString("https://ads.example.com/a.m3u8") {
		t.Fatal("normalized regex did not match")
	}
}
