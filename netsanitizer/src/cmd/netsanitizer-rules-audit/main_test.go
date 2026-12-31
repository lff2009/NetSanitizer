package main

import "testing"

func TestConflictScope(t *testing.T) {
	cases := []struct {
		line string
		kind string
		want string
	}{
		{"||ads.example.com^", "network", "global"},
		{"@@||ads.example.com^", "allow", "global"},
		{"@@||ads.example.com^$important", "allow", "global"},
		{"@@||ads.example.com/path$domain=site.com", "allow", "scoped"},
		{"@@||ads.example.com^$app=com.app", "allow", "scoped"},
		{"@@||ads.example.com^$~third-party", "allow", "scoped"},
		{"@@||ads.example.com^$generichide", "allow", "scoped"},
		{"@@||ads.example.com^$csp", "allow", "scoped"},
		{"||ads.example.com^$3p", "network", "scoped"},
		{"@@||ads.example.com^*?video_ids=", "allow", "scoped"},
		{"@@||ads.example.com/x", "allow", "scoped"},
		{"||ads.example.com/path", "network", "scoped"},
		{"##.ad-banner", "cosmetic", ""},
	}
	for _, c := range cases {
		if got := conflictScope(c.line, c.kind); got != c.want {
			t.Fatalf("conflictScope(%q, %q) = %q, want %q", c.line, c.kind, got, c.want)
		}
	}
}
