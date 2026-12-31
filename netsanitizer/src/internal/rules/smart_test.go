package rules

import "testing"

func TestSmartDecryptSelection(t *testing.T) {
	s := New()
	s.AddLine("||ads.example.com^")
	s.AddLine("||www.example.com/ads/")
	s.AddLine("@@||ok.ads.example.com^")
	s.AddLine("@@||www.example.com^$elemhide")

	cases := []struct {
		host string
		want bool
	}{
		{"ads.example.com", true},
		{"cdn.ads.example.com", true},
		{"www.example.com", true}, // path rule -> netHost 命中
		{"normal.example.org", false},
		{"ok.ads.example.com", false}, // 更具体的 allow 优先
	}
	for _, c := range cases {
		if got := s.SmartDecrypt(c.host); got != c.want {
			t.Errorf("SmartDecrypt(%s)=%v want %v", c.host, got, c.want)
		}
	}
}
