package rules

import "testing"

func TestDNSBlockWildcard(t *testing.T) {
	cases := []struct {
		name  string
		rules []string
		host  string
		want  bool
	}{
		{"wildcard shard", []string{"||p*-ad-sign.byteimg.com^"}, "p9-ad-sign.byteimg.com", true},
		{"wildcard shard 2", []string{"||p*-ad-sign.byteimg.com^"}, "p6-ad-sign.byteimg.com", true},
		{"wildcard suffix", []string{"||p*-ad-sign.byteimg.com^"}, "x.p9-ad-sign.byteimg.com", true},
		{"wildcard no match", []string{"||p*-ad-sign.byteimg.com^"}, "p9-novel-sign.byteimg.com", false},
		{"exact still wins", []string{"||p3-ad-sign.byteimg.com^", "||p*-ad-sign.byteimg.com^"}, "p3-ad-sign.byteimg.com", true},
	}
	for _, c := range cases {
		s := New()
		for _, line := range c.rules {
			s.AddLine(line)
		}
		s.Finalize()
		if _, ok := s.DNSBlock(c.host, false); ok != c.want {
			t.Errorf("%s: DNSBlock(%s)=%v want %v", c.name, c.host, ok, c.want)
		}
	}
}

func TestDNSBlockConservative(t *testing.T) {
	cases := []struct {
		name       string
		rules      []string
		host       string
		want       bool
		aggressive bool
	}{
		{"exact", []string{"||ads.example.com^"}, "ads.example.com", true, false},
		{"suffix", []string{"||ads.example.com^"}, "x.ads.example.com", true, false},
		{"unrelated", []string{"||ads.example.com^"}, "news.example.com", false, false},
		{"exception", []string{"||ads.example.com^", "@@||ads.example.com^"}, "ads.example.com", false, false},
		{"path exception disables prefilter", []string{"||ads.example.com^", "@@||ads.example.com^/ok/*"}, "ads.example.com", false, false},
		{"script only", []string{"||ads.example.com^$script"}, "ads.example.com", false, false},
		{"hostless path exception strictly disabled", []string{"||ads.example.com^", "@@/ok/*"}, "ads.example.com", false, false},
		{"hostless path exception aggressive", []string{"||ads.example.com^", "@@/ok/*"}, "ads.example.com", true, true},
	}
	for _, c := range cases {
		s := New()
		for _, line := range c.rules {
			s.AddLine(line)
		}
		s.Finalize()
		if _, ok := s.DNSBlock(c.host, c.aggressive); ok != c.want {
			t.Errorf("%s: DNSBlock(%s)=%v want %v", c.name, c.host, ok, c.want)
		}
	}
}
