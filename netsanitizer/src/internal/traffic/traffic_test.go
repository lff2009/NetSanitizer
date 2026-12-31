package traffic

import "testing"

func TestAppNameDomainSplit(t *testing.T) {
	cases := []struct {
		sni, server string
		hosts       map[string]string
		want        string
	}{
		{"www.bilibili.com", "", nil, "哔哩哔哩"},
		{"api.bilibili.com", "", nil, "哔哩哔哩"},
		{"upos-sz-mirror.bilivideo.com", "", nil, "哔哩哔哩"},
		{"www.example.com", "", nil, "example.com"},
		{"shop.foo.example.com", "", nil, "example.com"},
		{"www.example.com.cn", "", nil, "example.com.cn"},
		{"", "203.0.113.9", map[string]string{"203.0.113.9": "bilibili.com"}, "哔哩哔哩"},
		{"", "203.0.113.9", nil, "其他 HTTPS"},
		{"", "198.51.100.7", map[string]string{"198.51.100.7": "www.example.org"}, "example.org"},
	}
	for _, c := range cases {
		if got := appName(c.sni, c.server, c.hosts); got != c.want {
			t.Fatalf("appName(%q,%q)=%q want %q", c.sni, c.server, got, c.want)
		}
	}
}

func TestMainDomain(t *testing.T) {
	cases := map[string]string{
		"www.doubao.com":            "doubao.com",
		"api5-normal-lq.doubao.com": "doubao.com",
		"a.b.example.com.cn":        "example.com.cn",
		"x.y.example.co.uk":         "example.co.uk",
		"single":                    "",
	}
	for in, want := range cases {
		if got := mainDomain(in); got != want {
			t.Fatalf("mainDomain(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNormalizeHostRejectsIP(t *testing.T) {
	if got := normalizeHost("203.0.113.9"); got != "" {
		t.Fatalf("normalizeHost ip=%q", got)
	}
	if got := normalizeHost("2001:db8::1"); got != "" {
		t.Fatalf("normalizeHost ipv6=%q", got)
	}
	if got := normalizeHost("www.example.com:443"); got != "www.example.com" {
		t.Fatalf("normalizeHost port=%q", got)
	}
}
