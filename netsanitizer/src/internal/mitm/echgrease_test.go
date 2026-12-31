package mitm

import "testing"

func TestECHGreaseHost(t *testing.T) {
	list := "bilibili.com,hdslb.com,*.bilivideo.com"
	cases := map[string]bool{
		"api.bilibili.com":               true,
		"bilibili.com":                   true,
		"i0.hdslb.com":                   true,
		"upos-sz-mirrorbd.bilivideo.com": true,
		"www.google.com":                 false,
		"notbilibili.com":                false,
		"bilibili.com.evil.cn":           false,
	}
	for host, want := range cases {
		if got := echGreaseHost(list, host); got != want {
			t.Fatalf("echGreaseHost(%q)=%v want %v", host, got, want)
		}
	}
}
