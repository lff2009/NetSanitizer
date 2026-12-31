package rules

import "testing"

// BenchmarkMatchRequestCorpus 是规则索引优化的固定回归基准。它同时覆盖
// 纯域名快速路径、host+path、通用例外和未命中，避免只优化单一场景。
func BenchmarkMatchRequestCorpus(b *testing.B) {
	s := New()
	for _, line := range []string{
		"||ads.example.com^",
		"||cdn.example.com/tracking/$script",
		"@@||cdn.example.com/tracking/$domain=news.example",
		"/advertising/*",
		"||generic.example.net^$third-party",
	} {
		s.AddLine(line)
	}
	s.Finalize()
	cases := []struct {
		host, rawURL, dest, referer string
	}{
		{"ads.example.com", "https://ads.example.com/x", "script", "https://news.example/"},
		{"cdn.example.com", "https://cdn.example.com/tracking/a.js", "script", "https://news.example/"},
		{"cdn.example.com", "https://cdn.example.com/tracking/a.js", "script", "https://blog.example/"},
		{"assets.example.org", "https://assets.example.org/advertising/banner.js", "script", "https://news.example/"},
		{"assets.example.org", "https://assets.example.org/app.js", "script", "https://news.example/"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := cases[i%len(cases)]
		_ = s.MatchRequestAliases(c.host, c.rawURL, c.dest, c.referer, "GET", nil)
	}
}
