package rules

import "testing"

func TestNetRuleScopes(t *testing.T) {
	s := New()
	s.AddLine("||ads.example.com^")
	s.AddLine("||track.example.com^$third-party")
	s.AddLine("||promo.example.com^$domain=news.com")
	s.AddLine("@@||ads.example.com^$domain=whitelist.com")
	s.AddLine("||cdn.example.org/banner/*/ad.js")
	s.AddLine("||example.net^$image")

	cases := []struct {
		url     string
		referer string
		dest    string
		want    bool
	}{
		{"https://ads.example.com/x.js", "https://news.com/", "script", true},
		{"https://ads.example.com/x.js", "https://whitelist.com/", "script", false},
		{"https://track.example.com/a", "https://track.example.com/", "image", false},
		{"https://track.example.com/a", "https://news.com/", "image", true},
		{"https://promo.example.com/a", "https://news.com/", "script", true},
		{"https://promo.example.com/a", "https://other.com/", "script", false},
		{"https://cdn.example.org/banner/1/ad.js", "https://news.com/", "script", true},
		{"https://cdn.example.org/banner/1/ok.js", "https://news.com/", "script", false},
		{"https://example.net/a.png", "https://news.com/", "image", true},
		{"https://example.net/a.js", "https://news.com/", "script", false},
	}
	for _, c := range cases {
		host := ""
		if u := newURLInfo("", c.url); u.host != "" {
			host = u.host
		}
		got, _ := s.MatchEx(host, c.url, c.dest, c.referer, "GET")
		if got != c.want {
			t.Errorf("%s referer=%s dest=%s got=%v want=%v", c.url, c.referer, c.dest, got, c.want)
		}
	}
}

func TestTokenIndexWildcardAndFallback(t *testing.T) {
	s := New()
	s.AddLine("||ads.example.org/banner/*/ad.js")
	s.AddLine(`/adframe\d+/`)
	s.Finalize()

	if blocked, rule := s.MatchEx("", "https://ads.example.org/banner/1/ad.js", "script", "https://news.com/", "GET"); !blocked {
		t.Errorf("通配 token 索引漏匹配: rule=%s", rule)
	}
	if blocked, rule := s.MatchEx("", "https://example.com/adframe42.js", "script", "https://news.com/", "GET"); !blocked {
		t.Errorf("正则 fallback 漏匹配: rule=%s", rule)
	}
}

func TestPathPrefixNotSubstring(t *testing.T) {
	s := New()
	s.AddLine("||example.com/ads")
	s.Finalize()
	cases := []struct {
		url  string
		want bool
	}{
		{"https://example.com/ads", true},
		{"https://example.com/ads/banner.js", true},
		{"https://example.com/downloads", false},
		{"https://example.com/notads", false},
	}
	for _, c := range cases {
		got, rule := s.MatchEx("", c.url, "script", "https://news.com/", "GET")
		if got != c.want {
			t.Errorf("%s got=%v rule=%s want=%v", c.url, got, rule, c.want)
		}
	}
}

func TestWildcardHostAndPath(t *testing.T) {
	s := New()
	s.AddLine("||p*-ad-sign.byteimg.com/promotion/*")
	s.Finalize()
	if ok, rule := s.MatchEx("", "https://p3-ad-sign.byteimg.com/promotion/a.js", "script", "https://news.com/", "GET"); !ok {
		t.Fatalf("通配 host+path 未命中: rule=%s", rule)
	}
	if ok, _ := s.MatchEx("", "https://p3-ad-sign.byteimg.com/normal/a.js", "script", "https://news.com/", "GET"); ok {
		t.Fatal("非广告 path 不应命中")
	}
}

func TestRegexPrefixSet(t *testing.T) {
	s := New()
	s.AddLine(`/139\.45\.197\.2(4[0-9]|5[0-4])/`)
	s.Finalize()

	if blocked, rule := s.MatchEx("", "https://139.45.197.240/x.js", "script", "https://news.com/", "GET"); !blocked {
		t.Errorf("正则前缀集合漏匹配: rule=%s", rule)
	}
	if blocked, _ := s.MatchEx("", "https://139.45.198.240/x.js", "script", "https://news.com/", "GET"); blocked {
		t.Error("正则前缀集合误命中")
	}
}

func TestSmartDecryptWildcardPath(t *testing.T) {
	s := New()
	s.AddLine(`||v*-reading-video*.qznovelvod.com/promotion/`)
	s.Finalize()
	if !s.SmartDecrypt("v95-se-zjwztc-reading-video-a.qznovelvod.com") {
		t.Fatal("host 通配广告规则应触发 smart 解密")
	}
	if s.SmartDecrypt("v95-other.example.com") {
		t.Fatal("非目标域名不应解密")
	}
}

func TestURLHostWildcardPath(t *testing.T) {
	s := New()
	s.AddLine(`||v*-reading-video*.qznovelvod.com/promotion/`)
	s.Finalize()
	host := "v95-se-zjwztc-reading-videocdn.qznovelvod.com"
	if blocked, rule := s.MatchEx(host, "https://"+host+"/promotion/x", "script", "https://hongguo.example/", "GET"); !blocked {
		t.Fatalf("host 通配路径漏匹配: %s", rule)
	}
	if blocked, _ := s.MatchEx(host, "https://"+host+"/video/tos/x", "script", "https://hongguo.example/", "GET"); blocked {
		t.Fatal("正片路径误命中")
	}
	if blocked, _ := s.MatchEx("v95-other.example.com", "https://v95-other.example.com/promotion/x", "script", "https://hongguo.example/", "GET"); blocked {
		t.Fatal("非 qznovelvod 域名误命中")
	}
}

func TestWildcardDenyAllowAndDomainRegex(t *testing.T) {
	s := New()
	s.AddLine(`*$script,3p,denyallow=github.githubassets.com|cdn.example.org,domain=/^vivicomi\d+\.info$/`)
	s.AddLine(`*$script,3p,domain=/^(foo|bar)\.example$/`)
	s.Finalize()

	cases := []struct {
		url     string
		referer string
		want    bool
	}{
		{"https://github.githubassets.com/assets/app.js", "https://github.com/", false},
		{"https://cdn.example.org/app.js", "https://vivicomi18.info/", false},
		{"https://ads.example.net/app.js", "https://vivicomi18.info/", true},
		{"https://ads.example.net/app.js", "https://github.com/", false},
		{"https://ads.example.net/app.js", "https://foo.example/", true},
		{"https://ads.example.net/app.js", "https://baz.example/", false},
	}
	for _, c := range cases {
		got, _ := s.MatchEx("", c.url, "script", c.referer, "GET")
		if got != c.want {
			t.Errorf("%s referer=%s got=%v want=%v", c.url, c.referer, got, c.want)
		}
	}
}

func TestRegexLiteralPrefix(t *testing.T) {
	cases := []struct {
		src  string
		want string
		ok   bool
	}{
		{`/^139\.45\.197\.2(4[0-9]|5[0-4])/`, "139.45.197.2", true},
		{`/adframe\d+/`, "adframe", true},
		{`/foo?bar/`, "", false},
		{`/foo|bar/`, "", false},
		{`/(?:foo|bar)/`, "", false},
		{`/foo*bar/`, "", false},
	}
	for _, c := range cases {
		got, ok := regexLiteralPrefix(c.src)
		if got != c.want || ok != c.ok {
			t.Errorf("%s => %q,%v want %q,%v", c.src, got, ok, c.want, c.ok)
		}
	}
}

func TestCosmeticExtended(t *testing.T) {
	s := New()
	s.AddLine("example.com#?#div:has(> .ad-slot)")
	s.AddLine("example.com##.banner")
	s.AddLine("example.com#@#.banner")
	s.AddLine("example.com#%#//scriptlet('abort')")
	css, n := s.CSSFor("example.com", 1024*1024)
	if n == 0 {
		t.Fatalf("expected selectors, got %q", css)
	}
	if contains(css, ".banner") {
		t.Errorf("exception rule should remove .banner: %q", css)
	}
	if !contains(css, ":has(") {
		t.Errorf("extended :has selector missing: %q", css)
	}
}

func TestBadfilterAndCosmeticSwitch(t *testing.T) {
	s := New()
	s.AddLine("||ads.example.com^")
	s.AddLine("||ads.example.com^$badfilter")
	s.AddLine("||img.example.com^$~image")
	s.AddLine("example.com##.banner")
	s.AddLine("@@||example.com^$elemhide")
	s.Finalize()

	if blocked, _ := s.MatchEx("ads.example.com", "https://ads.example.com/x", "script", "https://x.com/", "GET"); blocked {
		t.Errorf("badfilter 未撤销规则")
	}
	if blocked, _ := s.MatchEx("img.example.com", "https://img.example.com/a.png", "image", "https://x.com/", "GET"); blocked {
		t.Errorf("$~image 不应命中图片请求")
	}
	if blocked, _ := s.MatchEx("img.example.com", "https://img.example.com/a.js", "script", "https://x.com/", "GET"); !blocked {
		t.Errorf("$~image 应命中脚本请求")
	}
	if css, n := s.CSSFor("example.com", 1<<20); n != 0 || css != "" {
		t.Errorf("$elemhide 未关闭元素隐藏: %d", n)
	}
}

func TestMethodModifier(t *testing.T) {
	s := New()
	s.AddLine("||api.example.com^$method=POST")
	if blocked, _ := s.MatchEx("api.example.com", "https://api.example.com/x", "empty", "https://x.com/", "GET"); blocked {
		t.Errorf("$method=POST 不应命中 GET")
	}
	if blocked, _ := s.MatchEx("api.example.com", "https://api.example.com/x", "empty", "https://x.com/", "POST"); !blocked {
		t.Errorf("$method=POST 应命中 POST")
	}
}

func TestCosmeticSubdomainMatch(t *testing.T) {
	s := New()
	s.AddLine(`bilibili.com##.banner-card`)
	s.AddLine(`kafan.cn##.comeing_show_box`)
	for _, h := range []string{"www.bilibili.com", "space.bilibili.com", "bbs.kafan.cn"} {
		if _, n := s.CSSFor(h, 64*1024); n == 0 {
			t.Errorf("%s 未命中父域隐藏规则", h)
		}
	}
}

// 隐藏 cm.bilibili.com 链接会触发 B 站的反拦截检测，规则必须被丢弃；
// 同时内置的整卡/整壳规则要在。
func TestDropAntiAdblockSelector(t *testing.T) {
	s := New()
	s.AddLine(`bilibili.com##a[href^="//cm.bilibili.com"]`)
	s.AddLine(`bilibili.com##.normal-ad-banner`)
	css, _ := s.CSSFor("www.bilibili.com", 64*1024)
	if contains(css, `a[href^="//cm.bilibili.com"]{`) {
		t.Errorf("cm 链接规则未剔除: %s", css)
	}
	if !contains(css, "normal-ad-banner") {
		t.Error("普通站点规则被误删")
	}
	if !contains(css, "__scale-wrap") {
		t.Error("内置广告壳规则缺失")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestHongguoSharedCDNBucketRegex(t *testing.T) {
	s := New()
	// 0f0753 是广告专用桶；只按 bucket path 封，不依赖 er/eid/ds 参数顺序。
	// 旧规则要求 eid=45056 且 ds=3，实际流量可能只有 ds=1 甚至没有 eid，
	// 导致正式阻断规则永远不命中。
	s.AddLine(`/^https?:\/\/v[a-z0-9_-]+-reading-video[a-z0-9_.-]*\.qznovelvod\.com\/[^?#]*\/video\/tos\/cn\/tos-cn-v-0f0753\//`)
	s.Finalize()

	ad := "https://v5-daily-cm-reading-video-a.qznovelvod.com/abc/6b244024/video/tos/cn/tos-cn-v-0f0753/oUjAPR?a=8662&er=0&ds=1"
	if blocked, rule := s.MatchEx("v5-daily-cm-reading-video-a.qznovelvod.com", ad, "media", "", "GET"); !blocked {
		t.Fatalf("shared CDN ad bucket not blocked: rule=%s", rule)
	}
	normal := "https://v95-bjb-reading-video.qznovelvod.com/abc/6b24401f/video/tos/cn/tos-cn-v-6fcc8e/ok.mp4?er=0&eid=45056&ds=3"
	if blocked, rule := s.MatchEx("v95-bjb-reading-video.qznovelvod.com", normal, "media", "", "GET"); blocked {
		t.Fatalf("normal bucket wrongly blocked: rule=%s", rule)
	}
}
