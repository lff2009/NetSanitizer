package rules

import (
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestHasContainerSkipsBilibiliHydration(t *testing.T) {
	s := New()
	s.AddLine(`bilibili.com##.bili-video-card:has(.bili-video-card__info--ad)`)
	// 判定改成看页面内容里的水合标记，不再看域名：带 __INITIAL_STATE__
	// 的 SSR 页必须原样返回，避免 hydration 错位导致播放器只有声音。
	body := `<html><body><div class="feed">` +
		`<div class="bili-video-card"><a href="//cm.bilibili.com/x"><div class="bili-video-card__info--ad">广告</div></a><div class="bili-video-card__info--title">广告标题</div></div>` +
		`<div class="bili-video-card"><div class="bili-video-card__info--title">正常视频</div></div>` +
		`</div><script>window.__INITIAL_STATE__={"a":1}</script></body></html>`
	out, selN, domN, ok := s.HTMLClean("www.bilibili.com", body, false, true)
	if ok || selN != 0 || domN != 0 || out != body {
		t.Fatalf("hydration guard changed B站 HTML: ok=%v sel=%d dom=%d out=%s", ok, selN, domN, out)
	}
}

// 同一域名下不带水合标记的页面（静态活动页/文章页）应当照常净化，
// 这是“按内容判定”相对旧“按域名整站禁删”的关键区别。
func TestHasContainerAllowsStaticPageSameHost(t *testing.T) {
	s := New()
	s.AddLine(`bilibili.com##.bili-video-card:has(.bili-video-card__info--ad)`)
	body := `<html><body><div class="feed">` +
		`<div class="bili-video-card"><a href="//cm.bilibili.com/x"><div class="bili-video-card__info--ad">广告</div></a><div class="bili-video-card__info--title">广告标题</div></div>` +
		`<div class="bili-video-card"><div class="bili-video-card__info--title">正常视频</div></div>` +
		`</div></body></html>`
	out, _, domN, ok := s.HTMLClean("www.bilibili.com", body, false, true)
	if !ok || domN == 0 || strings.Contains(out, "广告标题") || !strings.Contains(out, "正常视频") {
		t.Fatalf("static page should be cleaned: ok=%v dom=%d out=%s", ok, domN, out)
	}
}

func TestHydrationMarkersByBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"next", `<div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{}</script>`, true},
		{"nuxt", `<div id="__nuxt"></div><script>window.__NUXT__={}</script>`, true},
		{"bili", `<script>window.__INITIAL_STATE__={}</script>`, true},
		{"zhihu", `<script id="js-initialData" type="text/json">{}</script>`, true},
		{"react", `<div id="root" data-reactroot=""></div>`, true},
		{"ng", `<app-root ng-version="17.0.0"></app-root>`, true},
		{"astro", `<div data-hk="0-0"></div>`, true},
		{"plain", `<html><body><div class="ad-slot">x</div></body></html>`, false},
		{"vue-scoped-only", `<div data-v-1a2b3c4d class="ad-slot">x</div>`, false},
	}
	for _, c := range cases {
		if got := hydrationSensitiveBody([]byte(c.body)); got != c.want {
			t.Fatalf("%s: want %v got %v", c.name, c.want, got)
		}
	}
}

func TestHasContainerAttrOperator(t *testing.T) {
	s := New()
	s.AddLine(`example.com##.feed-card:has(a[href*="track_id=pbaes"])`)
	body := `<html><body><div class="feed-card"><a href="/video?track_id=pbaes&x=1">推广</a></div>` +
		`<div class="feed-card"><a href="/video/1">正常</a></div></body></html>`
	out, _, domN, ok := s.HTMLClean("example.com", body, false, true)
	if !ok || domN != 1 || strings.Contains(out, "推广") || !strings.Contains(out, "正常") {
		t.Fatalf("ok=%v dom=%d out=%s", ok, domN, out)
	}
}

func TestIsAdResourceURL(t *testing.T) {
	for _, u := range []string{
		"https://cm.bilibili.com",
		"https://doubleclick.net/pixel.gif",
		"https://cm.bilibili.com/a.jpg",
	} {
		if !IsAdResourceURL(u) {
			t.Fatalf("expected ad url: %s", u)
		}
	}
	if IsAdResourceURL("https://i0.hdslb.com/a.jpg") {
		t.Fatal("normal url classified as ad")
	}
}

func TestPreloadDirect(t *testing.T) {
	doc, err := html.Parse(strings.NewReader(`<html><head><link rel="preconnect" href="https://cm.bilibili.com"></head><body></body></html>`))
	if err != nil {
		t.Fatal(err)
	}
	if n := cleanAdPreloads(doc); n != 1 {
		t.Fatalf("removed=%d", n)
	}
}

func TestFilterAdPreloadLinks(t *testing.T) {
	in := []string{
		`<https://cm.bilibili.com/a.js>; rel=preload; as=script, <https://i0.hdslb.com/a.js>; rel=preload; as=script`,
		`<https://i0.hdslb.com>; rel=preconnect`,
	}
	out := FilterAdPreloadLinks(in)
	joined := strings.Join(out, ", ")
	if strings.Contains(joined, "cm.bilibili.com") {
		t.Fatalf("ad link not removed: %#v", out)
	}
	if !strings.Contains(joined, "i0.hdslb.com/a.js") || !strings.Contains(joined, "rel=preconnect") {
		t.Fatalf("normal link lost: %#v", out)
	}
}

func TestPreloadAndAdAssetsCleanup(t *testing.T) {
	s := New()
	body := `<html><head>` +
		`<link rel="preconnect" href="https://cm.bilibili.com">` +
		`<link rel="preconnect" href="https://i0.hdslb.com">` +
		`<link rel="stylesheet" href="/style.css">` +
		`</head><body>` +
		`<img src="https://doubleclick.net/pixel.gif" width="1" height="1">` +
		`<img src="https://i0.hdslb.com/a.jpg" srcset="https://i0.hdslb.com/a.jpg 1x, https://cm.bilibili.com/a.jpg 2x">` +
		`</body></html>`
	out, _, domN, ok := s.HTMLClean("example.com", body, false, false)
	if !ok || domN < 1 {
		t.Fatalf("ok=%v dom=%d out=%s", ok, domN, out)
	}
	if strings.Contains(out, "cm.bilibili.com") || strings.Contains(out, "doubleclick.net") {
		t.Fatalf("ad resource remains: %s", out)
	}
	if !strings.Contains(out, "i0.hdslb.com/a.jpg") || !strings.Contains(out, "/style.css") {
		t.Fatalf("normal resource removed: %s", out)
	}
}

func TestEmptyAdShellRemoved(t *testing.T) {
	s := New()
	body := `<html><body><div class="ad-slot"></div><div class="ad-slot">有内容</div><p>正文</p></body></html>`
	out, _, domN, ok := s.HTMLClean("example.com", body, false, false)
	if !ok || domN != 1 {
		t.Fatalf("ok=%v dom=%d out=%s", ok, domN, out)
	}
	if strings.Contains(out, `<div class="ad-slot"></div>`) || !strings.Contains(out, "有内容") || !strings.Contains(out, "正文") {
		t.Fatalf("shell cleanup wrong: %s", out)
	}
}
