package rules

import "testing"

func TestFilterHLS(t *testing.T) {
	in := "#EXTM3U\n#EXTINF:6,\nseg1.ts\n#EXTINF:6,\nhttps://ads.example.com/preroll/seg2.ts\n#EXT-X-ENDLIST\n"
	r, ok := ParseHLSSpec("https://ads.example.com/*")
	if !ok {
		t.Fatal("parse hls")
	}
	out, n, changed := FilterHLS([]byte(in), []HLSRule{r})
	if !changed || n != 1 {
		t.Fatalf("changed=%v n=%d", changed, n)
	}
	got := string(out)
	if got != "#EXTM3U\n#EXTINF:6,\nseg1.ts\n#EXT-X-ENDLIST\n" {
		t.Fatalf("got %q", got)
	}
	if _, _, changed := FilterHLS([]byte("not a manifest"), []HLSRule{r}); changed {
		t.Fatal("non-manifest changed")
	}
}

func TestIsLiveHLS(t *testing.T) {
	if !IsLiveHLS([]byte("#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXTINF:6,\nseg1.ts\n")) {
		t.Fatal("live playlist not detected")
	}
	if !IsLiveHLS([]byte("#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:1\n")) {
		t.Fatal("live sequence not detected")
	}
	if IsLiveHLS([]byte("#EXTM3U\n#EXT-X-ENDLIST\n")) {
		t.Fatal("ENDLIST treated as live")
	}
	if IsLiveHLS([]byte("#EXTM3U\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXTINF:6,\nseg.ts\n")) {
		t.Fatal("VOD type treated as live")
	}
	if IsLiveHLS([]byte("<html></html>")) {
		t.Fatal("non-m3u8 treated as live")
	}
}

func TestFilterHLSVODSkipsLive(t *testing.T) {
	r, ok := ParseHLSSpec("/ads/i")
	if !ok {
		t.Fatal("parse hls")
	}
	live := []byte("#EXTM3U\n#EXTINF:6,\nhttps://cdn.example/ads/seg1.ts\n")
	out, n, changed := FilterHLSVOD(live, []HLSRule{r})
	if changed || n != 0 || string(out) != string(live) {
		t.Fatalf("live changed: changed=%v n=%d out=%q", changed, n, out)
	}

	vod := []byte("#EXTM3U\n#EXTINF:6,\nhttps://cdn.example/ads/seg1.ts\n#EXT-X-ENDLIST\n")
	out, n, changed = FilterHLSVOD(vod, []HLSRule{r})
	if !changed || n != 1 {
		t.Fatalf("vod not changed: changed=%v n=%d", changed, n)
	}
	if string(out) == string(vod) {
		t.Fatal("vod unchanged")
	}
}

func TestHLSRegexWithDomainModifier(t *testing.T) {
	opts := splitOpts(`hls=/https:\/\/prism-ads-cdn\.a2d\.tv\//,domain=mtv.fi|tv4play.se`)
	if len(opts) != 2 {
		t.Fatalf("splitOpts = %#v, want 2 options", opts)
	}
	if opts[0] != `hls=/https:\/\/prism-ads-cdn\.a2d\.tv\//` {
		t.Fatalf("hls option = %q", opts[0])
	}
	if opts[1] != `domain=mtv.fi|tv4play.se` {
		t.Fatalf("domain option = %q", opts[1])
	}

	r, ok := parseNetRule(`||prism.a2d.tv/hls/media/*.m3u8?$hls=/https:\/\/prism-ads-cdn\.a2d\.tv\//,domain=mtv.fi|tv4play.se`)
	if !ok || r == nil || len(r.HLS) != 1 {
		t.Fatalf("parseNetRule failed: ok=%v rule=%+v", ok, r)
	}
	if len(r.DomainsPos) != 2 {
		t.Fatalf("host=%q domains=%v", r.Host, r.DomainsPos)
	}
}

func TestHLSAdRegexExamples(t *testing.T) {
	cases := []struct {
		spec string
		url  string
	}{
		{`/\/ads?\//i`, "https://cdn.example/ads/seg1.ts"},
		{`/\/adserver\//i`, "https://cdn.example/adserver/seg1.ts"},
		{`/\/advert(?:isement|ising)?\//i`, "https://cdn.example/advertisement/seg1.ts"},
		{`/\/pre-?roll\//i`, "https://cdn.example/pre-roll/seg1.ts"},
		{`/\/mid-?roll\//i`, "https://cdn.example/midroll/seg1.ts"},
		{`/\/post-?roll\//i`, "https://cdn.example/post-roll/seg1.ts"},
		{`/\/sponsor(?:ed|ship)?\//i`, "https://cdn.example/sponsored/seg1.ts"},
		{`/[?&](?:ad|adid|adslot|adbreak)=/i`, "https://cdn.example/seg1.ts?adid=123"},
		{`/(?:^|\/)(?:ad|ads|advert)[-_]?\d+\.(?:ts|m4s|mp4)/i`, "https://cdn.example/ads-01.ts"},
		{`/\/commercial\/|\/traffic\//i`, "https://cdn.example/traffic/seg1.ts"},
	}
	for _, c := range cases {
		r, ok := ParseHLSSpec(c.spec)
		if !ok {
			t.Fatalf("parse %s failed", c.spec)
		}
		if !r.matchURL(c.url) {
			t.Fatalf("%s did not match %s", c.spec, c.url)
		}
	}
}
