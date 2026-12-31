package media

import (
	"path/filepath"
	"testing"
	"time"
)

func TestPathScope(t *testing.T) {
	cases := map[string]string{
		"https://cdn.example.com/v5/ex/video-a/1.mp4?sig=1": "/v5/ex/video-a",
		"/a/b/c/d.mp4":    "/a/b/c",
		"/a/b.mp4":        "/a",
		"/single.mp4":     "/",
		"/ad/break1.m3u8": "/ad",
		"/video/tos/x/":   "/video/tos/x",
		"https://x.y/":    "/",
		"":                "",
	}
	for in, want := range cases {
		if got := PathScope(in); got != want {
			t.Fatalf("PathScope(%q)=%q want %q", in, got, want)
		}
	}
}

func TestStoreScopeIsolation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "verdicts.jsonl")
	now := time.Now()
	// 同一 host 下两段不同路径：广告在 /ad/ 下，正片在 /video/ 下。
	ad := Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/ad/2024/x.mp4", Verdict: "ad", Score: 90, CapturedAt: now}
	vid := Evidence{Host: "cdn.example.com", URL: "https://cdn.example.com/video/2024/y.mp4", Verdict: "clean", Score: 5, CapturedAt: now}
	for _, e := range []Evidence{ad, vid} {
		if err := WriteAppend(p, e); err != nil {
			t.Fatal(err)
		}
	}
	s := NewStore(p, DefaultEvidenceTTL)
	if err := s.Load(now); err != nil {
		t.Fatal(err)
	}

	// 带路径：广告前缀命中 ad，正片前缀不命中 ad。
	if ev, ok := s.Lookup("cdn.example.com", "", "/ad/2024/x.mp4"); !ok || ev.Verdict != "ad" {
		t.Fatalf("ad scope lookup=%+v ok=%v", ev, ok)
	}
	if ev, ok := s.Lookup("cdn.example.com", "", "/video/2024/y.mp4"); !ok || ev.Verdict != "clean" {
		t.Fatalf("video scope lookup=%+v ok=%v", ev, ok)
	}
	// 同 host 但未知前缀且带 path 时，不能退化到整 host 广告结论。
	if ev, ok := s.Lookup("cdn.example.com", "", "/other/2024/z.mp4"); ok {
		t.Fatalf("unknown scope must not inherit host-wide ad: %+v", ev)
	}
	// 不带 path 的旧调用仍按整 host 取最近一条。
	if _, ok := s.Lookup("cdn.example.com", "", ""); !ok {
		t.Fatalf("host-wide lookup should still work without path")
	}
}

func TestStoreDefaultTTL(t *testing.T) {
	s := NewStore("", 0)
	if s.maxAge != 30*time.Minute {
		t.Fatalf("default ttl=%v", s.maxAge)
	}
}
