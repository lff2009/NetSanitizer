package mitm

import "testing"

func TestPreflightVideoTypeByPathAndMIME(t *testing.T) {
	cases := []struct {
		ct, raw string
		want    bool
	}{
		{"video/x-flv", "https://a.example/v.flv", true},
		{"application/octet-stream", "https://a.example/video/abc.mp4?x=1", true},
		{"application/octet-stream", "https://a.example/video/abc.m4s", true},
		{"", "https://a.example/live/stream.flv", true},
		{"application/octet-stream", "https://a.example/api/track", false},
		{"text/html", "https://a.example/index.html", false},
	}
	for _, c := range cases {
		if got := isPreflightVideoType(c.ct, c.raw); got != c.want {
			t.Fatalf("isPreflightVideoType(%q,%q)=%v want %v", c.ct, c.raw, got, c.want)
		}
	}
}

func TestPreflightMP4Like(t *testing.T) {
	if !isMP4Like("application/octet-stream", "https://a.example/x.m4s") {
		t.Fatalf("m4s should be mp4-like")
	}
	if isMP4Like("video/x-flv", "https://a.example/x.flv") {
		t.Fatalf("flv must not be mp4-like")
	}
}

func TestContentRangeStart(t *testing.T) {
	cases := []struct {
		value string
		start int64
		total int64
		ok    bool
	}{
		{"bytes 0-65535/123456", 0, 123456, true},
		{"bytes 32768-65535/123456", 32768, 123456, true},
		{"bytes 0-1023/*", 0, 0, true},
		{"bytes 0-1023", 0, 0, true},
		{"items 0-1023/2048", 0, 0, false},
		{"", 0, 0, false},
	}
	for _, c := range cases {
		start, total, ok := contentRangeStart(c.value)
		if start != c.start || total != c.total || ok != c.ok {
			t.Fatalf("contentRangeStart(%q)=(%d,%d,%v) want (%d,%d,%v)",
				c.value, start, total, ok, c.start, c.total, c.ok)
		}
	}
}
