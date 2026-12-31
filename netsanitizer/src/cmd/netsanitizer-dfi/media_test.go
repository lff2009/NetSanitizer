package main

import "testing"

func TestMediaVideoDefinitive(t *testing.T) {
	cases := []struct {
		name          string
		prob, thr     float64
		verdict, kind string
		score         int
		fp            string
		wantAllow     bool
		wantManifest  bool
	}{
		{"model passes", 0.9, 0.85, "pass", "", 0, "", true, false},
		{"fingerprint ad", 0.1, 0.85, "ad", "frame", 70, "abc", true, false},
		{"hls manifest ad", 0.1, 0.85, "ad", "hls", 95, "", true, true},
		{"dash manifest ad", 0.1, 0.85, "ad", "dash", 100, "", true, true},
		{"low-score manifest", 0.1, 0.85, "ad", "hls", 60, "", false, false},
		{"suspect manifest", 0.1, 0.85, "suspect", "hls", 95, "", false, false},
		{"frame header without fp", 0.1, 0.85, "ad", "mp4-header", 90, "", false, false},
		{"pass verdict", 0.1, 0.85, "pass", "hls", 95, "", false, false},
	}
	for _, c := range cases {
		allow, manifest := mediaVideoDefinitive(c.prob, c.thr, c.verdict, c.kind, c.score, c.fp)
		if allow != c.wantAllow || manifest != c.wantManifest {
			t.Fatalf("%s: allow=%v manifest=%v want %v/%v", c.name, allow, manifest, c.wantAllow, c.wantManifest)
		}
	}
}
