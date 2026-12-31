package mitm

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

func TestVideoPathHint(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://cdn.example.com/video/tos/cn/tos-cn-ve-15/abc/", true},
		{"https://cdn.example.com/obj/playurl?video_id=1234", true},
		{"https://cdn.example.com/stream/abc", true},
		{"https://cdn.example.com/api/v1/report", false},
		{"https://cdn.example.com/static/app.js", false},
		{"https://cdn.example.com/obj/1234.mp4", true},
		{"https://cdn.example.com/obj/abc?mime_type=video/mp4&x=1", true},
		{"https://cdn.example.com/user/avatar/download", false},
	}
	for _, c := range cases {
		if got := videoPathHint(c.url); got != c.want {
			t.Fatalf("videoPathHint(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

func TestMediaPreflightCandidate(t *testing.T) {
	s := &Server{cfg: &config.Runtime{MediaPreflight: true, MediaAdmitHosts: "*.admit.example.com"}}
	cases := []struct {
		ct, url, host string
		want          bool
	}{
		{"video/mp4", "https://cdn.example.com/x/1", "cdn.example.com", true},
		{"application/octet-stream", "https://cdn.example.com/video/tos/abc", "cdn.example.com", true},
		{"application/octet-stream", "https://cdn.example.com/api/report", "cdn.example.com", false},
		{"application/json", "https://cdn.example.com/video/tos/abc", "cdn.example.com", false},
		{"text/html", "https://cdn.example.com/video/index", "cdn.example.com", false},
		{"", "https://cdn.example.com/obj/playurl?video_id=88", "cdn.example.com", true},
		{"application/octet-stream", "https://cdn.admit.example.com/obj/1", "cdn.admit.example.com", true},
		{"text/html", "https://cdn.admit.example.com/page", "cdn.admit.example.com", false},
	}
	for _, c := range cases {
		if got := s.mediaPreflightCandidate(c.ct, c.url, c.host); got != c.want {
			t.Fatalf("mediaPreflightCandidate(%q,%q) = %v, want %v", c.ct, c.url, got, c.want)
		}
	}
}
