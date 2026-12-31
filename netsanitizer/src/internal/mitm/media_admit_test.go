package mitm

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/config"
)

// 这些 host 来自红果真实日志：videocdn 与 video-a 都必须进入媒体预检，
// 否则前置预检永远拿不到视频流证据。
func TestSmartMediaAdmitRealRedFruitHosts(t *testing.T) {
	s := &Server{cfg: &config.Runtime{
		MediaPreflight: true,
		MediaAdmitHosts: "v*-reading-video*.qznovelvod.com," +
			"v*-reading-videocdn*.qznovelvod.com," +
			"v*-reading-ad.qznovelvod.com",
	}}
	for _, host := range []string{
		"v18-reading-videocdn302.qznovelvod.com",
		"v87-reading-videocdnon.qznovelvod.com",
		"v9-reading-videocdnon.qznovelvod.com",
		"v95-se-zjwztc-reading-videocdn.qznovelvod.com",
		"v5-ex-reading-video-a.qznovelvod.com",
		"v95-se-zjwztc-reading-video-a.qznovelvod.com",
		"v95-bjb-reading-video.qznovelvod.com",
		"v5-daily-cm-reading-video-a.qznovelvod.com",
		"v5-se-sjy-daily-reading-ad.qznovelvod.com",
	} {
		if !s.SmartMediaAdmit(host) {
			t.Errorf("expected media admit for %s", host)
		}
	}
	for _, host := range []string{
		"www.bilibili.com",
		"api.bilibili.com",
		"v18-reading-videocdn302.qznovelvod.com.evil.example",
	} {
		if s.SmartMediaAdmit(host) {
			t.Errorf("unexpected media admit for %s", host)
		}
	}
}

// 红果真实流量是“准入 host + 无扩展名路径 + octet-stream”，旧判定会直接
// 跳过预检。这里锁住新口径，避免以后又把预检悄悄关死。
func TestMediaPreflightCandidateAdmittedCDN(t *testing.T) {
	s := &Server{cfg: &config.Runtime{
		MediaPreflight: true,
		MediaAdmitHosts: "v*-reading-video*.qznovelvod.com," +
			"v*-reading-videocdn*.qznovelvod.com",
	}}
	cases := []struct {
		ct, url, host string
		want          bool
	}{
		{"application/octet-stream", "https://v5-reading-video-a.qznovelvod.com/abc/def/video/tos/cn/tos-cn-v-6fcc8e/xx/?a=1", "v5-reading-video-a.qznovelvod.com", true},
		{"", "https://v96-reading-videocdn.qznovelvod.com/abc/video/tos/cn/x", "v96-reading-videocdn.qznovelvod.com", true},
		{"video/mp4", "https://cdn.example.com/a/b", "cdn.example.com", true},
		{"application/json", "https://v5-reading-video-a.qznovelvod.com/api/list", "v5-reading-video-a.qznovelvod.com", false},
		{"application/octet-stream", "https://cdn.example.com/a/b", "cdn.example.com", false},
	}
	for _, c := range cases {
		if got := s.mediaPreflightCandidate(c.ct, c.url, c.host); got != c.want {
			t.Errorf("candidate(%q,%q)=%v want %v", c.ct, c.url, got, c.want)
		}
	}
}
