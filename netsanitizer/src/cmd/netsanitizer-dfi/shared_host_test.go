package main

import "testing"

// 红果正片和广告素材共用一个 host，DFI 按 host 下发等于连正片一起封。
// 这里锁住“共用 CDN host 不参与 DFI 下发”的判定口径。
func TestIsSharedVideoCDNHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"v5-ex-reading-video-a.qznovelvod.com", true},
		{"v5-gzb2-reading-video.qznovelvod.com", true},
		{"v96-reading-videocdn.qznovelvod.com", true},
		{"v5-daily-cm-reading-video-a.qznovelvod.com", true},
		{"v5-reading-ad.qznovelvod.com", false},
		{"p3-ad-sign.byteimg.com", false},
		{"s1.hdslb.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isSharedVideoCDNHost(c.host); got != c.want {
			t.Errorf("isSharedVideoCDNHost(%q)=%v want %v", c.host, got, c.want)
		}
	}
}
