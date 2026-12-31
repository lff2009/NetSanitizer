package rules

import "testing"

// CDN 路径复用：host 被换成泛解析 CDN 或裸 IP，原域名塞进路径。
// 按 host 锚定的规则在这里完全失效，必须靠路径正则兜底。
func TestPathReuseRule(t *testing.T) {
	s := New()
	s.AddLine(`/\/[a-z0-9-]*-ad-sign\.byteimg\.com\//`)
	s.AddLine(`/\/[a-z0-9-]*reading-ad[a-z0-9-]*\.qznovelvod\.com\//`)
	s.Finalize()

	cases := []struct {
		host string
		url  string
		want bool
	}{
		{
			"1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com",
			"https://1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com/p3-ad-sign.byteimg.com/obj/ad/cover.jpg",
			true,
		},
		{
			"39.181.162.225",
			"http://39.181.162.225:6214/v5-se-sjy-daily-reading-ad.qznovelvod.com/abc/video/tos/cn/1.mp4",
			true,
		},
		{
			// 正片 CDN 复用：路径里是 reading-video，不是 ad，必须放行。
			"1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com",
			"https://1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com/v5-ex-reading-video-a.qznovelvod.com/abc/video/tos/cn/2.mp4",
			false,
		},
		{
			"39.181.162.225",
			"http://39.181.162.225:6214/v5-dyseries.douyinvod.com/abc/video/tos/cn/3.mp4",
			false,
		},
	}
	for _, c := range cases {
		res := s.MatchRequest(c.host, c.url, "", "", "GET")
		if res.Block != c.want {
			t.Errorf("Match(%s) block=%v want %v", c.url, res.Block, c.want)
		}
	}
}
