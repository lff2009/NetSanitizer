package rules

import (
	"os"
	"testing"
)

// 仓库内规则文件的自检：改动 dist/rules/99-hongguo.txt 后跑一次，
// 确保通配 $sni 与路径复用正则确实按预期命中，且不误伤正片。
// 文件不存在时跳过（CI/其它环境只跑代码内规则）。
func TestHongguoRuleFile(t *testing.T) {
	const path = `J:\ad\netsanitizer\dist\rules\99-hongguo.txt`
	if _, err := os.Stat(path); err != nil {
		t.Skipf("rule file not present: %v", err)
	}
	s := New()
	if err := s.LoadFile(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	s.Finalize()

	sniCases := map[string]bool{
		"p3-ad-sign.byteimg.com":                    true,
		"p12-ad-sign.byteimg.com":                   true,
		"p26-orange-sign.byteimg.com":               true,
		"ads3-normal-lq.zijieapi.com":               true,
		"ads7-normal-hl.zijieapi.com":               true,
		"v5-se-sjy-daily-reading-ad.qznovelvod.com": true,
		"v99-new-reading-ad.qznovelvod.com":         true,
		"mon3-misc-lq.fqnovel.com":                  true,
		// 主 API / 正片 / 图片：不能被握手前阻断，否则 App 直接不可用。
		"api5-normal-lq.fqnovel.com":           false,
		"v5-ex-reading-video-a.qznovelvod.com": false,
		"p3-sign.douyinpic.com":                false,
	}
	for host, want := range sniCases {
		if _, got := s.SNIMatch(host); got != want {
			t.Errorf("SNIMatch(%q) = %v, want %v", host, got, want)
		}
	}

	urlCases := []struct {
		host, url string
		want      bool
	}{
		{
			"1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com",
			"https://1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com/p3-ad-sign.byteimg.com/obj/ad/x.jpg",
			true,
		},
		{
			"39.181.162.225",
			"http://39.181.162.225:6214/v5-se-sjy-daily-reading-ad.qznovelvod.com/abc/video/tos/cn/1.mp4",
			true,
		},
		{
			"1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com",
			"https://1aaaedc3949ba59aboyd6krynbjy56iyy22s6k2j3l4.bdcgslb.com/v5-ex-reading-video-a.qznovelvod.com/abc/video/tos/cn/2.mp4",
			false,
		},
	}
	for _, c := range urlCases {
		if res := s.MatchRequest(c.host, c.url, "", "", "GET"); res.Block != c.want {
			t.Errorf("Match(%s) block=%v want %v", c.url, res.Block, c.want)
		}
	}
}
