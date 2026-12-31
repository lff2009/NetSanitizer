package dnsblock

import (
	"os"
	"testing"
)

// 仓库内的 ad-hold 清单自检：改动 dist/ad-hold/ 后跑一次，
// 确保 ABP 风格行能被解析，且不会把无关域名卷进来。
func TestAdHoldDirFile(t *testing.T) {
	const dir = `J:\ad\netsanitizer\dist\ad-hold`
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("ad-hold dir not present: %v", err)
	}
	m := NewManager(dir)
	if m.Count() == 0 {
		t.Fatal("ad-hold dir parsed to zero domains")
	}
	for _, host := range []string{
		"api5-normal-lq.fqnovel.com",
		"p3-sign.douyinpic.com",
		"reading-lq.snssdk.com",
		"ads3-normal-lq.zijieapi.com",
		"v5-ex-reading-video-a.qznovelvod.com",
	} {
		if _, ok := m.Match(host); !ok {
			t.Errorf("ad-hold should cover %q", host)
		}
	}
	for _, host := range []string{"www.baidu.com", "login.zcygov.cn", "bilibili.com"} {
		if _, ok := m.Match(host); ok {
			t.Errorf("ad-hold must not cover %q", host)
		}
	}
}
