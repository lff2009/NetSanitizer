package semantic

import (
	"strings"
	"testing"
)

func TestRewriteDropsBiliURLAndBusinessAd(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"data":{"item":[` +
		`{"id":1,"goto":"av","uri":"https://cm.bilibili.com/x?track_id=pbaes","title":"链接广告"},` +
		`{"id":2,"goto":"av","business_info":{"contract_id":"c9","res_id":9},"title":"商业推广"},` +
		`{"id":3,"goto":"av","is_stock":1,"business_info":{"contract_id":"stock"},"title":"股票卡"},` +
		`{"id":4,"goto":"av","uri":"https://www.bilibili.com/video/BV1","title":"正常"}]}}`)
	out, dropped, changed := e.RewriteJSON("api.bilibili.com", in)
	if !changed || dropped != 2 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	if strings.Contains(string(out), "链接广告") || strings.Contains(string(out), "商业推广") {
		t.Fatalf("ad item remains: %s", out)
	}
	if !strings.Contains(string(out), "股票卡") || !strings.Contains(string(out), "正常") {
		t.Fatalf("normal item lost: %s", out)
	}
}

func TestRewriteDropsBiliStoryAd(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"data":{"item":[` +
		`{"id":10,"card_type":"story","track_id":"pbaes.abc","title":"故事广告"},` +
		`{"id":11,"card_type":"story","ad_tag_style":{"type":4},"title":"标签广告"},` +
		`{"id":12,"card_type":"story","feedback_panel":{"panel_type_text":"广告"},"title":"反馈广告"},` +
		`{"id":13,"card_type":"story","title":"普通故事"}]}}`)
	out, dropped, changed := e.RewriteJSON("api.bilibili.com", in)
	if !changed || dropped != 3 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	for _, bad := range []string{"故事广告", "标签广告", "反馈广告"} {
		if strings.Contains(string(out), bad) {
			t.Fatalf("%s remains: %s", bad, out)
		}
	}
	if !strings.Contains(string(out), "普通故事") {
		t.Fatalf("normal story lost: %s", out)
	}
}

func TestRewriteDropsBiliBannerAd(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"data":{"item":[{"card_type":"banner_v8","banner_item":[` +
		`{"type":"dynamic","title":"动态横幅"},` +
		`{"type":"ad","ad_banner":{"is_ad":true,"title":"广告横幅"}}]}]}}`)
	out, dropped, changed := e.RewriteJSON("api.bilibili.com", in)
	if !changed || dropped != 1 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	if strings.Contains(string(out), "广告横幅") || !strings.Contains(string(out), "动态横幅") {
		t.Fatalf("banner prune wrong: %s", out)
	}
}

func TestRewriteDropsAdMapUnderContainer(t *testing.T) {
	e := New([]string{"example.com"})
	in := []byte(`{"code":0,"data":{"banner":{"ad_id":9,"ad_info":{"id":9},"img":"ad.jpg"},"normal":{"title":"正常"}}}`)
	out, dropped, changed := e.RewriteJSON("www.example.com", in)
	if !changed || dropped != 1 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	if strings.Contains(string(out), "banner") || strings.Contains(string(out), "ad_id") {
		t.Fatalf("ad map not removed: %s", out)
	}
	if !strings.Contains(string(out), `"normal"`) {
		t.Fatalf("normal map lost: %s", out)
	}
}

func TestRewriteKeepsAdTypeOnlyMap(t *testing.T) {
	e := New([]string{"example.com"})
	in := []byte(`{"data":{"player":{"ad_type":"pre","title":"播放器配置"}}}`)
	out, _, _ := e.RewriteJSON("www.example.com", in)
	if !strings.Contains(string(out), `"player"`) || !strings.Contains(string(out), `"title"`) {
		t.Fatalf("weak ad_type must not delete whole map: %s", out)
	}
}

func TestRewriteDropsAdCards(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"code":0,"data":{"item":[` +
		`{"id":117691968914812,"goto":"av","title":"正常视频"},` +
		`{"id":9,"goto":"ad","business_info":{"contract_id":"c1","res_id":5},"title":"广告"},` +
		`{"id":10,"goto":"av","is_ad":true,"title":"原生广告"},` +
		`{"id":11,"goto":"av","ad_info":{"type":1},"title":"带广告字段"}]}}`)
	out, dropped, changed := e.RewriteJSON("api.bilibili.com", in)
	if !changed || dropped != 3 {
		t.Fatalf("dropped=%d changed=%v", dropped, changed)
	}
	if !strings.Contains(string(out), `"id":117691968914812`) {
		t.Errorf("大整数 id 被改写: %s", out)
	}
	if strings.Contains(string(out), `"goto":"ad"`) {
		t.Errorf("广告项未删除: %s", out)
	}
}

func TestRewriteSkipsOtherHosts(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"item":[{"goto":"ad","business_info":{"a":1}}]}`)
	if _, dropped, changed := e.RewriteJSON("example.com", in); changed || dropped != 0 {
		t.Error("非白名单站点不应改写")
	}
}

func TestEnabledSuffix(t *testing.T) {
	e := New([]string{"bilibili.com"})
	for _, h := range []string{"api.bilibili.com", "www.bilibili.com", "bilibili.com"} {
		if !e.Enabled(h) {
			t.Errorf("%s 应启用", h)
		}
	}
	if e.Enabled("notbilibili.com") {
		t.Error("后缀匹配误判")
	}
}

// 白名单写 "*" 表示所有站点，避免用户填 "*" 后引擎静默失效。
func TestWildcardEnablesAll(t *testing.T) {
	e := New([]string{"*"})
	for _, h := range []string{"api.bilibili.com", "example.com"} {
		if !e.Enabled(h) {
			t.Errorf("%s 应启用", h)
		}
	}
}

func TestExcludeSitesWinOverWildcard(t *testing.T) {
	e := New([]string{"*"})
	e.SetExcludes([]string{"bank.example.com", "pay.example.com"})
	for _, h := range []string{"api.bank.example.com", "pay.example.com"} {
		if e.Enabled(h) {
			t.Errorf("%s 应被排除", h)
		}
	}
	if !e.Enabled("api.bilibili.com") {
		t.Error("未排除站点应继续启用")
	}
}

func TestMaxBodyBytes(t *testing.T) {
	e := New([]string{"*"})
	e.SetMaxBodyBytes(64 * 1024)
	if got := e.MaxBodyBytes(); got != 64*1024 {
		t.Fatalf("maxBody=%d", got)
	}
	in := []byte(`{"items":[{"is_ad":true}]}`)
	if _, dropped, changed := e.RewriteJSON("example.com", in); !changed || dropped != 1 {
		t.Fatalf("小响应应处理: dropped=%d changed=%v", dropped, changed)
	}
	big := []byte(`{"x":"` + strings.Repeat("a", 70*1024) + `","items":[{"is_ad":true}]}`)
	if _, dropped, changed := e.RewriteJSON("example.com", big); changed || dropped != 0 {
		t.Fatalf("超过上限的响应不应处理: dropped=%d", dropped)
	}
}

// 股票卡片（is_stock）也带 business_info，不能被当成广告删掉。
func TestKeepsStockCard(t *testing.T) {
	e := New([]string{"bilibili.com"})
	in := []byte(`{"item":[{"id":1,"goto":"stock","is_stock":true,` +
		`"business_info":{"src_id":3,"res_id":9},"title":"行情卡"}]}`)
	out, dropped, changed := e.RewriteJSON("api.bilibili.com", in)
	if changed || dropped != 0 {
		t.Fatalf("行情卡被误删: %s", out)
	}
	if !strings.Contains(string(out), "行情卡") {
		t.Error("输出丢失内容")
	}
}

func TestNumericAdFlag(t *testing.T) {
	e := New([]string{"*"})
	in := []byte(`{"items":[{"id":1,"is_ad":1,"text":"广告"},{"id":2,"is_ad":0,"text":"正常"}]}`)
	out, dropped, changed := e.RewriteJSON("api.weibo.com", in)
	if !changed || dropped != 1 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	if strings.Contains(string(out), `"is_ad":1`) || !strings.Contains(string(out), `"id":2`) {
		t.Fatalf("out=%s", out)
	}
}

func TestYouTubeAdKeys(t *testing.T) {
	e := New([]string{"*"})
	in := []byte(`{"adPlacements":[{"ad":"x"}],"playerAds":[{"a":1}],"videoDetails":{"title":"ok"}}`)
	out, dropped, changed := e.RewriteJSON("www.youtube.com", in)
	if !changed || dropped != 2 {
		t.Fatalf("dropped=%d changed=%v out=%s", dropped, changed, out)
	}
	if strings.Contains(string(out), "adPlacements") || !strings.Contains(string(out), "videoDetails") {
		t.Fatalf("out=%s", out)
	}
}

func TestPrefilterSkipsCleanJSON(t *testing.T) {
	e := New([]string{"*"})
	in := []byte(`{"code":0,"data":{"list":[{"id":1,"title":"普通内容"}]}}`)
	if _, dropped, changed := e.RewriteJSON("example.com", in); changed || dropped != 0 {
		t.Fatalf("clean json changed: %s", in)
	}
}
