package enginepolicy

import (
	"testing"
	"time"
)

// 静态资源与测试域名不能进候选池：拦了只会让页面缺图缺字、视频播不动。
func TestCandidateNoiseFiltered(t *testing.T) {
	cases := []struct {
		host, path string
		want       bool
	}{
		{"static.youku.com", "/user/avatar/1351/27.png", true},
		{"static-d.iqiyi.com", "/pc/fonts/Harmony_Regular.woff2", true},
		{"gw.alicdn.com", "/imgextra/i4/O1CN01l33dqa1iCG1WHHJmU_!!6000000004376-2-tps-66-48.png", true},
		{"vod-bkp1.youku.com", "/67756D6080932713CFC02204E/0500CC00006B097B281FC5A98D4AB59BBF1428-5345-4D98-A73D", true},
		{"probe.local", "/x", true},
		{"test.example.com", "/x", true},
		{"bbs.kafan.cn", "", false},
		{"api.vc.bilibili.com", "/session_svr/v1/session_svr/single_unread", false},
		{"ads.adnet-demo.net", "/promo/vast.xml", false},
	}
	for _, c := range cases {
		got := candidateNoiseReason(c.host, c.path) != ""
		if got != c.want {
			t.Fatalf("candidateNoiseReason(%q,%q)=%v want %v", c.host, c.path, got, c.want)
		}
	}
}

// 无词法证据的整站候选不能被自动晋级：bbs.kafan.cn 就是以“突发下载/播放间隙”
// 这种流量形态进了 confirmed，一旦自动写规则就是整站打不开。
func TestHostWideWithoutEvidenceDoesNotAutoGraduate(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "bbs.kafan.cn", "", "||bbs.kafan.cn^", "confirmed", 86, 0.86, "association:体量差 0.39x")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 86, 0.86, "ad-host")

	s.mu.Lock()
	for _, e := range s.entries {
		e.FirstSeen = time.Now().Add(-72 * time.Hour)
		e.LastSeen = time.Now()
		e.Hits = 15
		e.Allows = 0
		e.DayHits = map[string]uint64{}
		for i := 0; i < 3; i++ {
			e.DayHits[time.Now().AddDate(0, 0, -i).Format("2006-01-02")] = 5
		}
	}
	s.mu.Unlock()

	got := s.AutoGraduate(AutoOptions{Enabled: true, MinScore: 70})
	if len(got) != 1 || got[0] != "host|ads.adnet-demo.net|" {
		t.Fatalf("only the ad-labelled host may auto graduate, got %v", got)
	}
	if e, ok := s.Peek("bbs.kafan.cn"); !ok || e.State == StatePromoted {
		t.Fatalf("host-wide candidate without lexical evidence must stay unpromoted, got %+v", e)
	}
}

// PruneNoise 要清掉静态资源噪声，并把无证据的整站候选判拒绝，同时保留人工决定。
func TestPruneNoise(t *testing.T) {
	s := New("")
	s.Observe("dfi", "url", "static-d.iqiyi.com", "/pc/fonts/Harmony_Regular.woff2", "", "confirmed", 80, 0.8, "")
	s.Observe("dfi", "url", "probe.local", "/x", "", "confirmed", 80, 0.8, "")
	s.Observe("dfi", "host", "bbs.kafan.cn", "", "||bbs.kafan.cn^", "confirmed", 86, 0.86, "association")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 86, 0.86, "ad-host")

	removed, rejected := s.PruneNoise()
	if removed != 0 {
		t.Fatalf("removed=%d want 0: noise is blocked at Observe, PruneNoise only sweeps历史数据", removed)
	}
	if rejected != 1 {
		t.Fatalf("rejected=%d want 1 (host-wide without evidence)", rejected)
	}
	if snap := s.Snapshot(10); snap.Total != 2 {
		t.Fatalf("noise must never enter the pool, Total=%d want 2", snap.Total)
	}
	if e, ok := s.Peek("bbs.kafan.cn"); !ok || e.State != StateRejected {
		t.Fatalf("host-wide candidate should be rejected, got %+v", e)
	}
	if e, ok := s.Peek("ads.adnet-demo.net"); !ok || e.State != StateConfirmed {
		t.Fatalf("ad-labelled host must be untouched, got %+v", e)
	}
}
