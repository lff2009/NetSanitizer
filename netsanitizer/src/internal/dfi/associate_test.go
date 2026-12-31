package dfi

import (
	"testing"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

func assocRecord(client, server, id string, down, bytes uint64, downPkts, pkts uint64, durMS int64, first, last time.Time, gapMS int64) flow.Record {
	return flow.Record{
		ID:          id,
		State:       "active",
		Client:      client,
		Server:      server,
		ServerPort:  443,
		Proto:       "tcp",
		FirstSeen:   first,
		LastSeen:    last,
		DurationMS:  durMS,
		Packets:     pkts,
		Bytes:       bytes,
		DownPackets: downPkts,
		DownBytes:   down,
		MaxGapMS:    gapMS,
		IATBins:     [8]uint64{0, 0, 0, 0, 0, 3, 1, 0},
	}
}

func TestAssociatorFindsVideoAdCandidate(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	content := assocRecord("192.168.10.20", "203.0.113.9", "c>s/443",
		1024*1024, 1100*1024, 800, 860, 20000, now.Add(-20*time.Second), now, 120)
	cand := assocRecord("192.168.10.20", "203.0.113.9", "a>s/443",
		64*1024, 70*1024, 60, 66, 800, now.Add(-1*time.Second), now, 1200)
	a.Observe(content, "video.example", false, now)
	a.Observe(cand, "ads.example", false, now)

	got := a.Snapshot(now)
	if len(got) != 1 {
		t.Fatalf("got %d associations, want 1: %+v", len(got), got)
	}
	if got[0].CandidateID != cand.ID {
		t.Fatalf("candidate=%q, want %q", got[0].CandidateID, cand.ID)
	}
	if got[0].Score < 55 {
		t.Fatalf("score=%d, want >=55", got[0].Score)
	}
	if got[0].CandidateHost != "ads.example" {
		t.Fatalf("candidate host=%q", got[0].CandidateHost)
	}
}

func TestAssociatorSkipsSimilarVolumeAndBlockedCandidate(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	content := assocRecord("192.168.10.20", "203.0.113.9", "c>s/443",
		1000*1024, 1060*1024, 800, 860, 20000, now.Add(-20*time.Second), now, 120)
	near := assocRecord("192.168.10.20", "203.0.113.9", "n>s/443",
		900*1024, 950*1024, 700, 760, 10000, now.Add(-10*time.Second), now, 300)
	a.Observe(content, "video.example", false, now)
	a.Observe(near, "", false, now)
	if got := a.Snapshot(now); len(got) != 0 {
		t.Fatalf("near-volume flow should not be associated: %+v", got)
	}

	blocked := assocRecord("192.168.10.20", "203.0.113.9", "b>s/443",
		64*1024, 70*1024, 60, 66, 800, now.Add(-1*time.Second), now, 1200)
	a.Observe(blocked, "known.example", true, now)
	if got := a.Snapshot(now); len(got) != 0 {
		t.Fatalf("blocked candidate should be skipped: %+v", got)
	}
}

func TestAssociatorSkipsFirstPartyCandidate(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	content := assocRecord("192.168.10.20", "203.0.113.9", "c>s/443",
		1024*1024, 1100*1024, 800, 860, 20000, now.Add(-20*time.Second), now, 120)
	cand := assocRecord("192.168.10.20", "203.0.113.9", "a>s/443",
		64*1024, 70*1024, 60, 66, 800, now.Add(-1*time.Second), now, 1200)
	// 同站子资源（子域不同但注册域相同）不能被当成前贴片候选。
	a.Observe(content, "bbs.kafan.cn", false, now)
	a.Observe(cand, "static.kafan.cn", false, now)
	if got := a.Snapshot(now); len(got) != 0 {
		t.Fatalf("first-party subresource should be skipped: %+v", got)
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"bbs.kafan.cn":        "kafan.cn",
		"static.kafan.cn":     "kafan.cn",
		"a.b.example.com.cn":  "example.com.cn",
		"x.doubleclick.net":   "doubleclick.net",
		"example.com":         "example.com",
		"localhost":           "localhost",
		"ads.example.co.uk":   "example.co.uk",
	}
	for in, want := range cases {
		if got := registrableDomain(in); got != want {
			t.Fatalf("registrableDomain(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestAssociatorRejectsBurstPageAsContent(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	// 页面加载：体量够但只持续 800ms，不应被当成"视频内容"。
	page := assocRecord("192.168.10.20", "203.0.113.9", "p>s/443",
		228*1024, 240*1024, 300, 330, 800, now.Add(-2*time.Second), now, 60)
	cand := assocRecord("192.168.10.20", "198.51.100.7", "a>s/443",
		16*1024, 18*1024, 30, 34, 500, now.Add(-1*time.Second), now, 300)
	a.Observe(page, "html.example", false, now)
	a.Observe(cand, "api.wetab.link", false, now)
	if got := a.Snapshot(now); len(got) != 0 {
		t.Fatalf("short page load should not be treated as video content: %+v", got)
	}
}

func TestAssociatorAssociatesCrossIPGroup(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	content := assocRecord("192.168.10.20", "203.0.113.9", "c>s/443",
		1024*1024, 1100*1024, 800, 860, 20000, now.Add(-20*time.Second), now, 120)
	cand := assocRecord("192.168.10.20", "198.51.100.7", "a>s/443",
		64*1024, 70*1024, 60, 66, 800, now.Add(-1*time.Second), now, 1200)
	a.Observe(content, "video.example", false, now)
	a.Observe(cand, "", false, now)
	got := a.Snapshot(now)
	if len(got) != 1 {
		t.Fatalf("cross-IP video ad should be associated: %+v", got)
	}
	if got[0].Scope != "cross-ip" || got[0].ContentServer != content.Server {
		t.Fatalf("scope=%q content server=%q, want cross-ip/%s", got[0].Scope, got[0].ContentServer, content.Server)
	}
}
