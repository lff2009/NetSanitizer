package dfi

import (
	"testing"
	"time"
)

func TestAssociatorChoosesTemporallyMatchingContentSession(t *testing.T) {
	now := time.Now()
	a := NewAssociator(60*time.Second, 100)
	// 体量最大的流属于已经结束的另一个播放会话，不能仅按体量绑定。
	unrelated := assocRecord("192.168.10.20", "203.0.113.9", "old>s/443",
		4*1024*1024, 4200*1024, 2800, 3000, 20000,
		now.Add(-50*time.Second), now.Add(-30*time.Second), 100)
	content := assocRecord("192.168.10.20", "203.0.113.9", "current>s/443",
		1024*1024, 1100*1024, 800, 860, 20000,
		now.Add(-20*time.Second), now, 120)
	cand := assocRecord("192.168.10.20", "203.0.113.9", "ad>s/443",
		64*1024, 70*1024, 60, 66, 800,
		now.Add(-time.Second), now, 200)
	a.Observe(unrelated, "old-video.example", false, now)
	a.Observe(content, "current-video.example", false, now)
	a.Observe(cand, "ads.example", false, now)

	got := a.Snapshot(now)
	if len(got) != 1 {
		t.Fatalf("associations=%d want 1: %+v", len(got), got)
	}
	if got[0].ContentID != content.ID || got[0].CandidateID != cand.ID {
		t.Fatalf("wrong session pairing: %+v", got[0])
	}
	if got[0].FirstSeen.After(content.FirstSeen) || got[0].LastSeen.Before(cand.LastSeen) {
		t.Fatalf("session span does not cover selected pair: %+v", got[0])
	}
}

func TestAssocMembersAlwaysIncludesDecisionPair(t *testing.T) {
	now := time.Now()
	list := make([]*assocFlow, 0, 12)
	for i := 0; i < 10; i++ {
		r := assocRecord("client", "server", string(rune('a'+i)), uint64(10-i)*1024*1024, uint64(11-i)*1024*1024,
			800, 900, 10000, now.Add(-20*time.Second), now, 100)
		list = append(list, &assocFlow{rec: r})
	}
	content := list[0]
	cand := assocRecord("client", "server", "tiny-ad", 64*1024, 70*1024, 60, 66, 800,
		now.Add(-time.Second), now, 100)
	cf := &assocFlow{rec: cand}
	list = append(list, cf)
	members := assocMembers(list, content, cf)
	roles := map[string]string{}
	for _, m := range members {
		roles[m.ID] = m.Role
	}
	if roles[content.rec.ID] != "content" || roles[cand.ID] != "candidate" {
		t.Fatalf("decision pair missing from members: %+v", roles)
	}
}
