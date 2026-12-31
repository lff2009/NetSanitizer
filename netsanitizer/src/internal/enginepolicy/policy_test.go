package enginepolicy

import (
	"os"
	"testing"
	"time"
)

func TestObserveAutoConfirmAndPromote(t *testing.T) {
	s := New(t.TempDir() + "/candidates.json")
	for i := 0; i < 3; i++ {
		s.Observe("dfi", "url", "Ads.Adnet-demo.net.", "/promo/vast.xml", "||ads.adnet-demo.net^/promo/", "verified", 70, 0.8, "media")
	}
	snap := s.Snapshot(10)
	if snap.Total != 1 || snap.Confirmed != 1 || snap.Ready != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if !s.Promote(snap.Entries[0].Key) {
		t.Fatal("promote failed")
	}
	if got := s.Snapshot(10); got.Promoted != 1 || got.Ready != 1 {
		t.Fatalf("promote not reflected: %+v", got)
	}
}

func TestRejectStaysRejected(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "a.adnet-demo.net", "", "", "confirmed", 90, 0.9, "")
	key := s.Snapshot(10).Entries[0].Key
	if !s.Reject(key) {
		t.Fatal("reject failed")
	}
	s.Observe("dfi", "host", "a.adnet-demo.net", "", "", "confirmed", 90, 0.9, "")
	if got := s.Snapshot(10); got.Rejected != 1 || got.Entries[0].Ready {
		t.Fatalf("rejected candidate came back: %+v", got)
	}
}

func TestIngestDoesNotDowngradeOrRefreshLastSeen(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "")
	key := s.Snapshot(10).Entries[0].Key
	s.mu.Lock()
	before := s.entries[key].LastSeen
	state := s.entries[key].State
	s.mu.Unlock()
	if state != StateConfirmed {
		t.Fatalf("state=%s want confirmed", state)
	}
	// Ingest 读到旧文件里的 verified，不能把 confirmed 降级，也不能把
	// LastSeen 刷成当前时间。
	s.Ingest("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "verified", 80, 0.9, "")
	s.mu.Lock()
	after := s.entries[key]
	gotState, last := after.State, after.LastSeen
	s.mu.Unlock()
	if gotState != StateConfirmed {
		t.Fatalf("state downgraded to %s", gotState)
	}
	if !last.Equal(before) {
		t.Fatalf("last seen refreshed by ingest: %s -> %s", before, last)
	}
}

func TestIngestKeepsIncomingConfirmedOnCreate(t *testing.T) {
	s := New("")
	s.Ingest("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "")
	s.mu.Lock()
	var state State
	for _, e := range s.entries {
		state = e.State
	}
	s.mu.Unlock()
	if state != StateConfirmed {
		t.Fatalf("state=%s want confirmed on first ingest", state)
	}
}

func TestReadOnlyStoreDoesNotWrite(t *testing.T) {
	path := t.TempDir() + "/candidates.json"
	s := NewReadOnly(path)
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "")
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("read-only store wrote %s", path)
	}
}

func TestExportOnlyPromoted(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "")
	key := s.Snapshot(10).Entries[0].Key
	_ = s.Promote(key)
	path := t.TempDir() + "/rules.txt"
	n, err := s.Export(path)
	if err != nil || n != 1 {
		t.Fatalf("export n=%d err=%v", n, err)
	}
}

func TestPruneKeepsManual(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "old.adnet-demo.net", "", "", "confirmed", 80, 0.9, "")
	key := s.Snapshot(10).Entries[0].Key
	_ = s.Promote(key)
	s.Observe("dfi", "host", "gone.adnet-demo.net", "", "", "confirmed", 80, 0.9, "")
	keep := map[string]bool{key: true}
	if n := s.Prune("dfi", keep); n != 1 {
		t.Fatalf("pruned=%d want 1", n)
	}
	if got := s.Snapshot(10); got.Total != 1 || got.Promoted != 1 {
		t.Fatalf("manual entry lost: %+v", got)
	}
}

func TestDedupeAcrossEngines(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "dfi")
	s.Observe("yara", "host", "ads.adnet-demo.net", "", "yara-rule", "confirmed", 90, 0.95, "yara")
	snap := s.Snapshot(10)
	if snap.Total != 1 || len(snap.Entries) != 1 {
		t.Fatalf("dedupe failed: %+v", snap)
	}
	e := snap.Entries[0]
	if len(e.Sources) != 2 || e.SourceHits["dfi"] != 1 || e.SourceHits["yara"] != 1 {
		t.Fatalf("sources not tracked: %+v", e)
	}
	_ = s.Promote(e.Key)
	if n, err := s.Export(t.TempDir() + "/rules.txt"); err != nil || n != 1 {
		t.Fatalf("export n=%d err=%v", n, err)
	}
}

func TestPruneRemovesOneSource(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "dfi")
	s.Observe("yara", "host", "ads.adnet-demo.net", "", "yara-rule", "confirmed", 90, 0.95, "yara")
	if n := s.Prune("dfi", map[string]bool{}); n == 0 {
		t.Fatal("expected dfi source prune")
	}
	got := s.Snapshot(10)
	if got.Total != 1 || len(got.Entries[0].Sources) != 1 || got.Entries[0].Sources[0] != "yara" {
		t.Fatalf("yara source lost after dfi prune: %+v", got)
	}
	if n := s.Prune("yara", map[string]bool{}); n == 0 || s.Snapshot(10).Total != 0 {
		t.Fatalf("final prune failed: %+v", s.Snapshot(10))
	}
}

func TestSetRuleOnlyPromotedAndSingleLine(t *testing.T) {
	s := New(t.TempDir() + "/candidates.json")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "", "verified", 70, 0.8, "dfi")
	key := s.Snapshot(10).Entries[0].Key
	if _, err := s.SetRule(key, "||ads.adnet-demo.net^"); err == nil {
		t.Fatal("expected setrule to reject non-promoted candidate")
	}
	if !s.Promote(key) {
		t.Fatal("promote failed")
	}
	if _, err := s.SetRule(key, "||ads.adnet-demo.net^"); err != nil {
		t.Fatalf("setrule failed: %v", err)
	}
	if _, err := s.SetRule(key, "||a^\n||b^"); err == nil {
		t.Fatal("expected multiline rule rejection")
	}
	got := s.Snapshot(10).Entries[0]
	if got.Rule != "||ads.adnet-demo.net^" {
		t.Fatalf("rule not updated: %+v", got)
	}
}

func TestSemanticEvidenceIsNotPromotable(t *testing.T) {
	s := New("")
	s.Observe("semantic", "host", "www.bilibili.com", "/video/BV1xx/", "semantic-html", "confirmed", 90, 0.95, "页面广告")
	if got := (Entry{Host: "www.bilibili.com", Rule: "semantic-html"}).RuleFor(); got != "" {
		t.Fatalf("internal label exported as rule: %q", got)
	}
	snap := s.Snapshot(10)
	if snap.Total != 0 || snap.Ready != 0 || len(snap.Entries) != 0 {
		t.Fatalf("content-only evidence entered rule candidates: %+v", snap)
	}
}

func TestPathOnlyCandidateDoesNotBecomeHostBlock(t *testing.T) {
	s := New("")
	s.Observe("dfi", "url", "api.adnet-demo.net", "/ad/slot", "", "confirmed", 90, 0.95, "")
	e := s.Snapshot(10).Entries[0]
	if got := e.RuleFor(); got != "" {
		t.Fatalf("path candidate widened to %q", got)
	}
	if err := s.PromoteWithReason(e.Key); err == nil {
		t.Fatal("path candidate without explicit rule should not be promotable")
	}
}

func TestZeroHitCandidateIsNotPromotable(t *testing.T) {
	s := New("")
	s.Ingest("dfi", "host", "feishu.adnet-demo.net", "", "||feishu.adnet-demo.net^", "confirmed", 74, 0.74, "association")
	e := s.Snapshot(10).Entries[0]
	if e.Ready || e.Promotable {
		t.Fatalf("zero-hit candidate should not be promotable: ready=%v promotable=%v hits=%d", e.Ready, e.Promotable, e.Hits)
	}
	if err := s.PromoteWithReason(e.Key); err == nil {
		t.Fatal("zero-hit candidate should be refused by promote")
	}
}

func TestPathCandidateRejectsHostOnlyRule(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "www.adnet-demo.net", "/osjson.aspx", "||www.adnet-demo.net^", "confirmed", 90, 0.95, "")
	e := s.Snapshot(10).Entries[0]
	if got := e.RuleFor(); got != "" {
		t.Fatalf("path candidate exported host-wide rule %q", got)
	}
	if e.Promotable {
		t.Fatal("path candidate with host-only rule should not be promotable")
	}
}

func TestApplyAndAutoRollback(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "", "confirmed", 90, 0.95, "")
	e := s.Snapshot(10).Entries[0]
	if e.RuleFor() != "||ads.adnet-demo.net^" {
		t.Fatalf("fallback rule = %q", e.RuleFor())
	}
	if err := s.PromoteWithReason(e.Key); err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/95-policy-auto.list"
	n, changed, err := s.Apply(path)
	if err != nil || n != 1 || !changed {
		t.Fatalf("apply n=%d changed=%v err=%v", n, changed, err)
	}
	if n, changed, err = s.Apply(path); err != nil || n != 1 || changed {
		t.Fatalf("second apply should be stable: n=%d changed=%v err=%v", n, changed, err)
	}
	for i := 0; i < 20; i++ {
		s.NoteAllowed("ads.adnet-demo.net", "/")
	}
	rejected := s.AutoRollback()
	if len(rejected) != 1 || s.Snapshot(10).Promoted != 0 {
		t.Fatalf("auto rollback failed: %v", rejected)
	}
	if n, changed, err = s.Apply(path); err != nil || n != 0 || !changed {
		t.Fatalf("apply after rollback n=%d changed=%v err=%v", n, changed, err)
	}
}

func TestSetRuleRejectsOtherHost(t *testing.T) {
	s := New("")
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.9, "")
	key := s.Snapshot(10).Entries[0].Key
	if !s.Promote(key) {
		t.Fatal("promote failed")
	}
	if _, err := s.SetRule(key, "||other.adnet-demo.net^"); err == nil {
		t.Fatal("expected cross-host rule rejection")
	}
}

func TestAutoGraduateOnlyHighConfidenceHost(t *testing.T) {
	s := New("")
	now := time.Now()
	// 合格：DFI host 级，连续两天命中，6 次、80 分、超过 24 小时、无放行。
	ok := &Entry{Key: "ok", Engine: "dfi", Scope: "host", Host: "ads.adnet-demo.net", Rule: "||ads.adnet-demo.net^",
		State: StateConfirmed, Score: 80, Hits: 6, Sources: []string{"dfi"},
		FirstSeen: now.Add(-48 * time.Hour), LastSeen: now.Add(-time.Minute),
		DayHits: map[string]uint64{now.Format("2006-01-02"): 3, now.AddDate(0, 0, -1).Format("2006-01-02"): 3}}
	// path 级、语义来源、有放行记录都不能自动晋级。
	pathy := &Entry{Key: "path", Engine: "dfi", Scope: "url", Host: "v.adnet-demo.net", Path: "/ad",
		Rule: "||v.adnet-demo.net/ad", State: StateConfirmed, Score: 90, Hits: 20, Sources: []string{"dfi"},
		FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-time.Minute),
		DayHits: map[string]uint64{now.Format("2006-01-02"): 10, now.AddDate(0, 0, -1).Format("2006-01-02"): 10}}
	sem := &Entry{Key: "sem", Engine: "semantic", Scope: "host", Host: "s.adnet-demo.net",
		Rule: "||s.adnet-demo.net^", State: StateConfirmed, Score: 90, Hits: 20, Sources: []string{"semantic"},
		FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-time.Minute),
		DayHits: map[string]uint64{now.Format("2006-01-02"): 10, now.AddDate(0, 0, -1).Format("2006-01-02"): 10}}
	allowed := &Entry{Key: "allow", Engine: "dfi", Scope: "host", Host: "a.adnet-demo.net", Rule: "||a.adnet-demo.net^",
		State: StateConfirmed, Score: 90, Hits: 20, Allows: 1, Sources: []string{"dfi"},
		FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-time.Minute),
		DayHits: map[string]uint64{now.Format("2006-01-02"): 10, now.AddDate(0, 0, -1).Format("2006-01-02"): 10}}
	s.entries = map[string]*Entry{"ok": ok, "path": pathy, "sem": sem, "allow": allowed}
	got := s.AutoGraduate(DefaultAutoOptions())
	if len(got) != 1 || got[0] != "ok" {
		t.Fatalf("auto graduate = %v, want [ok]", got)
	}
	if !ok.Auto || ok.State != StatePromoted {
		t.Fatalf("eligible candidate not promoted: auto=%v state=%s", ok.Auto, ok.State)
	}
	if pathy.State == StatePromoted || sem.State == StatePromoted || allowed.State == StatePromoted {
		t.Fatal("ineligible candidate was auto promoted")
	}
	if n := s.Snapshot(10).AutoToday; n != 1 {
		t.Fatalf("auto_today=%d, want 1", n)
	}
	if again := s.AutoGraduate(DefaultAutoOptions()); len(again) != 0 {
		t.Fatalf("second run should not re-promote: %v", again)
	}
}

func TestAutoRollbackUsesStricterAutoThreshold(t *testing.T) {
	s := New("")
	now := time.Now()
	e := &Entry{Key: "auto", Engine: "dfi", Scope: "host", Host: "ads.adnet-demo.net", Rule: "||ads.adnet-demo.net^",
		State: StatePromoted, Auto: true, Score: 80, Hits: 10,
		FirstSeen: now.Add(-48 * time.Hour), LastSeen: now, DayHits: map[string]uint64{}}
	s.entries = map[string]*Entry{"auto": e}
	if got := s.AutoRollback(); len(got) != 0 {
		t.Fatalf("unexpected rollback: %v", got)
	}
	e.Allows = 3
	if got := s.AutoRollback(); len(got) != 1 || got[0] != "auto" {
		t.Fatalf("auto rollback threshold not applied: %v", got)
	}
}
