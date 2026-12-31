package pageguard

import (
	"path/filepath"
	"testing"
)

func TestSharedRiskAcrossABInstances(t *testing.T) {
	path := filepath.Join(t.TempDir(), "page-risk.tsv")
	a, b := New(), New()
	a.SetRiskConfig(true, 6, 600)
	b.SetRiskConfig(true, 6, 600)
	a.SetRiskStatePath(path)
	b.SetRiskStatePath(path)
	a.Record(Event{Type: "anti", Kind: "global", Host: "ab.example", Detail: "g"})
	a.Record(Event{Type: "anti", Kind: "loader", Host: "ab.example", Detail: "l"})
	b.Record(Event{Type: "behavior", Kind: "occlusion", Host: "ab.example", Detail: "cover-invisible", Count: 1, AreaPct: 100})
	if !a.ShouldEnforce("ab.example") {
		t.Fatal("evidence split across A/B should still reach the threshold")
	}
}

func TestRiskPromotesHostAfterMixedEvidence(t *testing.T) {
	e := New()
	e.SetRiskConfig(true, 6, 600)
	if !e.Record(Event{Type: "anti", Kind: "global", Host: "blocked.example", Detail: "adblockDetect"}) {
		t.Fatal("anti global should record")
	}
	if !e.Record(Event{Type: "anti", Kind: "loader", Host: "blocked.example", Detail: "dynamic-loader"}) {
		t.Fatal("anti loader should record")
	}
	if !e.Record(Event{Type: "behavior", Kind: "occlusion", Host: "blocked.example", Detail: "cover-adblock", Count: 1, AreaPct: 80, Z: 9999}) {
		t.Fatal("occlusion should record")
	}
	if !e.ShouldEnforce("blocked.example") {
		t.Fatal("host should cross the shadow threshold")
	}
	st := e.Snapshot()
	if st.Occlusions != 1 || st.Promotions != 1 || st.EnforcedHosts != 1 {
		t.Fatalf("stats = %+v", st)
	}
	if len(st.Risk) == 0 || st.Risk[0].Host != "blocked.example" || !st.Risk[0].Enforce {
		t.Fatalf("risk snapshot = %+v", st.Risk)
	}
}

func TestHiddenOcclusionCountsAsAntiSemantic(t *testing.T) {
	e := New()
	e.SetRiskConfig(true, 6, 600)
	e.Record(Event{Type: "anti", Kind: "global", Host: "hidden.example", Detail: "adblockDetect"})
	e.Record(Event{Type: "behavior", Kind: "occlusion", Host: "hidden.example", Detail: "cover-invisible", Count: 1, AreaPct: 100, Z: 99999})
	e.Record(Event{Type: "behavior", Kind: "dom", Host: "hidden.example", Detail: "mutation-burst", Count: 80})
	if !e.ShouldEnforce("www.hidden.example") {
		t.Fatal("hidden occlusion must count as anti-adblock evidence")
	}
}

func TestRiskDoesNotPromoteWhenDisabled(t *testing.T) {
	e := New()
	e.SetRiskConfig(false, 6, 600)
	for _, ev := range []Event{
		{Type: "anti", Kind: "global", Host: "safe.example", Detail: "g1"},
		{Type: "anti", Kind: "global", Host: "safe.example", Detail: "g2"},
		{Type: "anti", Kind: "global", Host: "safe.example", Detail: "g3"},
	} {
		if !e.Record(ev) {
			t.Fatalf("event should record: %+v", ev)
		}
	}
	if e.ShouldEnforce("safe.example") {
		t.Fatal("auto enforce disabled must stay shadow")
	}
}

func TestBreakPenalizesRisk(t *testing.T) {
	e := New()
	e.SetRiskConfig(true, 6, 600)
	e.Record(Event{Type: "anti", Kind: "loader", Host: "break.example", Detail: "dynamic-loader"})
	e.Record(Event{Type: "behavior", Kind: "occlusion", Host: "break.example", Detail: "cover-adblock"})
	e.Record(Event{Type: "break", Kind: "empty", Host: "break.example", Detail: "body-empty"})
	if e.ShouldEnforce("break.example") {
		// 3+4-4=3，低于阈值；页面破损必须先降级，不能自动 enforce。
		t.Fatal("break must suppress auto enforce")
	}
}
