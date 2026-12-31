package enginepolicy

import "testing"

func TestEvidenceOnlyEngineDoesNotCreatePseudoRuleCandidate(t *testing.T) {
	s := New("")
	s.Observe("yara", "host", "v.qq.com", "https://v.qq.com/", "NetSanitizer_HiddenAdSlot_Heuristic", "confirmed", 45, 0.6, "yara:ad_loader")
	if got := s.Snapshot(0).Total; got != 0 {
		t.Fatalf("content evidence created pseudo candidate: total=%d", got)
	}

	// 同一证据若落在真实 DFI 候选上，仍要补充来源，且不能覆盖有效规则。
	s.Observe("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "verified", 70, 0.7, "dfi")
	s.Observe("yara", "host", "ads.adnet-demo.net", "", "NetSanitizer_Internal_Name", "confirmed", 60, 0.6, "yara")
	snap := s.Snapshot(0)
	if snap.Total != 1 || len(snap.Entries) != 1 {
		t.Fatalf("snapshot=%+v", snap)
	}
	e := snap.Entries[0]
	if e.Rule != "||ads.adnet-demo.net^" || !hasSource(&e, "yara") || !hasSource(&e, "dfi") {
		t.Fatalf("multi-source evidence not preserved: %+v", e)
	}
}

func TestPruneEvidenceOnlyPreservesManualAndDFIStates(t *testing.T) {
	s := New("")
	s.Ingest("yara", "host", "v.qq.com", "/x", "InternalRule", "confirmed", 60, 0.6, "content")
	s.Ingest("yara", "host", "rejected.adnet-demo.net", "/x", "InternalRule", "rejected", 60, 0.6, "manual")
	s.Ingest("dfi", "host", "ads.adnet-demo.net", "", "||ads.adnet-demo.net^", "confirmed", 80, 0.8, "dfi")
	if n := s.PruneEvidenceOnly(); n != 1 {
		t.Fatalf("pruned=%d want 1", n)
	}
	snap := s.Snapshot(0)
	if snap.Total != 2 || snap.Confirmed != 1 || snap.Rejected != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
