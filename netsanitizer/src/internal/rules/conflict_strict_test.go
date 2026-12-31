package rules

import (
	"path/filepath"
	"testing"
)

// 订阅里同时存在 @@||host^ 与 ||host^，默认例外优先。
// 本地冲突治理用 ||host^$important 让阻断优先，避免整站被全局放行。
func TestImportantBlockOverridesGlobalException(t *testing.T) {
	s := New()
	s.AddLine("||pgpartner.com^")
	s.AddLine("@@||pgpartner.com^")
	s.AddLine("||pgpartner.com^$important")
	s.Finalize()
	got, rule := s.MatchEx("pgpartner.com", "https://pgpartner.com/ad.js", "script", "https://news.com/", "GET")
	if !got {
		t.Fatalf("important block should win over global exception, rule=%q", rule)
	}
}

func TestImportantBlockOverridesParentException(t *testing.T) {
	s := New()
	s.AddLine("@@||example.com^")
	s.AddLine("||ads.example.com^$important")
	s.Finalize()
	got, rule := s.MatchEx("ads.example.com", "https://ads.example.com/ad.js", "script", "", "GET")
	if !got {
		t.Fatalf("parent exception bypassed child important rule: %q", rule)
	}
}

func TestImportantExceptionOverridesImportantBlock(t *testing.T) {
	s := New()
	s.AddLine("||ads.example.com^$important")
	s.AddLine("@@||ads.example.com/ok$important")
	s.Finalize()
	got, rule := s.MatchEx("ads.example.com", "https://ads.example.com/ok/x", "script", "", "GET")
	if got {
		t.Fatalf("important exception must win over important block: %q", rule)
	}
}

func TestImportantBlockSurvivesSnapshot(t *testing.T) {
	s := New()
	s.AddLine("||pgpartner.com^")
	s.AddLine("@@||pgpartner.com^")
	s.AddLine("||pgpartner.com^$important")
	s.Finalize()
	path := filepath.Join(t.TempDir(), "rules.bin")
	if err := s.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded := New()
	if err := loaded.LoadSnapshot(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	got, rule := loaded.MatchEx("pgpartner.com", "https://pgpartner.com/ad.js", "script", "https://news.com/", "GET")
	if !got {
		t.Fatalf("important block lost after snapshot round trip: %q", rule)
	}
}
