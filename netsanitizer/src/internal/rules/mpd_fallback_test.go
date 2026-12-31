package rules

import (
	"strings"
	"testing"
)

func TestFilterMPDReport(t *testing.T) {
	r, ok := ParseHLSSpec("/ad-/i")
	if !ok {
		t.Fatal("spec")
	}
	body := []byte(`<MPD><Period id="p0"><AdaptationSet mimeType="video/mp4"><BaseURL>main.mp4</BaseURL></AdaptationSet></Period><Period id="p1"><AdaptationSet><BaseURL>ad-roll.m4s</BaseURL></AdaptationSet></Period></MPD>`)
	out, rep := FilterMPDReport(body, []HLSRule{r})
	if !rep.Changed || rep.Removed != 1 {
		t.Fatalf("changed=%v removed=%d out=%s", rep.Changed, rep.Removed, out)
	}
	if got := string(out); len(got) == 0 || !strings.Contains(got, "main.mp4") || strings.Contains(got, "ad-roll") {
		t.Fatalf("bad out %s", got)
	}
}
