package semantic

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

func TestScoreShadowAndEnforce(t *testing.T) {
	body := []byte(`{"data":[
		{"id":1,"creative_id":"c1","impression_id":"i1","title":"广告"},
		{"id":2,"click_url":"https://example.com/click?id=2","title":"正常推荐"}
	]}`)

	shadow, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	r := shadow.Rewrite("example.com", body)
	if r.Changed || r.Dropped != 0 {
		t.Fatalf("shadow mode modified body: changed=%v dropped=%d", r.Changed, r.Dropped)
	}
	if len(r.Candidates) != 1 || r.Candidates[0].Action != "shadow" {
		t.Fatalf("shadow candidates = %+v", r.Candidates)
	}
	if r.Candidates[0].Score < 0.85 {
		t.Fatalf("candidate score too low: %.2f", r.Candidates[0].Score)
	}

	enforce, err := NewConfigured([]string{"example.com"}, ScoreEnforce, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	r = enforce.Rewrite("example.com", body)
	if !r.Changed || r.Dropped != 1 {
		t.Fatalf("enforce mode changed=%v dropped=%d, want 1", r.Changed, r.Dropped)
	}
	var out struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(r.Body, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Data) != 1 || out.Data[0]["id"] != float64(2) {
		t.Fatalf("unexpected kept items: %+v", out.Data)
	}
	if len(r.Candidates) != 1 || r.Candidates[0].Action != "drop" {
		t.Fatalf("drop candidates = %+v", r.Candidates)
	}
}

func TestScoreNormalObjectNotDropped(t *testing.T) {
	body := []byte(`{"data":[
		{"id":1,"title":"正常","click_url":"https://example.com/click?id=1","is_stock":true}
	]}`)
	e, err := NewConfigured([]string{"example.com"}, ScoreEnforce, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	r := e.Rewrite("example.com", body)
	if r.Changed {
		t.Fatalf("normal object was modified: %s", string(r.Body))
	}
	if len(r.Candidates) != 0 {
		t.Fatalf("normal object produced candidates: %+v", r.Candidates)
	}
}

func TestScoreSiteThreshold(t *testing.T) {
	e, err := NewConfigured([]string{"example.com"}, ScoreEnforce, 0.85, "sub.example.com=0.99", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.scorer.ThresholdFor("sub.example.com"); got != 0.99 {
		t.Fatalf("site threshold = %.2f", got)
	}
	if got := e.scorer.ThresholdFor("example.com"); got != 0.85 {
		t.Fatalf("global threshold = %.2f", got)
	}
}

func TestSemanticLevelThreshold(t *testing.T) {
	cases := []struct {
		level string
		want  float64
	}{
		{LevelConservative, 0.90},
		{LevelStandard, 0.85},
		{LevelEnhanced, 0.77},
		{LevelAggressive, 0.70},
	}
	for _, c := range cases {
		e, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "", "", c.level)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.ScoreThreshold(); math.Abs(got-c.want) > 0.001 {
			t.Errorf("level %s threshold=%.3f want %.3f", c.level, got, c.want)
		}
	}
}

func TestSemanticLevelKeepsSiteOverride(t *testing.T) {
	e, err := NewConfigured([]string{"example.com"}, ScoreShadow, 0.85, "sub.example.com=0.95", "", LevelAggressive)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.scorer.ThresholdFor("sub.example.com"); got != 0.95 {
		t.Fatalf("site threshold overridden by level: %.2f", got)
	}
}

func TestScoreModelOverride(t *testing.T) {
	dir := t.TempDir()
	modelPath := dir + "/model.json"
	if err := os.WriteFile(modelPath, []byte(`{"bias":-10,"weights":{"f:ad_type":0.1}}`), 0644); err != nil {
		t.Fatal(err)
	}
	e, err := NewConfigured([]string{"example.com"}, ScoreEnforce, 0.85, "", modelPath)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"data":[{"id":1,"creative_id":"c1","impression_id":"i1"}]}`)
	if e.Rewrite("example.com", body).Changed {
		t.Fatalf("custom low-weight model should not drop")
	}
}
