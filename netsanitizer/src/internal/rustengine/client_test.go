package rustengine

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestRewriteCandidatesUnmarshal(t *testing.T) {
	var r RewriteResult
	raw := []byte(`{"dropped":1,"changed":true,"body":"","candidates":[{"path":"$.items[0]","score":0.91,"reasons":["is_ad"],"action":"shadow"}]}`)
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Candidates) != 1 || r.Candidates[0].Path != "$.items[0]" || r.Candidates[0].Action != "shadow" {
		t.Fatalf("candidates=%+v", r.Candidates)
	}
}

// 这个测试需要真实 netsanitizer-engine 二进制和 rules.d；默认跳过，避免 CI/Windows 误跑。
func TestClientAgainstRealEngine(t *testing.T) {
	bin := os.Getenv("NETSANITIZER_ENGINE_BIN")
	rules := os.Getenv("NETSANITIZER_ENGINE_RULES")
	if bin == "" || rules == "" {
		t.Skip("set NETSANITIZER_ENGINE_BIN and NETSANITIZER_ENGINE_RULES to run")
	}
	c, err := Start(Config{
		Bin: bin, RulesDir: rules, Sites: "bilibili.com",
		Mode: "enforce", Level: "standard", Threshold: 0.85,
		Timeout: 2 * time.Second, StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx := context.Background()
	m, err := c.Match(ctx, "www.bilibili.com", "https://www.bilibili.com/", "document", "", "GET")
	if err != nil {
		t.Fatal(err)
	}
	if m.Block {
		t.Fatalf("bilibili document unexpectedly blocked: %s", m.Rule)
	}
	css, err := c.CSS(ctx, "www.bilibili.com", 1536*1024)
	if err != nil {
		t.Fatal(err)
	}
	if css.Count == 0 || css.CSS == "" {
		t.Fatalf("empty css: %+v", css)
	}
	rw, err := c.Rewrite(ctx, "api.bilibili.com", `{"items":[{"is_ad":true},{"title":"keep"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if rw.Dropped == 0 {
		t.Fatalf("expected semantic drop, got %+v", rw)
	}
}
