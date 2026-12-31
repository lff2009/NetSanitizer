package rustengine

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestSharedSocketIntegration 需要外部先启动 netsanitizer-engine serve --socket。
// 例如：
//
//	netsanitizer-engine serve --rules /tmp/rules --socket /tmp/netsanitizer-test.sock &
//	NETSANITIZER_TEST_SOCKET=/tmp/netsanitizer-test.sock go test ./internal/rustengine -run Shared -v
func TestSharedSocketIntegration(t *testing.T) {
	sock := os.Getenv("NETSANITIZER_TEST_SOCKET")
	if sock == "" {
		t.Skip("NETSANITIZER_TEST_SOCKET not set")
	}
	c, err := Start(Config{
		Bin:      "/bin/true",
		RulesDir: "/tmp",
		Socket:   sock,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.Ready() {
		t.Fatal("shared client not ready")
	}
	if st := c.Status(); !st.Shared || st.PID == 0 {
		t.Fatalf("unexpected status: %+v", st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var last MatchResult
	for i := 0; i < 20; i++ {
		m, err := c.Match(ctx, "ads.example.com", "https://ads.example.com/x", "", "", "GET")
		if err != nil {
			t.Fatal(err)
		}
		last = m
	}
	_ = last
}
