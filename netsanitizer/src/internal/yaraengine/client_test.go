package yaraengine

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeYara 起一个 UDS 假侧车：第一次连接故意回错 id，第二次回正确 id，
// 用来验证客户端会断开重连而不是把错位结论当成结果。
func fakeYara(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for attempt := 0; attempt < 2; attempt++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			rd := bufio.NewReader(conn)
			line, err := rd.ReadString('\n')
			if err != nil {
				conn.Close()
				return
			}
			var req request
			_ = json.Unmarshal([]byte(line), &req)
			id := req.ID
			if attempt == 0 {
				id++ // 错位
			}
			resp := response{ID: id, OK: true, Hit: attempt > 0, Action: "pass"}
			b, _ := json.Marshal(resp)
			_, _ = conn.Write(append(b, '\n'))
			conn.Close()
		}
	}()
}

func TestScanRejectsMismatchedID(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "yara.sock")
	fakeYara(t, sock)
	c := New(Config{Socket: sock, Timeout: 200 * time.Millisecond, MaxKB: 1024})
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.Scan(ctx, "example.com", "https://example.com/", "text/html", []byte("<html></html>"), false); err == nil {
		t.Fatal("expected id mismatch error")
	}
	// 第二次应该已经重连并拿到正确响应。
	res, err := c.Scan(ctx, "example.com", "https://example.com/", "text/html", []byte("<html></html>"), false)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if !res.Hit {
		t.Fatalf("second scan should hit: %+v", res)
	}
}

func TestScanSkipsOversizeBody(t *testing.T) {
	c := New(Config{Socket: filepath.Join(t.TempDir(), "none.sock"), MaxKB: 1, Timeout: time.Second})
	defer c.Close()
	res, _, err := c.TryScan(context.Background(), "h", "u", "mime", []byte(strings.Repeat("a", 2048)), false)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.Skipped || res.Reason != "body exceeds max_kb" {
		t.Fatalf("want skipped, got %+v", res)
	}
}
