package dnsblock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseAndMatch(t *testing.T) {
	dir := t.TempDir()
	body := `! 注释
# 注释
||tracker.example.com^
metrics.example.net
0.0.0.0 ads.example.org
@@ok.example.org
##.banner
@@||tracker.example.com^$domain=site.com
/watermark$domain=image
`
	if err := os.WriteFile(filepath.Join(dir, "60-spyware.txt"), []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if set.Count() != 3 {
		t.Fatalf("count = %d, want 3", set.Count())
	}
	cases := []struct {
		host string
		want bool
	}{
		{"tracker.example.com", true},        // 精确
		{"cdn.tracker.example.com", true},    // 子域
		{"metrics.example.net", true},        // 纯域名行
		{"ads.example.org", true},            // hosts 行
		{"ok.example.org", false},            // @@ 例外
		{"example.org", false},               // 父域不命中
		{"other.net", false},                 // 无关域名
		{"tracker.example.com.evil.io", false},
	}
	for _, c := range cases {
		if _, got := set.Match(c.host); got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestManagerReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "60-a.txt")
	if err := os.WriteFile(path, []byte("||a.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m := NewManager(dir)
	if _, ok := m.Match("a.example.com"); !ok {
		t.Fatal("首次加载未命中")
	}
	if m.ReloadIfChanged() {
		t.Fatal("内容未变不该触发重载")
	}
	if err := os.WriteFile(path, []byte("||a.example.com^\n||b.example.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !m.ReloadIfChanged() {
		t.Fatal("文件变化应触发重载")
	}
	if _, ok := m.Match("b.example.com"); !ok {
		t.Fatal("重载后新域名未生效")
	}
	if m.Count() != 2 {
		t.Fatalf("count = %d, want 2", m.Count())
	}
}

func TestMissingDirIsEmpty(t *testing.T) {
	m := NewManager(filepath.Join(t.TempDir(), "nope"))
	if m.Count() != 0 {
		t.Fatalf("缺失目录应为空集合，实际 %d", m.Count())
	}
	if _, ok := m.Match("a.example.com"); ok {
		t.Fatal("空集合不应命中")
	}
}

// 同名同大小但内容变化（订阅等长替换）也必须触发重载，否则热载会一直停在旧表。
func TestReloadDetectsSameSizeRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "60-a.txt")
	first := "||aaa.example.com^\n"
	second := "||bbb.example.com^\n"
	if len(first) != len(second) {
		t.Fatalf("用例前提：两段内容长度必须相同 (%d vs %d)", len(first), len(second))
	}
	if err := os.WriteFile(path, []byte(first), 0644); err != nil {
		t.Fatal(err)
	}
	m := NewManager(dir)
	if _, ok := m.Match("aaa.example.com"); !ok {
		t.Fatal("首次加载未命中")
	}
	// mtime 精度不足的文件系统上，强制把时间戳往后推，模拟真实写入。
	if err := os.WriteFile(path, []byte(second), 0644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if !m.ReloadIfChanged() {
		t.Fatal("等长内容改写应触发重载")
	}
	if _, ok := m.Match("bbb.example.com"); !ok {
		t.Fatal("重载后新域名未生效")
	}
}
