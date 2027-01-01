package rulefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	legacy = "/etc/netsanitizer/rules.d/99-assistant.txt"
	custom = "/etc/netsanitizer/rules.d/99-custom.txt"
)

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"":         custom,
		"   ":      custom,
		legacy:     custom,
		"/tmp/a.txt": "/tmp/a.txt",
	}
	for in, want := range cases {
		if got := NormalizePath(in, legacy, custom); got != want {
			t.Fatalf("NormalizePath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestUpsertKeepsUserContent(t *testing.T) {
	base := []string{
		"! 作者注释",
		"||t7z.cupid.iqiyi.com^$important",
		"",
		"# 分组：爱奇艺",
		"iqiyi.com##.qy-plist-ad",
	}
	out, hit := UpsertLines(base, "add", "bilibili.com##.rec")
	if hit || len(out) != len(base)+1 {
		t.Fatalf("append failed: hit=%v lines=%d", hit, len(out))
	}
	for i, ln := range base {
		if out[i] != ln {
			t.Fatalf("line %d changed: %q", i, out[i])
		}
	}
	if out[len(out)-1] != "bilibili.com##.rec" {
		t.Fatalf("rule not appended: %q", out[len(out)-1])
	}

	dup, hit2 := UpsertLines(out, "add", "bilibili.com##.rec")
	if !hit2 || len(dup) != len(out) {
		t.Fatalf("duplicate add must be no-op: hit=%v lines=%d", hit2, len(dup))
	}

	del, hit3 := UpsertLines(dup, "delete", "bilibili.com##.rec")
	if !hit3 || len(del) != len(base) {
		t.Fatalf("delete failed: hit=%v lines=%d", hit3, len(del))
	}
	if del[0] != "! 作者注释" || del[3] != "# 分组：爱奇艺" {
		t.Fatal("comments must be preserved across delete")
	}
}

func TestCountRules(t *testing.T) {
	if n := CountRules([]string{"! c", "", "||a^", "# x", "b.com##.y"}); n != 2 {
		t.Fatalf("expected 2, got %d", n)
	}
}

// 端到端：文件里用户已有的内容在助手保存后必须一字不动，只多出助手那一行。
func TestWriteRuleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "99-custom.txt")
	orig := "! 用户注释\n||t7z.cupid.iqiyi.com^$important\n\niqiyi.com##.qy-plist-ad\n"
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := WriteRule(path, "add", "bilibili.com##.rec")
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("expected 3 rules, got %d", n)
	}
	got, _ := os.ReadFile(path)
	s := string(got)
	if !strings.HasPrefix(s, orig) {
		t.Fatalf("user content changed: %q", s)
	}
	if !strings.HasSuffix(s, "bilibili.com##.rec\n") {
		t.Fatalf("rule not appended at end: %q", s)
	}
	if _, err := WriteRule(path, "delete", "bilibili.com##.rec"); err != nil {
		t.Fatal(err)
	}
	got2, _ := os.ReadFile(path)
	if string(got2) != orig {
		t.Fatalf("delete should restore original file, got %q", string(got2))
	}
}
