package sniblock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseExactHostsAndAllow(t *testing.T) {
	text := `
# comment
! comment
||p9-ad-sign.byteimg.com^
ads3-normal-lq.zijieapi.com
@@||p9-ad-sign.byteimg.com^
`
	f, err := os.CreateTemp(t.TempDir(), "sni-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	set, err := Load(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if set.Count() != 2 {
		t.Fatalf("count=%d, want 2", set.Count())
	}
	if _, ok := set.Match("P9-AD-SIGN.BYTEIMG.COM."); ok {
		t.Fatal("allow exception should win")
	}
	if rule, ok := set.Match("ads3-normal-lq.zijieapi.com"); !ok || rule == "" {
		t.Fatal("exact block should match")
	}
	if _, ok := set.Match("p3-sign.byteimg.com"); ok {
		t.Fatal("sibling content host must not match")
	}
}

func TestRejectUnsafePatterns(t *testing.T) {
	for _, line := range []string{
		"||*.byteimg.com^",
		"||ads.example.com/path^",
		"||ads.example.com^$third-party",
		"localhost",
		"||ads.example.com:443^",
	} {
		if _, ok := exactHost(line); ok {
			t.Errorf("unsafe pattern accepted: %s", line)
		}
	}
}

func TestRepositoryList(t *testing.T) {
	set, err := Load("../../../files/etc/netsanitizer/sni_block.txt")
	if err != nil {
		t.Fatal(err)
	}
	if set.Count() != 19 {
		t.Fatalf("count=%d, want 19", set.Count())
	}
	for _, host := range []string{
		"p9-ad-sign.byteimg.com",
		"p26-orange-sign.byteimg.com",
		"ads3-normal-lq.zijieapi.com",
		"v5-daily-cm-reading-ad.qznovelvod.com",
	} {
		if _, ok := set.Match(host); !ok {
			t.Fatalf("missing %s", host)
		}
	}
	for _, host := range []string{
		"p3-sign.byteimg.com",
		"v5-ex-reading-video-a.qznovelvod.com",
		"n98-v-readingvideo.qznovelvod.com",
	} {
		if _, ok := set.Match(host); ok {
			t.Fatalf("content host blocked: %s", host)
		}
	}
}

func TestManagerReloadKeepsOldOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sni_block.txt")
	if err := os.WriteFile(path, []byte("||p9-ad-sign.byteimg.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Match("p9-ad-sign.byteimg.com"); !ok {
		t.Fatal("initial block missing")
	}
	if err := os.WriteFile(path, []byte("||*.byteimg.com^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err == nil {
		t.Fatal("invalid reload should fail")
	}
	if _, ok := m.Match("p9-ad-sign.byteimg.com"); !ok {
		t.Fatal("failed reload must keep old set")
	}
}
