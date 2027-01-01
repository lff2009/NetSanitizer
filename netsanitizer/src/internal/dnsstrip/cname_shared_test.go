package dnsstrip

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCNAMEInfoSharedAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cname.tsv")
	a := newCNAMEInfo()
	b := newCNAMEInfo()
	// writer 会持有文件句柄，测试结束必须关掉，否则 Windows 上 TempDir 清理失败。
	defer a.Close()
	defer b.Close()
	a.SetSharedPath(path)
	b.SetSharedPath(path)
	a.observe("www.example.com", []string{"ads.example.net", "cdn.example.org"})
	time.Sleep(700 * time.Millisecond) // 等 writer 刷盘
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := b.LookupAliases("www.example.com"); len(got) == 2 {
			if got[0] != "ads.example.net" || got[1] != "cdn.example.org" {
				t.Fatalf("unexpected aliases: %v", got)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("shared CNAME observation not visible to second instance")
}
