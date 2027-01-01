package dnsstrip

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCNAMEWriterReleasesFileOnRepath 验证换共享路径后旧 writer 会退出、
// 旧文件句柄会释放（否则 goroutine 与句柄永久泄漏，Windows 上表现为
// 临时目录/文件删不掉，Linux 上是 fd 慢慢变多）。
func TestCNAMEWriterReleasesFileOnRepath(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	p1 := filepath.Join(dir1, "cname.tsv")
	p2 := filepath.Join(dir2, "cname.tsv")

	c := newCNAMEInfo()
	defer c.Close()
	c.SetSharedPath(p1)
	c.observe("a.example.com", []string{"b.example.com"})
	// writer 每 500ms flush 一次，等它把观察结果落盘。
	time.Sleep(700 * time.Millisecond)

	c.SetSharedPath(p2)
	// 等旧 writer 收到 stop 并 Close。
	time.Sleep(700 * time.Millisecond)

	data, err := os.ReadFile(p1)
	if err != nil {
		t.Fatalf("旧路径应有观察结果: %v", err)
	}
	if !strings.Contains(string(data), "a.example.com") {
		t.Fatalf("旧路径内容缺少别名: %q", string(data))
	}

	// 句柄已释放才能删掉文件；没释放时 Windows 会报 being used by another process。
	if err := os.Remove(p1); err != nil {
		t.Fatalf("旧 writer 仍持有文件句柄，删除失败: %v", err)
	}

	// 新路径继续工作。
	c.observe("c.example.com", []string{"d.example.com"})
	time.Sleep(700 * time.Millisecond)
	data, err = os.ReadFile(p2)
	if err != nil {
		t.Fatalf("新路径应有观察结果: %v", err)
	}
	if !strings.Contains(string(data), "c.example.com") {
		t.Fatalf("新路径内容缺少别名: %q", string(data))
	}
}

// TestCNAMEWriterStopIsIdempotent 验证重复设置同一路径不会重启 writer、
// 也不会因为重复 close(stop) 而 panic。
func TestCNAMEWriterStopIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cname.tsv")

	c := newCNAMEInfo()
	defer c.Close()
	c.SetSharedPath(p)
	c.SetSharedPath(p)
	c.SetSharedPath(p)
	c.observe("e.example.com", []string{"f.example.com"})
	time.Sleep(700 * time.Millisecond)

	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("应写出观察结果: %v", err)
	}
	if n := strings.Count(string(data), "e.example.com"); n != 1 {
		t.Fatalf("同一路径重复设置不应重复写入，出现 %d 次: %q", n, string(data))
	}
}
