package decode

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestDecodeRejectsOversizeGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	// 9 MiB 明文，超过 8 MiB 硬上限；压缩后很小，模拟解压炸弹。
	if _, err := zw.Write([]byte(strings.Repeat("A", 9<<20))); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Decode("gzip", buf.Bytes(), false, false); err == nil {
		t.Fatal("expected oversize decoded body to be rejected")
	}
}

func TestDecodeAllowsSmallGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte("hello netsanitizer")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	out, used, err := Decode("gzip", buf.Bytes(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if used != "gzip" || string(out) != "hello netsanitizer" {
		t.Fatalf("unexpected decode result: used=%q out=%q", used, out)
	}
}
