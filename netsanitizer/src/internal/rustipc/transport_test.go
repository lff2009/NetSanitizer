package rustipc

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("{\"a\":1}\nsecond\r\n"), 16)
	got, err := ReadLine(r, MaxLine)
	if err != nil || string(got) != `{"a":1}` {
		t.Fatalf("line1 = %q err=%v", got, err)
	}
	got, err = ReadLine(r, MaxLine)
	if err != nil || string(got) != "second" {
		t.Fatalf("line2 = %q err=%v (CRLF should be stripped)", got, err)
	}
}

func TestReadLineLongFragment(t *testing.T) {
	// 单行远大于 bufio 缓冲，必须能跨多次 ReadSlice 拼起来。
	payload := strings.Repeat("x", 3<<20)
	r := bufio.NewReaderSize(strings.NewReader(payload+"\n"), 4096)
	got, err := ReadLine(r, MaxLine)
	if err != nil || len(got) != len(payload) {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestReadLineLimit(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("y", 100)+"\n"), 16)
	if _, err := ReadLine(r, 32); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("want ErrLineTooLong, got %v", err)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	body := []byte("hello frame")
	if err := WriteFrame(&buf, body); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadFrame(&buf, MaxFrame)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("frame=%q err=%v", got, err)
	}
}

func TestFrameTooLong(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, bytes.Repeat([]byte("z"), 100)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := ReadFrame(&buf, 32); !errors.Is(err, ErrFrameTooLong) {
		t.Fatalf("want ErrFrameTooLong, got %v", err)
	}
}

func TestDialTimeout(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "missing.sock")
	start := time.Now()
	if _, err := Dial(sock, 100*time.Millisecond); err == nil {
		t.Fatal("dial to missing socket should fail")
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("dial took too long: %s", el)
	}
}

func TestDialOK(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "ok.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	conn, err := Dial(sock, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	<-done
}
