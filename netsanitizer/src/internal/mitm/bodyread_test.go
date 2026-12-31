package mitm

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestReadAllLimitHintMatchesLimitReader(t *testing.T) {
	src := strings.Repeat("abcdef", 200)
	for _, limit := range []int64{1, 7, 64, 1200, int64(len(src)), int64(len(src)) + 10} {
		got, err := readAllLimitHint(strings.NewReader(src), limit, 0)
		if err != nil {
			t.Fatalf("limit=%d: %v", limit, err)
		}
		want, _ := io.ReadAll(io.LimitReader(strings.NewReader(src), limit))
		if !bytes.Equal(got, want) {
			t.Fatalf("limit=%d got %d bytes want %d", limit, len(got), len(want))
		}
	}
}

func TestReadAllLimitHintStopsAtEOF(t *testing.T) {
	got, err := readAllLimitHint(strings.NewReader("short"), 4096, 512*1024)
	if err != nil || string(got) != "short" {
		t.Fatalf("got %q err=%v", got, err)
	}
}
