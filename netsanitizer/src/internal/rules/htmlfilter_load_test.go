package rules

import (
	"os"
	"strings"
	"testing"
)

func TestHTMLFilterLoadFile(t *testing.T) {
	f, _ := os.CreateTemp("", "netsanitizer-html-*.txt")
	defer os.Remove(f.Name())
	f.WriteString(`httpbin.org$$p[tag-content="Moby"]` + "\n")
	f.Close()
	s := New()
	if err := s.LoadFile(f.Name()); err != nil {
		t.Fatal(err)
	}
	if s.CountHTML() != 1 {
		t.Fatalf("count=%d", s.CountHTML())
	}
	body := `<html><body><p>Moby-Dick</p></body></html>`
	out, n, ok := s.HTMLFilter("httpbin.org", body)
	if !ok || n != 1 || strings.Contains(out, "Moby") {
		t.Fatalf("ok=%v n=%d out=%s", ok, n, out)
	}
}
