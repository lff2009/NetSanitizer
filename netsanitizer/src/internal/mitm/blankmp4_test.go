package mitm

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/rules"
)

func TestApplyURLTransform(t *testing.T) {
	u, _ := url.Parse("https://example.com/api/v1/video?id=1")
	rp := &rules.Replace{Src: `v1\/video`, Repl: "v2/video"}
	applyURLTransform(u, rp, "example.com")
	if got := u.String(); got != "https://example.com/api/v2/video?id=1" {
		t.Fatalf("unexpected url: %s", got)
	}
	// 跨主机改写应被拒绝
	u2, _ := url.Parse("https://example.com/a")
	applyURLTransform(u2, &rules.Replace{Src: `example\.com`, Repl: "evil.com"}, "example.com")
	if u2.Host != "example.com" {
		t.Fatalf("cross-host transform accepted: %s", u2)
	}
}

func TestFilterSetCookie(t *testing.T) {
	h := make(http.Header)
	h.Add("Set-Cookie", "foo=1; Path=/")
	h.Add("Set-Cookie", "bar=2; Path=/")
	filterSetCookie(h, []string{"foo"})
	if vv := h.Values("Set-Cookie"); len(vv) != 1 || vv[0][:4] != "bar=" {
		t.Fatalf("unexpected set-cookie: %v", vv)
	}
	h.Add("Set-Cookie", "foo=3; Path=/")
	filterSetCookie(h, nil)
	if len(h.Values("Set-Cookie")) != 0 {
		t.Fatalf("set-cookie not cleared: %v", h.Values("Set-Cookie"))
	}
}

func TestBlankMP4Decoded(t *testing.T) {
	if len(blankMP4) < 1000 {
		t.Fatalf("blank mp4 not decoded: %d bytes", len(blankMP4))
	}
	if string(blankMP4[4:8]) != "ftyp" {
		t.Fatalf("not an mp4: %q", blankMP4[:8])
	}
}
