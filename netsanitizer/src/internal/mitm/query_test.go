package mitm

import (
	"net/http"
	"net/url"
	"testing"
)

func TestApplyQueryFilter(t *testing.T) {
	u, _ := url.Parse("https://example.com/p?utm_source=a&id=7&utm_medium=b")
	applyQueryFilter(u, []string{"utm_source", "utm_medium"})
	if u.RawQuery != "id=7" {
		t.Fatalf("rawquery = %q", u.RawQuery)
	}

	u, _ = url.Parse("https://example.com/p?a=1&b=2&c=3")
	applyQueryFilter(u, []string{"~b"})
	if u.RawQuery != "b=2" {
		t.Fatalf("inverse rawquery = %q", u.RawQuery)
	}
}

func TestFilterCookieHeader(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "uid=1; sid=2; keep=3")
	filterCookieHeader(h, []string{"uid", "sid"})
	if got := h.Get("Cookie"); got != "keep=3" {
		t.Fatalf("cookie = %q", got)
	}

	h = http.Header{}
	h.Set("Cookie", "uid=1; sid=2")
	filterCookieHeader(h, []string{"~sid"})
	if got := h.Get("Cookie"); got != "sid=2" {
		t.Fatalf("inverse cookie = %q", got)
	}
}

func TestApplyQueryFilterAll(t *testing.T) {
	u, _ := url.Parse("https://example.com/p?a=1&b=2")
	applyQueryFilter(u, []string{"*"})
	if u.RawQuery != "" {
		t.Fatalf("wildcard rawquery = %q", u.RawQuery)
	}
	u, _ = url.Parse("https://example.com/p?a=1&b=2&c=3")
	applyQueryFilter(u, []string{"*", "~b"})
	if u.RawQuery != "b=2" {
		t.Fatalf("wildcard inverse rawquery = %q", u.RawQuery)
	}
	u, _ = url.Parse("https://example.com/p?utm_a=1&id=2&utm_b=3")
	applyQueryFilter(u, []string{"/^utm_/"})
	if u.RawQuery != "id=2" {
		t.Fatalf("regex rawquery = %q", u.RawQuery)
	}
}

func TestFilterCookieHeaderAllAndRegex(t *testing.T) {
	h := http.Header{}
	h.Set("Cookie", "uid=1; sid=2")
	filterCookieHeader(h, []string{"*"})
	if got := h.Get("Cookie"); got != "" {
		t.Fatalf("wildcard cookie = %q", got)
	}
	h = http.Header{}
	h.Set("Cookie", "uid=1; sid=2; keep=3")
	filterCookieHeader(h, []string{"/^u/"})
	if got := h.Get("Cookie"); got != "sid=2; keep=3" {
		t.Fatalf("regex cookie = %q", got)
	}
	h = http.Header{}
	h.Set("Cookie", "uid=1; sid=2")
	filterCookieHeader(h, []string{"*", "~sid"})
	if got := h.Get("Cookie"); got != "sid=2" {
		t.Fatalf("wildcard inverse cookie = %q", got)
	}
}
