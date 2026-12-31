package dnsstrip

import (
	"reflect"
	"testing"
)

func TestParseUpstreams(t *testing.T) {
	got := parseUpstreams("223.5.5.5, 119.29.29.29:53;1.1.1.1#53\n8.8.8.8\t[2001:db8::1]:53 2001:db8::2")
	want := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53", "[2001:db8::1]:53", "[2001:db8::2]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseUpstreams = %#v, want %#v", got, want)
	}
	if dup := parseUpstreams("1.1.1.1 1.1.1.1:53 1.1.1.1#53"); len(dup) != 1 {
		t.Fatalf("dedupe failed: %#v", dup)
	}
	if bad := parseUpstreams("1.1.1.1:0 bad:port 8.8.8.8:70000"); len(bad) != 0 {
		t.Fatalf("invalid upstreams accepted: %#v", bad)
	}
}
