package mitm

import "testing"

func TestJSONProbeMatch(t *testing.T) {
	cases := []struct {
		list, host string
		want       bool
	}{
		{"fqnovel.com", "api5-normal-sinfonlinea.fqnovel.com", true},
		{"fqnovel.com,qznovelvod.com", "v5-reading-video-a.qznovelvod.com", true},
		{"*.fqnovel.com", "fqnovel.com", true},
		{"fqnovel.com", "notfqnovel.com", false},
		{"", "api.fqnovel.com", false},
		{"*", "anything.example", true},
		{"133.7.9.1", "[::1]", false},
	}
	for _, c := range cases {
		if got := jsonProbeMatch(c.list, c.host); got != c.want {
			t.Fatalf("jsonProbeMatch(%q,%q)=%v want %v", c.list, c.host, got, c.want)
		}
	}
	if got := probeSafeName("v5-reading.video-a"); got != "v5-reading.video-a" {
		t.Fatalf("probeSafeName=%q", got)
	}
	if got := probeTopKeys([]byte(`{"b":1,"a":2}`), 5); got != "a|b" {
		t.Fatalf("probeTopKeys=%q", got)
	}
}
