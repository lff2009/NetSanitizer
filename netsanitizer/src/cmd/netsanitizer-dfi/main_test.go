package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNarrowAdHost(t *testing.T) {
	yes := []string{
		"v13-reading-ad.qznovelvod.com",
		"v5-se-sjy-daily-reading-ad.qznovelvod.com",
		"p3-ad-sign.byteimg.com",
		"p26-orange-sign.byteimg.com",
		"ads3-normal-lq.zijieapi.com",
		"ads5-normal-lf.zijieapi.com",
	}
	for _, host := range yes {
		if !isNarrowAdHost(host) {
			t.Fatalf("want narrow ad host: %s", host)
		}
	}
	no := []string{
		"v5-ex-reading-video-a.qznovelvod.com",
		"v5-gzb2-reading-video.qznovelvod.com",
		"p6-novel-sign.byteimg.com",
		"p3-sign.byteimg.com",
		"ads-normal.zijieapi.com",
	}
	for _, host := range no {
		if isNarrowAdHost(host) {
			t.Fatalf("content host must not match: %s", host)
		}
	}
}

func TestDFIAdHostLexicalGate(t *testing.T) {
	yes := []string{
		"v5-se-sjy-daily-reading-ad.qznovelvod.com",
		"ads3-normal-lq.zijieapi.com",
		"ad.doubleclick.net",
		"tracker.ads.example.com",
	}
	for _, host := range yes {
		if !isDFIAdHost(host) {
			t.Fatalf("want ad host: %s", host)
		}
	}
	no := []string{
		"dns.alidns.com",
		"imapi-oth.zijieapi.com",
		"cloudap-ecs.gravityzone.bitdefender.com",
		"api5-normal-lq.doubao.com",
		"v5-gzb2-reading-video.qznovelvod.com",
		"connectivitycheck.platform.hicloud.com",
		"v95-se-zjwztc-reading-video-a.qznovelvod.com",
	}
	for _, host := range no {
		if isDFIAdHost(host) {
			t.Fatalf("normal host must not match: %s", host)
		}
	}
}

func TestUnsafeAssocHost(t *testing.T) {
	cases := []struct {
		candidate string
		content   string
		want      bool
	}{
		{"ads.example.com", "video.example.com", false},
		{"ads.example.com", "ads.example.com", true},
		{"example.com", "video.example.com", true},
		{"video.example.com", "example.com", false},
		{"", "video.example.com", true},
	}
	for _, c := range cases {
		if got := unsafeAssocHost(c.candidate, c.content); got != c.want {
			t.Fatalf("unsafeAssocHost(%q,%q)=%v, want %v", c.candidate, c.content, got, c.want)
		}
	}
}

func TestLoadLabelsMergesQUICSNI(t *testing.T) {
	dir := t.TempDir()
	dns := filepath.Join(dir, "dns-map.json")
	quic := filepath.Join(dir, "quic-sni.json")
	if err := os.WriteFile(dns, []byte(`{"hosts":{"video.example.com":["203.0.113.9"]}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(quic, []byte(`{"hosts":{"203.0.113.9":["quic-ad.example.com"],"198.51.100.7":["quic-video.example.com"]}}`), 0644); err != nil {
		t.Fatal(err)
	}
	l := loadLabels("", dns, quic, "")
	got := l.hostsFor("203.0.113.9")
	if len(got) != 2 || got[0] != "video.example.com" || got[1] != "quic-ad.example.com" {
		t.Fatalf("merged hosts=%v", got)
	}
	if got := l.hostsFor("198.51.100.7"); len(got) != 1 || got[0] != "quic-video.example.com" {
		t.Fatalf("quic-only hosts=%v", got)
	}
}
