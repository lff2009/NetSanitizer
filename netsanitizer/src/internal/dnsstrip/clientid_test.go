package dnsstrip

import (
	"net"
	"strings"
	"testing"
)

func buildEDNSQueryOptions(opts []byte) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00}
	msg = append(msg, be16(1)...) // qd
	msg = append(msg, be16(0)...) // an
	msg = append(msg, be16(0)...) // ns
	msg = append(msg, be16(1)...) // ar
	msg = append(msg, name("example.net")...)
	msg = append(msg, be16(1)...) // A
	msg = append(msg, be16(1)...) // IN
	msg = append(msg, 0x00)       // OPT owner root
	msg = append(msg, be16(typeOPT)...)
	msg = append(msg, be16(1232)...) // UDP size
	msg = append(msg, 0, 0, 0, 0)    // TTL
	msg = append(msg, be16(uint16(len(opts)))...)
	msg = append(msg, opts...)
	return msg
}

func buildEDNSQuery(extra []byte) []byte {
	mac := []byte{0xa8, 0xb8, 0xe0, 0x04, 0x1b, 0xb7}
	opts := be16(ednsOptionMAC)
	opts = append(opts, be16(uint16(len(mac)))...)
	opts = append(opts, mac...)
	opts = append(opts, extra...)
	return buildEDNSQueryOptions(opts)
}

func TestEDNSMACAndStrip(t *testing.T) {
	msg := buildEDNSQuery(nil)
	if got := ednsMAC(msg); got != "a8:b8:e0:04:1b:b7" {
		t.Fatalf("ednsMAC=%q", got)
	}
	clean, changed := stripEDNSMAC(msg)
	if !changed {
		t.Fatal("expected MAC option stripped")
	}
	if len(clean) != len(msg)-10 {
		t.Fatalf("length %d -> %d", len(msg), len(clean))
	}
	if strings.Contains(string(clean), "\xa8\xb8") {
		t.Fatal("MAC bytes still present")
	}
	if got := ednsMAC(clean); got != "" {
		t.Fatalf("ednsMAC after strip=%q", got)
	}
	if key := cacheKey(clean); key == "" {
		t.Fatal("clean query should be cacheable")
	}
}

func TestStripEDNSMACKeepsOtherOptions(t *testing.T) {
	extra := be16(8) // ECS
	extra = append(extra, be16(4)...)
	extra = append(extra, 192, 168, 10, 0)
	msg := buildEDNSQuery(extra)
	clean, changed := stripEDNSMAC(msg)
	if !changed {
		t.Fatal("expected MAC option stripped")
	}
	if got := ednsMAC(clean); got != "" {
		t.Fatalf("MAC still present: %q", got)
	}
	if !strings.Contains(string(clean), string(extra)) {
		t.Fatal("ECS option lost")
	}
	if len(clean) != len(msg)-10 {
		t.Fatalf("length %d -> %d", len(msg), len(clean))
	}
}

func TestPrepareRequestFallback(t *testing.T) {
	msg := buildEDNSQuery(nil)
	s := &Server{clients: newClientResolver()}
	clean, client := s.prepareRequest(msg, "127.0.0.1")
	if client == "127.0.0.1" || client == "" {
		t.Fatalf("client=%q, want MAC-derived label", client)
	}
	if ednsMAC(clean) != "" {
		t.Fatal("request still carries MAC")
	}
	// 直接来自 LAN 的查询不需要靠 MAC 还原，保留真实源 IP。
	_, client = s.prepareRequest(buildEDNSQuery(nil), "192.168.10.145")
	if client != "192.168.10.145" {
		t.Fatalf("direct client=%q", client)
	}
}

func TestNormalizeMAC(t *testing.T) {
	for _, in := range []string{"A8:B8:E0:04:1B:B7", "a8b8e0041bb7"} {
		if got := normalizeMAC(in); got != "a8:b8:e0:04:1b:b7" {
			t.Fatalf("%q -> %q", in, got)
		}
	}
	if got := normalizeMAC("00:00:00:00:00:00"); got != "" {
		t.Fatalf("zero MAC -> %q", got)
	}
	// 保证 net.HardwareAddr 的格式断言不是偶然。
	if hw, err := net.ParseMAC("a8:b8:e0:04:1b:b7"); err != nil || hw.String() != "a8:b8:e0:04:1b:b7" {
		t.Fatal("unexpected HardwareAddr formatting")
	}
}

func TestEDNSMACTextAndBase64(t *testing.T) {
	text := []byte("a8:b8:e0:04:1b:b7")
	opts := be16(ednsOptionMAC)
	opts = append(opts, be16(uint16(len(text)))...)
	opts = append(opts, text...)
	msg := buildEDNSQueryOptions(opts)
	if got := ednsMAC(msg); got != "a8:b8:e0:04:1b:b7" {
		t.Fatalf("text MAC=%q", got)
	}
}
