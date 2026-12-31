//go:build linux

package flow

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestParseIPv4UDP(t *testing.T) {
	frame := make([]byte, 14+20+8)
	binary.BigEndian.PutUint16(frame[12:14], ethIPv4)
	frame[14] = 0x45
	binary.BigEndian.PutUint16(frame[16:18], 28)
	frame[23] = 17
	copy(frame[26:30], []byte{192, 168, 10, 145})
	copy(frame[30:34], []byte{203, 0, 1, 1})
	binary.BigEndian.PutUint16(frame[34:36], 5353)
	binary.BigEndian.PutUint16(frame[36:38], 53)
	binary.BigEndian.PutUint16(frame[38:40], 8)
	p, ok := parseFrame(frame, "br-lan", time.Unix(1, 0))
	if !ok {
		t.Fatal("parse failed")
	}
	if p.Family != 4 || p.Proto != 17 || p.Length != 28 {
		t.Fatalf("p=%+v", p)
	}
	if p.SrcPort != 5353 || p.DstPort != 53 {
		t.Fatalf("ports=%d/%d", p.SrcPort, p.DstPort)
	}
	if ipString(p.SrcIP, 4) != "192.168.10.145" {
		t.Fatalf("src=%s", ipString(p.SrcIP, 4))
	}
}

func TestIPStringIPv6Compressed(t *testing.T) {
	ip := net.ParseIP("2001:db8::1")
	var raw [16]byte
	copy(raw[:], ip.To16())
	if got := ipString(raw, 6); got != "2001:db8::1" {
		t.Fatalf("ipv6=%s", got)
	}
}

func TestParseVLAN(t *testing.T) {
	frame := make([]byte, 14+4+20+8)
	binary.BigEndian.PutUint16(frame[12:14], ethVLAN)
	binary.BigEndian.PutUint16(frame[16:18], ethIPv4)
	off := 18
	frame[off] = 0x45
	binary.BigEndian.PutUint16(frame[off+2:off+4], 28)
	frame[off+9] = 17
	copy(frame[off+12:off+16], []byte{10, 0, 0, 1})
	copy(frame[off+16:off+20], []byte{10, 0, 0, 2})
	l4 := off + 20
	binary.BigEndian.PutUint16(frame[l4:l4+2], 1234)
	binary.BigEndian.PutUint16(frame[l4+2:l4+4], 443)
	if p, ok := parseFrame(frame, "br-lan", time.Unix(1, 0)); !ok || p.Family != 4 {
		t.Fatalf("vlan parse ok=%v p=%+v", ok, p)
	}
}

func TestMulticastDetect(t *testing.T) {
	if !isMulticast(ip4(239, 255, 255, 250), 4) {
		t.Fatal("239.255.255.250 should be multicast")
	}
	if isMulticast(ip4(192, 168, 10, 145), 4) {
		t.Fatal("192.168.10.145 should not be multicast")
	}
	if !isMulticast([16]byte{0xff, 0x02}, 6) {
		t.Fatal("ff02:: should be multicast")
	}
	if isMulticast([16]byte{0x24, 0x09}, 6) {
		t.Fatal("2409:: should not be multicast")
	}
}
