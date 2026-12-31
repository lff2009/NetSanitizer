package dnsstrip

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func be16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func name(s string) []byte {
	var b []byte
	for _, part := range bytes.Split([]byte(s), []byte(".")) {
		if len(part) == 0 {
			continue
		}
		b = append(b, byte(len(part)))
		b = append(b, part...)
	}
	return append(b, 0)
}

func svcbParam(key uint16, val []byte) []byte {
	out := be16(key)
	out = append(out, be16(uint16(len(val)))...)
	return append(out, val...)
}

func buildResponse(rrType uint16, rdata []byte) []byte {
	msg := []byte{0x12, 0x34, 0x81, 0x80}
	msg = append(msg, be16(1)...) // qd
	msg = append(msg, be16(1)...) // an
	msg = append(msg, be16(0)...) // ns
	msg = append(msg, be16(0)...) // ar
	msg = append(msg, name("example.com")...)
	msg = append(msg, be16(65)...) // qtype HTTPS
	msg = append(msg, be16(1)...)  // qclass IN
	msg = append(msg, 0xC0, 0x0C)
	msg = append(msg, be16(rrType)...)
	msg = append(msg, be16(1)...)
	msg = append(msg, 0, 0, 0x1c, 0x20) // ttl 7200
	msg = append(msg, be16(uint16(len(rdata)))...)
	return append(msg, rdata...)
}

func TestStripECHRemovesParam(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}                           // priority=1, target=root
	rdata = append(rdata, svcbParam(1, []byte("h2"))...)        // alpn
	rdata = append(rdata, svcbParam(5, []byte{0, 1, 2, 3})...)  // ech
	rdata = append(rdata, svcbParam(4, []byte{10, 0, 0, 1})...) // ipv4hint
	msg := buildResponse(typeHTTPS, rdata)

	out, changed := StripECH(msg)
	if !changed {
		t.Fatal("expected ech stripped")
	}
	if binary.BigEndian.Uint16(out[6:8]) != 1 {
		t.Fatalf("answer count changed: %v", out[6:8])
	}
	// 新的 rdlength 应为原长度 - 8（key5: 2 字节 key + 2 字节 len + 4 字节值）
	rdlenPos := len(out) - 6 // 最后 4 字节 rdata 与 2 字节 rdlength 的相对位置不可靠，直接解析
	_ = rdlenPos
	var rdlen int
	// 从问题结尾解析：名称 + 4 + 答案名称(2) + 2 + 2 + 4
	qend := 12 + len(name("example.com")) + 4
	rdlen = int(binary.BigEndian.Uint16(out[qend+2+8 : qend+2+10]))
	rdataOut := out[qend+2+10:]
	if len(rdataOut) != rdlen {
		t.Fatalf("rdata length mismatch: %d vs %d", len(rdataOut), rdlen)
	}
	if bytes.Contains(rdataOut, []byte{0, 1, 2, 3}) {
		t.Fatalf("ech value still present: % x", rdataOut)
	}
	if !bytes.Contains(rdataOut, []byte("h2")) || !bytes.Contains(rdataOut, []byte{10, 0, 0, 1}) {
		t.Fatalf("other params lost: % x", rdataOut)
	}
}

func TestStripWithoutECHKeepsMessage(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}
	rdata = append(rdata, svcbParam(1, []byte("h2"))...)
	msg := buildResponse(typeHTTPS, rdata)
	out, changed := StripECH(msg)
	if changed {
		t.Fatal("should not change without ech")
	}
	if !bytes.Equal(out, msg) {
		t.Fatal("message altered")
	}
}

func TestStripIgnoresARecord(t *testing.T) {
	msg := buildResponse(1, []byte{10, 0, 0, 1})
	if _, changed := StripECH(msg); changed {
		t.Fatal("A record must not be touched")
	}
}

func TestStripMalformedReturnsOriginal(t *testing.T) {
	msg := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0x03}
	out, changed := StripECH(msg)
	if changed {
		t.Fatal("malformed message must not be rewritten")
	}
	if !bytes.Equal(out, msg) {
		t.Fatal("malformed message altered")
	}
}

func TestResponseHasECH(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}
	rdata = append(rdata, svcbParam(1, []byte("h2"))...)
	rdata = append(rdata, svcbParam(5, []byte{0, 1, 2, 3})...)
	if !responseHasECH(buildResponse(typeHTTPS, rdata)) {
		t.Fatal("ech record not detected")
	}
	plain := []byte{0x00, 0x01, 0x00}
	plain = append(plain, svcbParam(1, []byte("h2"))...)
	if responseHasECH(buildResponse(typeHTTPS, plain)) {
		t.Fatal("false positive on record without ech")
	}
}

func TestQuestionParse(t *testing.T) {
	req := buildQuery("api.bilibili.com", typeHTTPS)
	name, qtype, ok := question(req)
	if !ok || name != "api.bilibili.com" || qtype != typeHTTPS {
		t.Fatalf("question=%q type=%d ok=%v", name, qtype, ok)
	}
}

func TestECHInfoObserveLookup(t *testing.T) {
	e := newECHInfo()
	if _, known := e.Lookup("api.bilibili.com"); known {
		t.Fatal("empty registry must be unknown")
	}
	e.Observe("API.Bilibili.com.", false)
	if had, known := e.Lookup("api.bilibili.com"); !known || had {
		t.Fatalf("had=%v known=%v", had, known)
	}
	e.Observe("crypto.cloudflare.com", true)
	if had, known := e.Lookup("crypto.cloudflare.com"); !known || !had {
		t.Fatalf("had=%v known=%v", had, known)
	}
}

func TestStripALPNH3(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}
	rdata = append(rdata, svcbParam(1, []byte{2, 'h', '3', 2, 'h', '2'})...)
	rdata = append(rdata, svcbParam(4, []byte{10, 0, 0, 1})...)
	out, changed, alt := StripSvcParams(buildResponse(typeHTTPS, rdata))
	if !changed || !alt {
		t.Fatalf("alpn h3 not stripped: changed=%v alt=%v", changed, alt)
	}
	if bytes.Contains(out, []byte("h3")) {
		t.Fatalf("h3 still present: % x", out)
	}
	if !bytes.Contains(out, []byte{10, 0, 0, 1}) {
		t.Fatalf("ipv4hint lost: % x", out)
	}
}

func TestStripALPNKeepsH2Only(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}
	rdata = append(rdata, svcbParam(1, []byte{2, 'h', '2'})...)
	if _, changed, alt := StripSvcParams(buildResponse(typeHTTPS, rdata)); changed || alt {
		t.Fatal("h2-only alpn must be untouched")
	}
}

func TestStripECHKeepsH3ALPN(t *testing.T) {
	rdata := []byte{0x00, 0x01, 0x00}
	rdata = append(rdata, svcbParam(1, []byte{2, 'h', '3', 2, 'h', '2'})...)
	rdata = append(rdata, svcbParam(5, []byte{0, 1, 2, 3})...)
	out, changed, alt := StripSvcParamsOpt(buildResponse(typeHTTPS, rdata), false)
	if !changed || alt {
		t.Fatalf("ech should be stripped without alpn: changed=%v alt=%v", changed, alt)
	}
	if !bytes.Contains(out, []byte("h3")) {
		t.Fatalf("h3 alpn lost in H3 MITM mode: % x", out)
	}
	if bytes.Contains(out, []byte{0, 1, 2, 3}) {
		t.Fatalf("ech value still present: % x", out)
	}
}

func TestDoHNXDomain(t *testing.T) {
	req := buildQuery("dns.google", 1)
	out := nxdomain(req)
	if len(out) < 12 || out[3]&0x0F != 3 {
		t.Fatalf("not NXDOMAIN: % x", out)
	}
	if binary.BigEndian.Uint16(out[4:6]) != 1 || binary.BigEndian.Uint16(out[6:8]) != 0 {
		t.Fatalf("counts wrong: % x", out[4:12])
	}
	if _, qtype, ok := question(out); !ok || qtype != 1 {
		t.Fatalf("question lost: % x", out)
	}
}

func TestDoHHostMatch(t *testing.T) {
	s := New("", nil, nil)
	if !s.isDoH("dns.google") || !s.isDoH("foo.dns.google.") || !s.isDoH("use-application-dns.net") {
		t.Fatal("known DoH host not matched")
	}
	if s.isDoH("example.com") {
		t.Fatal("false positive")
	}
}

func TestCNAMEChain(t *testing.T) {
	// 构造：www.example.com CNAME edge.example.com CNAME ads.tracker.net
	msg := []byte{0x12, 0x34, 0x81, 0x80}
	msg = append(msg, be16(1)...)
	msg = append(msg, be16(2)...)
	msg = append(msg, be16(0)...)
	msg = append(msg, be16(0)...)
	msg = append(msg, name("www.example.com")...)
	msg = append(msg, be16(1)...)
	msg = append(msg, be16(1)...)
	add := func(owner, target string) {
		msg = append(msg, name(owner)...)
		msg = append(msg, be16(5)...)
		msg = append(msg, be16(1)...)
		msg = append(msg, 0, 0, 0, 0x3c)
		msg = append(msg, be16(uint16(len(name(target))))...)
		msg = append(msg, name(target)...)
	}
	add("www.example.com", "edge.example.com")
	add("edge.example.com", "ads.tracker.net")
	chain := cnameChain("www.example.com", msg)
	if len(chain) != 2 || chain[0] != "edge.example.com" || chain[1] != "ads.tracker.net" {
		t.Fatalf("chain = %v", chain)
	}
}
