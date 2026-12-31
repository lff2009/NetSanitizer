package dnsstrip

import (
	"encoding/binary"
	"testing"
	"time"
)

// buildA 造一条只有一条 A 记录的应答，用于验证坏 IP 判定。
func buildA(ip [4]byte) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(msg[6:8], 1) // ANCOUNT
	msg = append(msg, 0)                    // 根域名
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:2], typeA)
	binary.BigEndian.PutUint16(q[2:4], 1)
	msg = append(msg, q...)
	rr := make([]byte, 0, 16)
	rr = append(rr, 0xc0, 0x0c)           // 指针指向问题名
	rr = append(rr, 0, byte(typeA), 0, 1) // TYPE/CLASS
	rr = append(rr, 0, 0, 0, 60)          // TTL
	rr = append(rr, 0, 4)                 // RDLENGTH
	rr = append(rr, ip[:]...)             // RDATA
	return append(msg, rr...)
}

func TestNoteDialFailAndBadHit(t *testing.T) {
	host := "unit.test.badip"
	ip := "57.155.223.240"
	if badIPs(host) != nil {
		t.Fatalf("fresh host should have no bad ips")
	}
	NoteDialFail(host, ip)
	bad := badIPs(host)
	if !bad[ip] {
		t.Fatalf("bad ip not recorded: %v", bad)
	}
	if !msgHasBadIP(buildA([4]byte{57, 155, 223, 240}), bad) {
		t.Fatalf("answer containing bad ip not detected")
	}
	if msgHasBadIP(buildA([4]byte{20, 247, 166, 64}), bad) {
		t.Fatalf("good answer wrongly flagged")
	}
	// 只记录一次后 Again 不应重复堆积
	NoteDialFail(host, ip)
	if len(badIPs(host)) != 1 {
		t.Fatalf("duplicate note should not grow set")
	}
}

func TestBadIPExpiry(t *testing.T) {
	host := "unit.test.expire"
	NoteDialFail(host, "10.0.0.1")
	dialFails.mu.Lock()
	dialFails.byHost[host]["10.0.0.1"] = time.Now().Add(-time.Second)
	dialFails.mu.Unlock()
	if badIPs(host) != nil {
		t.Fatalf("expired bad ip should be dropped")
	}
}
