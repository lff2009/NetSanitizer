package flow

import (
	"testing"
	"time"
)

func tcpPacket(now time.Time, src, dst [16]byte, sport, dport uint16, flags byte, n uint32) Packet {
	return Packet{
		Time:     now,
		Iface:    "br-lan",
		Family:   4,
		SrcIP:    src,
		DstIP:    dst,
		SrcPort:  sport,
		DstPort:  dport,
		Proto:    6,
		Length:   n,
		TCPFlags: flags,
	}
}

func ip4(a, b, c, d byte) [16]byte {
	return [16]byte{a, b, c, d}
}

func TestTableDirectionsAndBins(t *testing.T) {
	cfg := Config{MaxFlows: 10, TCPIdle: time.Minute}
	tab := NewTable(cfg)
	client := ip4(192, 168, 10, 145)
	server := ip4(203, 0, 1, 1)
	t0 := time.Unix(1000, 0)
	tab.Add(tcpPacket(t0, client, server, 50000, 443, tcpSYN, 60))
	tab.Add(tcpPacket(t0.Add(2*time.Millisecond), server, client, 443, 50000, tcpSYN|tcpACK, 60))
	tab.Add(tcpPacket(t0.Add(20*time.Millisecond), client, server, 50000, 443, tcpACK, 1200))
	tab.Add(tcpPacket(t0.Add(25*time.Millisecond), server, client, 443, 50000, tcpACK, 1400))
	total, recs, _ := tab.Snapshot(10)
	if total != 1 || len(recs) != 1 {
		t.Fatalf("total=%d recs=%d", total, len(recs))
	}
	r := recs[0]
	if r.Client != "192.168.10.145" || r.Server != "203.0.1.1" {
		t.Fatalf("client/server = %s/%s", r.Client, r.Server)
	}
	if r.Packets != 4 || r.UpPackets != 2 || r.DownPackets != 2 {
		t.Fatalf("packets=%d up=%d down=%d", r.Packets, r.UpPackets, r.DownPackets)
	}
	if r.PktLenBins[0] != 2 || r.PktLenBins[5] != 1 || r.PktLenBins[6] != 1 {
		t.Fatalf("len bins = %v", r.PktLenBins)
	}
	if r.Bursts != 1 {
		t.Fatalf("bursts=%d", r.Bursts)
	}
}

func TestSynAckFirstSwapsClient(t *testing.T) {
	tab := NewTable(Config{MaxFlows: 10})
	server := ip4(10, 0, 0, 1)
	client := ip4(192, 168, 1, 2)
	t0 := time.Unix(2000, 0)
	tab.Add(tcpPacket(t0, server, client, 443, 50000, tcpSYN|tcpACK, 60))
	_, recs, _ := tab.Snapshot(1)
	if len(recs) != 1 {
		t.Fatal("no record")
	}
	if recs[0].Client != "192.168.1.2" || recs[0].Server != "10.0.0.1" {
		t.Fatalf("client/server = %s/%s", recs[0].Client, recs[0].Server)
	}
	if recs[0].UpPackets != 0 || recs[0].DownPackets != 1 {
		t.Fatalf("directions up=%d down=%d", recs[0].UpPackets, recs[0].DownPackets)
	}
}

func TestServerFirstUDPOrientation(t *testing.T) {
	tab := NewTable(Config{MaxFlows: 10})
	client := ip4(192, 168, 10, 145)
	server := ip4(203, 0, 1, 1)
	t0 := time.Unix(2500, 0)
	tab.Add(Packet{
		Time:    t0,
		Iface:   "br-lan",
		Family:  4,
		SrcIP:   server,
		DstIP:   client,
		SrcPort: 443,
		DstPort: 50000,
		Proto:   17,
		Length:  900,
		DstLAN:  true,
	})
	_, recs, _ := tab.Snapshot(1)
	if len(recs) != 1 {
		t.Fatal("no record")
	}
	if recs[0].Client != "192.168.10.145" || recs[0].Server != "203.0.1.1" {
		t.Fatalf("client/server = %s/%s", recs[0].Client, recs[0].Server)
	}
	if recs[0].UpPackets != 0 || recs[0].DownPackets != 1 {
		t.Fatalf("directions up=%d down=%d", recs[0].UpPackets, recs[0].DownPackets)
	}
}

func TestExpire(t *testing.T) {
	tab := NewTable(Config{MaxFlows: 10, TCPIdle: time.Minute})
	c := ip4(1, 2, 3, 4)
	s := ip4(5, 6, 7, 8)
	t0 := time.Unix(3000, 0)
	tab.Add(tcpPacket(t0, c, s, 1234, 443, tcpSYN, 60))
	closed := tab.Expire(t0.Add(2 * time.Minute))
	if len(closed) != 1 || closed[0].State != "closed" {
		t.Fatalf("closed=%v", closed)
	}
	if tab.Active() != 0 {
		t.Fatalf("active=%d", tab.Active())
	}
}

func TestSnapshotKeepsLargestAndOmitsSamples(t *testing.T) {
	tab := NewTable(Config{MaxFlows: 10, TCPIdle: time.Minute})
	c := ip4(192, 168, 10, 145)
	t0 := time.Unix(4000, 0)
	// 三条流分别 100/900/500 字节，Snapshot(2) 应保留 900 和 500。
	tab.Add(tcpPacket(t0, c, ip4(10, 0, 0, 1), 1001, 443, tcpACK, 100))
	tab.Add(tcpPacket(t0, c, ip4(10, 0, 0, 2), 1002, 443, tcpACK, 900))
	tab.Add(tcpPacket(t0, c, ip4(10, 0, 0, 3), 1003, 443, tcpACK, 500))
	total, recs, _ := tab.Snapshot(2)
	if total != 3 || len(recs) != 2 {
		t.Fatalf("total=%d recs=%d", total, len(recs))
	}
	if recs[0].Bytes != 900 || recs[1].Bytes != 500 {
		t.Fatalf("top bytes = %d/%d", recs[0].Bytes, recs[1].Bytes)
	}
	if len(recs[0].FirstPackets) != 0 {
		t.Fatalf("active snapshot should not carry first_packets: %d", len(recs[0].FirstPackets))
	}

	closed := tab.Expire(t0.Add(2 * time.Minute))
	if len(closed) != 3 {
		t.Fatalf("closed=%d", len(closed))
	}
	if len(closed[0].FirstPackets) == 0 {
		t.Fatalf("closed records should keep first_packets")
	}
}
