package dfi

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

func TestQUICVideoLike(t *testing.T) {
	r := flow.Record{
		Proto:       "udp",
		ServerPort:  443,
		DurationMS:  4000,
		Packets:     7,
		Bytes:       6505,
		DownBytes:   6505,
		DownPackets: 7,
		PktLenBins:  [8]uint64{0, 0, 0, 0, 0, 7, 0, 0},
		IATBins:     [8]uint64{0, 0, 0, 0, 0, 0, 5, 0},
		Bursts:      3,
	}
	res, f := Analyze(r)
	if res.Class != "quic-video" {
		t.Fatalf("class=%s want quic-video", res.Class)
	}
	if res.Score < 70 {
		t.Fatalf("score=%d want >=70", res.Score)
	}
	if f.DownRatio != 1 {
		t.Fatalf("down ratio=%v", f.DownRatio)
	}
}

func TestTCPVideoStream(t *testing.T) {
	r := flow.Record{
		Proto:       "tcp",
		ServerPort:  443,
		DurationMS:  3000,
		Packets:     150,
		Bytes:       120 * 1024,
		DownBytes:   110 * 1024,
		DownPackets: 100,
		PktLenBins:  [8]uint64{0, 0, 0, 0, 0, 100, 40, 10},
		IATBins:     [8]uint64{0, 0, 0, 0, 20, 20, 10, 0},
		Bursts:      4,
		TCPFlags:    flow.TCPFlags{SYN: 1, FIN: 1},
	}
	res, _ := Analyze(r)
	if res.Class != "video-stream" {
		t.Fatalf("class=%s want video-stream", res.Class)
	}
	if res.Score < 60 {
		t.Fatalf("score=%d want >=60", res.Score)
	}
}

func TestSmallWebFlowNotSuspicious(t *testing.T) {
	r := flow.Record{
		Proto:       "tcp",
		ServerPort:  443,
		DurationMS:  900,
		Packets:     30,
		Bytes:       8000,
		DownBytes:   5000,
		DownPackets: 20,
		PktLenBins:  [8]uint64{10, 8, 5, 4, 3, 0, 0, 0},
		IATBins:     [8]uint64{0, 5, 10, 10, 5, 0, 0, 0},
		Bursts:      2,
	}
	res, _ := Analyze(r)
	if res.Score >= 50 {
		t.Fatalf("score=%d want <50", res.Score)
	}
}

func TestZeroFlow(t *testing.T) {
	res, f := Analyze(flow.Record{})
	if res.Score != 0 {
		t.Fatalf("score=%d", res.Score)
	}
	if f.DownRatio != 0 || f.AvgPacket != 0 {
		t.Fatalf("unexpected features: %+v", f)
	}
}
