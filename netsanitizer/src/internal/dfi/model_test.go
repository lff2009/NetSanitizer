package dfi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

func TestPriorModelVideoVsTiny(t *testing.T) {
	m := PriorModel()
	video := flow.Record{Proto: "tcp", ServerPort: 443, Bytes: 80 * 1024, DownBytes: 76 * 1024, DownPackets: 60, Packets: 70, DurationMS: 8000, Bursts: 4}
	_, f := Analyze(video)
	vp, _ := m.Probability(ModelFeatures(f, video))

	tiny := flow.Record{Proto: "tcp", ServerPort: 443, Bytes: 800, DownBytes: 400, DownPackets: 3, Packets: 6, DurationMS: 400, Bursts: 1}
	_, ft := Analyze(tiny)
	tp, _ := m.Probability(ModelFeatures(ft, tiny))

	if vp <= tp {
		t.Fatalf("video prob %.3f should exceed tiny %.3f", vp, tp)
	}
}

func TestTrainMovesPositiveUp(t *testing.T) {
	m := PriorModel()
	r := flow.Record{Proto: "tcp", ServerPort: 443, Bytes: 12 * 1024, DownBytes: 11 * 1024, Packets: 20, DownPackets: 18, DurationMS: 900, Bursts: 2}
	_, f := Analyze(r)
	x := ModelFeatures(f, r)
	before, _ := m.Probability(x)
	for i := 0; i < 20; i++ {
		m.Train(x, 1, "engine-block", 0.1)
	}
	after, _ := m.Probability(x)
	if after <= before {
		t.Fatalf("positive training should raise probability: %.3f -> %.3f", before, after)
	}
	if m.Positives != 20 || m.Samples != 20 {
		t.Fatalf("counters: %+v", m)
	}
}

func TestModelFeaturesV2UsesFirstPacketsAndFlowStructure(t *testing.T) {
	r := flow.Record{
		Proto:       "tcp",
		ServerPort:  443,
		DurationMS:  3000,
		Packets:     40,
		Bytes:       64 * 1024,
		UpPackets:   8,
		DownPackets: 32,
		UpBytes:     2 * 1024,
		DownBytes:   62 * 1024,
		Bursts:      4,
		DirSwitches: 8,
		MaxGapMS:    1800,
		TCPFlags:    flow.TCPFlags{SYN: 1, FIN: 1},
		PktLenBins:  [8]uint64{1, 2, 3, 4, 5, 6, 7, 8},
		IATBins:     [8]uint64{1, 1, 2, 2, 3, 3, 4, 4},
		FirstPackets: []flow.PacketSample{
			{Dir: "up", Len: 120, OffsetMS: 0},
			{Dir: "down", Len: 1200, OffsetMS: 10},
			{Dir: "down", Len: 900, OffsetMS: 20},
			{Dir: "up", Len: 100, OffsetMS: 40},
		},
	}
	_, f := Analyze(r)
	x := ModelFeatures(f, r)
	for _, key := range []string{
		"n:down_pkt_ratio", "n:dir_switch_rate", "n:max_gap", "n:burst_rate",
		"n:pkt_len_entropy", "n:iat_entropy", "n:first_down", "n:first_up",
		"n:first_down_pkts", "n:first_span", "n:first_burst", "n:syn_ratio",
	} {
		if _, ok := x[key]; !ok {
			t.Fatalf("missing feature %s: %+v", key, x)
		}
	}
	if x["n:first_down"] <= 0 || x["n:first_down"] >= 1 {
		t.Fatalf("first_down=%v, want between 0 and 1", x["n:first_down"])
	}
	if x["n:pkt_len_entropy"] <= 0 {
		t.Fatalf("packet length entropy should be positive")
	}
}

func TestHostLexicalFeatures(t *testing.T) {
	r := flow.Record{Proto: "tcp", ServerPort: 443, Bytes: 12 * 1024, DownBytes: 11 * 1024, Packets: 20, DownPackets: 18, DurationMS: 900, Bursts: 2}
	_, f := Analyze(r)

	ad := ModelFeaturesForHost(f, r, "v5-ex-reading-ad.qznovelvod.com")
	if ad["lx:tok:ad"] != 1 {
		t.Fatalf("ad token missing: %+v", ad)
	}
	if ad["lx:suffix:qznovelvod.com"] != 1 {
		t.Fatalf("suffix missing: %+v", ad)
	}
	if ad["lx:tok:video"] != 0 {
		t.Fatalf("ad host should not have video token: %+v", ad)
	}

	video := ModelFeaturesForHost(f, r, "v5-ex-reading-video-a.qznovelvod.com")
	if video["lx:tok:video"] != 1 || video["lx:tok:ad"] != 0 {
		t.Fatalf("video content host token mismatch: %+v", video)
	}
	if video["lx:suffix:qznovelvod.com"] != 1 {
		t.Fatalf("video suffix missing: %+v", video)
	}

	ads := ModelFeaturesForHost(f, r, "ads3-normal-lq.zijieapi.com")
	if ads["lx:tok:ads"] != 1 {
		t.Fatalf("ads3 prefix token missing: %+v", ads)
	}
	if ads["lx:suffix:zijieapi.com"] != 1 {
		t.Fatalf("zijieapi suffix missing: %+v", ads)
	}

	empty := ModelFeaturesForHost(f, r, "")
	if _, ok := empty["lx:tok:ad"]; ok {
		t.Fatalf("empty host should not add lexical features: %+v", empty)
	}
}

func TestTrainWeightedChangesModelLessThanFullWeight(t *testing.T) {
	x := map[string]float64{"n:down_ratio": 1}
	full := PriorModel()
	weak := PriorModel()
	full.TrainWeighted(x, 1, "heuristic-positive", 0.1, 1)
	weak.TrainWeighted(x, 1, "heuristic-positive", 0.1, 0.15)
	fp, _ := full.Probability(x)
	wp, _ := weak.Probability(x)
	if fp <= wp {
		t.Fatalf("full-weight positive should move more: full=%v weak=%v", fp, wp)
	}
}

func TestModelSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "model.json")
	m := PriorModel()
	m.Train(map[string]float64{"b:tcp443": 1, "n:down_ratio": 1}, 1, "test", 0.1)
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	n, err := LoadModel(path)
	if err != nil {
		t.Fatal(err)
	}
	if n.Samples != m.Samples || n.Weights["n:down_ratio"] == 0 {
		t.Fatalf("loaded model mismatch: %+v", n)
	}
}

func TestBlockedHostSuffix(t *testing.T) {
	blocked := map[string]bool{"ads.example.com": true, "tracker.example.net": true}
	host := "cdn.ads.example.com"
	for i := 0; i < len(host); i++ {
		if (i == 0 || host[i-1] == '.') && blocked[host[i:]] {
			return
		}
	}
	t.Fatal("suffix should match")
}
