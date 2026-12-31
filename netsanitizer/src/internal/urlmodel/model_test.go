package urlmodel

import "testing"

func TestPriorSeparatesAdAndContent(t *testing.T) {
	m := Prior()
	ad, reasons := m.Probability("https://ads.example.com/ad/banner?adid=123&creative=9")
	if ad < 0.5 {
		t.Fatalf("ad url probability = %.3f, reasons=%v; want >= 0.5", ad, reasons)
	}
	video, _ := m.Probability("https://v.example.com/video/play/abc.mp4?sign=xx")
	if video >= 0.5 {
		t.Fatalf("video url probability = %.3f; want < 0.5", video)
	}
}

func TestTrainMovesProbability(t *testing.T) {
	m := Prior()
	u := "https://cdn.example.com/x/unknown-endpoint"
	before, _ := m.Probability(u)
	for i := 0; i < 20; i++ {
		m.Train(u, 1, "test-positive", 0.2, 3)
	}
	after, _ := m.Probability(u)
	if after <= before {
		t.Fatalf("train positive: before=%.3f after=%.3f", before, after)
	}
	for i := 0; i < 20; i++ {
		m.Train(u, 0, "test-negative", 0.2, 1)
	}
	down, _ := m.Probability(u)
	if down >= after {
		t.Fatalf("train negative: after=%.3f down=%.3f", after, down)
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/url-model.json"
	m := Prior()
	m.Train("https://ads.example.com/ad/1", 1, "test", 0.1, 2)
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Samples != 1 || got.Positives != 1 {
		t.Fatalf("loaded samples=%d positives=%d", got.Samples, got.Positives)
	}
	if got.Dim != DefaultDim {
		t.Fatalf("dim=%d", got.Dim)
	}
}
