package semantic

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTrainFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "samples.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for i := 0; i < 60; i++ {
		_ = enc.Encode(Sample{
			Label: 1, Score: 0.9, Host: "example.com", Path: "$.data[0]", Source: "strong",
			Features: []string{"f:is_ad", "f:creative_id", "f:impression_id", "c:creative_impression"},
		})
		_ = enc.Encode(Sample{
			Label: 0, Score: 0.2, Host: "example.com", Path: "$.data[1]", Source: "negative",
			Features: []string{"g:stock", "k:title", "p:data"},
		})
	}
	_ = w.Flush()
	_ = f.Close()

	model, metrics, err := TrainFile(path, TrainOptions{
		Epochs: 25, LearningRate: 0.08, L2: 1e-4, Threshold: 0.85, Holdout: 0.2, Balance: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if metrics.Samples != 120 || metrics.Train == 0 || metrics.Holdout == 0 {
		t.Fatalf("metrics=%+v", metrics)
	}
	if model == nil || model.Weights == nil {
		t.Fatal("nil model")
	}
	if model.Weights["f:is_ad"] <= 0 {
		t.Fatalf("f:is_ad weight = %.3f", model.Weights["f:is_ad"])
	}
}
