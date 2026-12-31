package dfi

import "testing"

func TestShouldRetune(t *testing.T) {
	base := Metrics{Samples: 300, Positives: 60, Precision: 0.86, Recall: 0.60, F1: 0.705, Accuracy: 0.90}
	cases := []struct {
		name       string
		cur, cand  Metrics
		current    float64
		threshold  float64
		minSamples uint64
		precision  float64
		ok         bool
	}{
		{"clear gain", base, Metrics{Samples: 300, Precision: 0.88, Recall: 0.75, F1: 0.81, Accuracy: 0.91}, 0.85, 0.72, 100, 0.85, true},
		{"tiny gain", base, Metrics{Samples: 300, Precision: 0.87, Recall: 0.62, F1: 0.72, Accuracy: 0.90}, 0.85, 0.80, 100, 0.85, false},
		{"precision floor", base, Metrics{Samples: 300, Precision: 0.70, Recall: 0.95, F1: 0.81, Accuracy: 0.85}, 0.85, 0.60, 100, 0.85, false},
		{"floor active", Metrics{Samples: 300, F1: 0.70, PositiveFloorActive: true}, Metrics{Samples: 300, F1: 0.85}, 0.85, 0.7, 100, 0.85, false},
		{"few samples", Metrics{Samples: 40, F1: 0.4}, Metrics{Samples: 40, F1: 0.9, Precision: 0.95}, 0.85, 0.7, 100, 0.85, false},
		{"too small move", base, Metrics{Samples: 300, Precision: 0.95, F1: 0.95}, 0.85, 0.84, 100, 0.85, false},
		{"unsafe high", base, Metrics{Samples: 300, Precision: 0.99, F1: 0.99}, 0.85, 0.97, 100, 0.85, false},
		{"unsafe low", base, Metrics{Samples: 300, Precision: 0.99, F1: 0.99}, 0.85, 0.005, 100, 0.85, false},
		// 概率未校准的模型会落在远低于 0.5 的切点上，只要该切点精度达标就允许移动。
		{"low but safe", base, Metrics{Samples: 300, Precision: 0.88, Recall: 0.80, F1: 0.84, Accuracy: 0.90}, 0.85, 0.09, 100, 0.85, true},
	}
	for _, c := range cases {
		got := ShouldRetune(c.cur, c.cand, c.current, c.threshold, c.minSamples, c.precision, DefaultRetuneGain)
		if got != c.ok {
			t.Fatalf("%s: got %v want %v (cur f1 %.3f cand f1 %.3f prec %.3f)", c.name, got, c.ok, c.cur.F1, c.cand.F1, c.cand.Precision)
		}
	}
}
