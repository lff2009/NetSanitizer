package config

import "testing"

func TestEffectiveEngineMode(t *testing.T) {
	cases := []struct {
		name   string
		opts   map[string]string
		expect string
	}{
		{"legacy-go", map[string]string{"engine_mode": "go"}, "go"},
		{"legacy-rust-full", map[string]string{"engine_mode": "rust"}, "rust"},
		{"legacy-shadow", map[string]string{"engine_mode": "shadow"}, "shadow"},
		{"single-go", map[string]string{"arch_mode": "single", "engine_choice": "go"}, "go"},
		{"single-rust", map[string]string{"arch_mode": "single", "engine_choice": "rust"}, "go"},
		{"single-both", map[string]string{"arch_mode": "single", "engine_choice": "both"}, "go"},
		{"dual-go", map[string]string{"arch_mode": "dual", "engine_choice": "go"}, "shadow"},
		{"dual-rust", map[string]string{"arch_mode": "dual", "engine_choice": "rust"}, "go"},
		{"dual-both", map[string]string{"arch_mode": "dual", "engine_choice": "both"}, "rust"},
	}
	for _, c := range cases {
		got := effectiveEngineMode(section{opts: c.opts})
		if got != c.expect {
			t.Fatalf("%s: got %q want %q", c.name, got, c.expect)
		}
	}
}
