// netsanitizer-match-diff 用同一批请求对拍 Go 与 Rust 的网络规则裁决。
// 退出码 1 表示存在阻断/放行语义差异，规则文本不同但裁决相同的样本单独统计。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/rules"
)

type Case struct {
	Host    string   `json:"host"`
	URL     string   `json:"url"`
	Dest    string   `json:"dest"`
	Referer string   `json:"referer"`
	Method  string   `json:"method"`
	CNames  []string `json:"cnames"`
}

type rustResult struct {
	Block     bool   `json:"block"`
	Rule      string `json:"rule"`
	Exception bool   `json:"exception"`
}

type Difference struct {
	Index     int          `json:"index"`
	Case      Case         `json:"case"`
	Kind      string       `json:"kind"`
	Go        rules.Result `json:"go"`
	Rust      rustResult   `json:"rust"`
	GoClass   string       `json:"go_class"`
	RustClass string       `json:"rust_class"`
}

type Report struct {
	Schema      string       `json:"schema"`
	GeneratedAt string       `json:"generated_at"`
	Total       int          `json:"total"`
	Mismatches  int          `json:"mismatches"`
	RuleDiffs   int          `json:"rule_diffs"`
	GoCacheHits int          `json:"go_cache_hits"`
	Differences []Difference `json:"differences,omitempty"`
}

func outcomeClass(block bool, rule string, exception bool) string {
	if block {
		return "block"
	}
	if exception || rule == "exception" {
		return "allow"
	}
	return "neutral"
}

func compareResult(goRes rules.Result, rustRes rustResult) (kind, goClass, rustClass string) {
	goClass = outcomeClass(goRes.Block, goRes.Rule, false)
	rustClass = outcomeClass(rustRes.Block, rustRes.Rule, rustRes.Exception)
	if goClass != rustClass {
		return "outcome", goClass, rustClass
	}
	if goRes.Block && goRes.Rule != rustRes.Rule {
		return "rule", goClass, rustClass
	}
	return "", goClass, rustClass
}

func main() {
	rulesDir := flag.String("rules", "/etc/netsanitizer/rules.d", "rules directory")
	rustBin := flag.String("rust", "/usr/bin/netsanitizer-engine", "Rust engine binary")
	casesPath := flag.String("cases", "", "JSON request cases")
	timeout := flag.Duration("timeout", 120*time.Second, "Rust batch timeout")
	flag.Parse()
	if strings.TrimSpace(*casesPath) == "" {
		fmt.Fprintln(os.Stderr, "-cases is required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*casesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read cases: %v\n", err)
		os.Exit(2)
	}
	var cases []Case
	if err := json.Unmarshal(data, &cases); err != nil {
		fmt.Fprintf(os.Stderr, "decode cases: %v\n", err)
		os.Exit(2)
	}
	rs := rules.New()
	if err := rs.LoadDir(*rulesDir); err != nil {
		fmt.Fprintf(os.Stderr, "load Go rules: %v\n", err)
		os.Exit(2)
	}
	rs.Finalize()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, *rustBin, "match-batch", "--rules", *rulesDir)
	cmd.Stdin = strings.NewReader(string(data))
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Rust match-batch: %v\n", err)
		os.Exit(2)
	}
	var rustOut []rustResult
	if err := json.Unmarshal(out, &rustOut); err != nil {
		fmt.Fprintf(os.Stderr, "decode Rust output: %v\n", err)
		os.Exit(2)
	}
	if len(rustOut) != len(cases) {
		fmt.Fprintf(os.Stderr, "result count Go=%d Rust=%d\n", len(cases), len(rustOut))
		os.Exit(2)
	}
	report := Report{Schema: "netsanitizer-match-diff-v1", GeneratedAt: time.Now().Format(time.RFC3339), Total: len(cases)}
	for i, c := range cases {
		goRes := rs.MatchRequestAliases(c.Host, c.URL, c.Dest, c.Referer, c.Method, c.CNames)
		if goRes.Cached {
			report.GoCacheHits++
		}
		kind, gc, rc := compareResult(goRes, rustOut[i])
		if kind == "" {
			continue
		}
		report.Differences = append(report.Differences, Difference{Index: i, Case: c, Kind: kind, Go: goRes, Rust: rustOut[i], GoClass: gc, RustClass: rc})
		if kind == "outcome" {
			report.Mismatches++
		} else {
			report.RuleDiffs++
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
	if report.Mismatches > 0 {
		os.Exit(1)
	}
}
