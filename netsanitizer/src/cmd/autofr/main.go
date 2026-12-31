// Command autofr 从 NetSanitizer 页面事件中挖出候选过滤规则。
//
// 它不是 AutoFR 论文里的完整浏览器回放 + 视觉破损判定，而是 NetSanitizer 的
// 离线候选层：只生成、排序和去重，不自动写入生产规则。候选必须经过
// rule_gate.py / 100 站点 canary 后才能进入 99-autofr.txt。
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type event struct {
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	Host   string `json:"host"`
	URL    string `json:"url"`
	Detail string `json:"detail"`
	Count  int    `json:"count"`
}

type candidate struct {
	Rule   string   `json:"rule"`
	Count  int      `json:"count"`
	Kinds  []string `json:"kinds,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

type report struct {
	Events     int         `json:"events"`
	Candidates []candidate `json:"candidates"`
	Skipped    []string    `json:"skipped_existing,omitempty"`
	Applied    bool        `json:"applied"`
	Output     string      `json:"output,omitempty"`
}

func main() {
	var (
		eventsPath = flag.String("events", "/tmp/netsanitizer-page-events.jsonl", "pageguard JSONL")
		rulesDir   = flag.String("rules-dir", "/etc/netsanitizer/rules.d", "existing rules.d")
		outJSON    = flag.String("out", "/tmp/netsanitizer-autofr.json", "report JSON")
		outRules   = flag.String("rules-out", "/tmp/netsanitizer-autofr.txt", "candidate rule file")
		apply      = flag.Bool("apply", false, "write candidates to rules-out (still not installed)")
		minCount   = flag.Int("min-count", 2, "minimum event count")
	)
	flag.Parse()

	seen := loadExistingRules(*rulesDir)
	evs := readEvents(*eventsPath)
	rep := report{Events: len(evs)}
	byRule := map[string]*candidate{}
	for _, ev := range evs {
		if ev.Host == "" {
			continue
		}
		for _, r := range rulesFor(ev) {
			if r == "" {
				continue
			}
			if _, ok := seen[r]; ok {
				rep.Skipped = appendUnique(rep.Skipped, r)
				continue
			}
			c := byRule[r]
			if c == nil {
				c = &candidate{Rule: r}
				byRule[r] = c
			}
			c.Count++
			c.Kinds = appendUnique(c.Kinds, ev.Type+"/"+ev.Kind)
			c.Hosts = appendUnique(c.Hosts, strings.ToLower(ev.Host))
			if ev.Detail != "" {
				c.Reason = ev.Detail
			}
		}
	}
	for _, c := range byRule {
		if c.Count >= *minCount {
			rep.Candidates = append(rep.Candidates, *c)
		}
	}
	sort.Slice(rep.Candidates, func(i, j int) bool {
		if rep.Candidates[i].Count == rep.Candidates[j].Count {
			return rep.Candidates[i].Rule < rep.Candidates[j].Rule
		}
		return rep.Candidates[i].Count > rep.Candidates[j].Count
	})
	if len(rep.Candidates) > 500 {
		rep.Candidates = rep.Candidates[:500]
	}

	if *apply {
		var b strings.Builder
		b.WriteString("! AutoFR 候选，需人工审核后再进入生产规则\n")
		for _, c := range rep.Candidates {
			b.WriteString(c.Rule)
			b.WriteByte('\n')
		}
		if err := os.MkdirAll(filepath.Dir(*outRules), 0o755); err == nil {
			if err := os.WriteFile(*outRules, []byte(b.String()), 0o644); err == nil {
				rep.Applied = true
				rep.Output = *outRules
			}
		}
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	_ = os.MkdirAll(filepath.Dir(*outJSON), 0o755)
	if err := os.WriteFile(*outJSON, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		os.Exit(1)
	}
	fmt.Printf("events=%d candidates=%d applied=%v report=%s\n", rep.Events, len(rep.Candidates), rep.Applied, *outJSON)
}

func readEvents(path string) []event {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 256*1024)
	for sc.Scan() {
		var ev event
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Host != "" {
			out = append(out, ev)
		}
	}
	return out
}

func loadExistingRules(dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if ln != "" && !strings.HasPrefix(ln, "!") && !strings.HasPrefix(ln, "#") {
				out[ln] = true
			}
		}
	}
	return out
}

func rulesFor(ev event) []string {
	pageHost := strings.ToLower(strings.TrimSpace(ev.Host))
	if pageHost == "" || ev.URL == "" {
		// 页面端行为事件没有子资源 URL，不能拿 page host 生成整域阻断，
		// 否则会把正常页面本身封掉。等浏览器回放层补齐后再做行为候选。
		return nil
	}
	u, err := url.Parse(ev.URL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	if path != "" && path != "/" && len(path) < 160 {
		return []string{"||" + host + path + "^"}
	}
	if host == pageHost {
		return nil
	}
	switch ev.Type + "/" + ev.Kind {
	case "anti/loader", "anti/global", "anti/blank":
		return []string{"||" + host + "^"}
	default:
		return nil
	}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
