package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	rulepkg "github.com/netsanitizer/netsanitizer/internal/rules"
)

const schema = "netsanitizer-rules-audit-v1"

type audit struct {
	Schema      string        `json:"schema"`
	GeneratedAt string        `json:"generated_at"`
	ElapsedMS   int64         `json:"elapsed_ms"`
	Source      sourceStats   `json:"source"`
	Duplicates  dupStats      `json:"duplicates"`
	Conflicts   conflictStats `json:"conflicts"`
	Expired     expiredStats  `json:"expired"`
	LogWindow   logStats      `json:"log_window"`
	Files       []fileStats   `json:"files"`
}

type sourceStats struct {
	Dir       string `json:"dir"`
	Files     int    `json:"files"`
	Lines     int    `json:"lines"`
	Rules     int    `json:"rules"`
	Unique    int    `json:"unique"`
	Cosmetic  int    `json:"cosmetic"`
	Network   int    `json:"network"`
	Allow     int    `json:"allow"`
	Regex     int    `json:"regex"`
	Hosts     int    `json:"hosts"`
	Skipped   int    `json:"skipped"`
	Malformed int    `json:"malformed"`

	PureModifier         int               `json:"pure_modifier"`
	AppScoped            int               `json:"app_scoped"`
	Unsupported          int               `json:"unsupported"`
	UnsupportedModifiers map[string]int    `json:"unsupported_modifiers"`
	ScriptletRules       int               `json:"scriptlet_rules"`
	ScriptletSupported   int               `json:"scriptlet_supported"`
	RawScriptRules       int    `json:"raw_script_rules"`
	HTMLFilterRules      int    `json:"html_filter_rules"`
	// Parser 是真实解析器（internal/rules）的统计。declared_* 是旧静态表的口径，
	// 两者曾经对不上（表里说支持、解析器实际丢弃），这里把差异显式化。
	Parser parserStats `json:"parser"`
}

type parserStats struct {
	Loaded   int      `json:"loaded"`
	Network  int      `json:"network"`
	Cosmetic int      `json:"cosmetic"`
	Rejected int      `json:"rejected"`
	Samples  []string `json:"rejected_samples"`
	Declared int      `json:"declared_unsupported"`
	AppScope string   `json:"app_scope"`
}

type dupStats struct {
	Groups  int       `json:"groups"`
	Entries int       `json:"entries"`
	Top     []dupItem `json:"top"`
}

type dupItem struct {
	Rule  string   `json:"rule"`
	Count int      `json:"count"`
	Files []string `json:"files"`
}

type conflictStats struct {
	Domains       int            `json:"domains"`        // 全局 host 级冲突（可执行）
	ScopedDomains int            `json:"scoped_domains"` // 仅 $domain/路径级冲突（非全局）
	Resolved      int            `json:"resolved"`       // 已被本地 $important 阻断压过的冲突
	Top           []conflictItem `json:"top"`
}

type conflictItem struct {
	Domain string `json:"domain"`
	Block  int    `json:"block"`
	Allow  int    `json:"allow"`
}

type expiredStats struct {
	Files int           `json:"files"`
	List  []expiredItem `json:"list"`
}

type expiredItem struct {
	File        string `json:"file"`
	ExpiresDays int    `json:"expires_days"`
	AgeDays     int    `json:"age_days"`
	StaleDays   int    `json:"stale_days"`
	MTime       string `json:"mtime"`
}

type logStats struct {
	Path          string  `json:"path"`
	Exists        bool    `json:"exists"`
	Bytes         int64   `json:"bytes"`
	StatsFiles    int     `json:"stats_files"`
	StatsRules    int     `json:"stats_rules"`
	HitRules      int     `json:"hit_rules"`
	CombinedRules int     `json:"combined_rules"`
	ActiveDomains int     `json:"active_domains"`
	UnhitDomains  int     `json:"unhit_domains"`
	UnhitRatio    float64 `json:"unhit_ratio"`
	CoveragePct   float64 `json:"coverage_pct"`
	Note          string  `json:"note"`
}

type fileStats struct {
	Name    string `json:"name"`
	Bytes   int64  `json:"bytes"`
	Lines   int    `json:"lines"`
	Rules   int    `json:"rules"`
	Expires string `json:"expires,omitempty"`
	MTime   string `json:"mtime"`
}

type dupMeta struct {
	Count int
	First string
	Files map[string]bool
}

type domainMeta struct {
	Block       int
	Allow       int
	ScopedBlock int
	ScopedAllow int
}

// conflictScope 区分全局 host 级规则与带 $domain=/路径的站点级例外。
// 旧审计把 "@@||ads.example.com/x$domain=a.com" 当成对 ads.example.com
// 的全局放行，导致 pagead2/imasdk 这类域名出现几百条假冲突。只有不带
// domain=/denyallow= 且不含路径的 host 规则才会真正和全局阻断互相覆盖。
func conflictScope(line, kind string) string {
	if kind != "network" && kind != "allow" {
		return ""
	}
	s := strings.ToLower(strings.TrimSpace(line))
	if strings.HasPrefix(s, "@@") {
		s = s[2:]
	}
	if !strings.HasPrefix(s, "||") {
		return "scoped"
	}
	body := s[2:]
	if i := strings.Index(body, "$"); i >= 0 {
		opts := body[i+1:]
		for _, scopedOpt := range []string{
			"domain=", "denyallow=", "app=", "to=", "from=", "method=",
			"third-party", "3p", "first-party", "1p",
			"generichide", "elemhide", "specifichide", "ghide", "ehide", "shide",
			"csp", "removeparam", "cookie", "header", "set-cookie", "permissions",
			"urltransform", "redirect", "replace", "jsonprune", "xmlprune",
			"inline-script", "inline-font", "webrtc", "badfilter",
		} {
			if strings.Contains(opts, scopedOpt) {
				return "scoped"
			}
		}
		body = body[:i]
	}
	if strings.Contains(body, "/") {
		return "scoped"
	}
	// host^*?query=... 这类规则把匹配限制在特定查询串，不是整站放行。
	if strings.Contains(body, "?") || (strings.Contains(body, "^") && strings.Contains(body, "*")) {
		return "scoped"
	}
	return "global"
}

var (
	reDomain  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*\.[a-z0-9][a-z0-9._-]*$`)
	reExpires = regexp.MustCompile(`(?i)expires\s*:\s*(\d+)\s*(day|days|d|天)`)
)

func domainFromABP(line string) string {
	s := line
	if strings.HasPrefix(s, "@@") {
		s = s[2:]
	}
	if !strings.HasPrefix(s, "||") {
		return ""
	}
	s = s[2:]
	for i, r := range s {
		if r == '^' || r == '/' || r == '$' || r == '|' || r == '*' {
			s = s[:i]
			break
		}
	}
	s = strings.TrimSpace(strings.ToLower(s))
	if reDomain.MatchString(s) {
		return s
	}
	return ""
}

func normalizeRule(line string) (key, kind, domain string) {
	s := strings.TrimSpace(strings.ToLower(line))
	if s == "" {
		return "", "", ""
	}
	if strings.HasPrefix(s, "##") || strings.HasPrefix(s, "#@#") || strings.HasPrefix(s, "#?#") || strings.HasPrefix(s, "#$#") || strings.HasPrefix(s, "#%#") || strings.HasPrefix(s, "#@$?#") {
		return s, "cosmetic", ""
	}
	if strings.HasPrefix(s, "!") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "[") {
		return "", "", ""
	}
	if strings.HasPrefix(s, "@@||") {
		return s, "allow", domainFromABP(s)
	}
	if strings.HasPrefix(s, "@@") {
		return s, "allow", ""
	}
	if strings.HasPrefix(s, "||") {
		return s, "network", domainFromABP(s)
	}
	if strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") {
		return s, "regex", ""
	}
	fields := strings.Fields(s)
	if len(fields) == 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::") {
		d := strings.TrimSuffix(fields[1], "^")
		if reDomain.MatchString(d) {
			return d, "hosts", d
		}
	}
	if reDomain.MatchString(s) {
		return s, "network", s
	}
	return s, "other", ""
}

func looksLikeOptionList(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	first := t
	if i := strings.IndexByte(first, ','); i >= 0 {
		first = first[:i]
	}
	if i := strings.IndexByte(first, '='); i >= 0 {
		first = first[:i]
	}
	first = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(first), "~"))
	if len(first) < 2 {
		return false
	}
	if !(first[0] >= 'a' && first[0] <= 'z' || first[0] >= 'A' && first[0] <= 'Z' ||
		first == "3p" || first == "1p") {
		return false
	}
	for _, r := range first {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func optionStart(line string) (int, string) {
	for i := 0; i < len(line); i++ {
		if line[i] != '$' {
			continue
		}
		if looksLikeOptionList(line[i+1:]) {
			return i, line[i+1:]
		}
	}
	return -1, ""
}

func splitOptionTokens(s string) []string {
	var out []string
	start := 0
	inRegex := false
	quote := byte(0)
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '/' {
			if inRegex {
				inRegex = false
				continue
			}
			j := i - 1
			for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
				j--
			}
			if j < 0 || s[j] == '=' || s[j] == ',' {
				inRegex = true
			}
			continue
		}
		if c == ',' && !inRegex {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func optionNames(opts string) []string {
	var out []string
	for _, raw := range splitOptionTokens(opts) {
		raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "~"))
		if raw == "" {
			continue
		}
		if i := strings.IndexByte(raw, '='); i >= 0 {
			raw = raw[:i]
		}
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			continue
		}
		if !(raw[0] >= 'a' && raw[0] <= 'z' || raw == "3p" || raw == "1p") {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func isPureModifier(line string) bool {
	s := strings.TrimSpace(strings.ToLower(line))
	return strings.HasPrefix(s, "$") || strings.HasPrefix(s, "@@$")
}

var supportedModifiers = map[string]bool{
	"third-party": true, "3p": true, "first-party": true, "1p": true,
	"important": true, "match-case": true, "domain": true, "from": true,
	"denyallow": true, "method": true, "replace": true, "redirect": true,
	"redirect-rule": true, "rewrite": true, "empty": true, "removeparam": true,
	"cookie": true, "header": true, "removeheader": true, "csp": true,
	"permissions": true, "urltransform": true, "mp4": true, "sni": true,
	"hls": true, "inline-script": true, "inline-font": true, "to": true,
	"stealth": true, "jsinject": true, "all": true, "set-cookie": true,
	"webrtc": true, "popup": true, "script": true, "image": true,
	"stylesheet": true, "font": true, "media": true, "object": true,
	"object-subrequest": true, "amp-ad": true, "amp-embed": true,
	"xmlhttprequest": true, "xhr": true, "subdocument": true, "document": true,
	"ping": true, "websocket": true, "other": true, "network": true,
	"content": true, "genericblock": true, "urlblock": true, "jsonprune": true,
	"badfilter": true, "elemhide": true, "generichide": true, "specify": true,
	"doc":      true,
	"popunder": false, "app": true, "dnstype": false, "amp-consent": false,
	"advertisement-module": false, "amp-addthis": false,
}

var supportedScriptlets = map[string]bool{
	"set-constant": true, "setconstant": true,
	"abort-on-property-read": true, "aopr": true,
	"abort-on-property-write": true, "aopw": true,
	"no-settimeout-if": true, "nosettimeout": true,
	"no-setinterval-if": true, "nosetinterval": true,
	"prevent-fetch": true, "no-fetch-if": true,
	"abort-current-script": true, "acis": true,
	"no-window-open-if":        true,
	"addeventlistener-defuser": true, "aeld": true,
	"remove-attr": true, "remove-class": true, "remove-node-text": true,
	"no-xhr-if": true, "set-cookie": true, "remove-cookie": true,
	"set-cookie-reload": true, "adjust-settimeout": true, "adjust-setinterval": true,
	"noeval-if": true, "set-local-storage-item": true, "set-session-storage-item": true,
	"set-attr": true, "no-requestanimationframe-if": true,
	"json-prune": true, "json-prune-fetch-response": true, "json-prune-xhr-response": true,
	"abort-on-stack-trace": true, "google-ima": true,
	"m3u-prune": true, "xml-prune": true, "set": true,
	"spoof-css": true, "href-sanitizer": true, "prevent-innerhtml": true,
	"nobab": true, "nofab": true, "prevent-refresh": true,
	"close-window": true, "trusted-click-element": true, "prevent-canvas": true,
	"disable-newtab-links": true,
}

func scriptletName(line string) string {
	low := strings.ToLower(line)
	i := strings.Index(low, "##+js(")
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(line[i+6:])
	rest = strings.TrimSuffix(rest, ")")
	if j := strings.IndexAny(rest, ","); j >= 0 {
		rest = rest[:j]
	}
	rest = strings.Trim(rest, `"'`)
	rest = strings.TrimSpace(rest)
	rest = strings.TrimSuffix(rest, ".js")
	return strings.ToLower(rest)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func main() {
	dir := flag.String("dir", "/etc/netsanitizer/rules.d", "rules source directory")
	logPath := flag.String("log", "/var/log/netsanitizer.log", "netsanitizer log path")
	statsGlob := flag.String("stats", "/etc/netsanitizer/stats-*.json", "persistent stats glob")
	outPath := flag.String("out", "/tmp/netsanitizer-rules-audit.json", "output JSON")
	dumpNet := flag.String("dump-net", "", "将计入 netCount 的网络规则原始行写入该文件（对拍 Rust 用）")
	dumpBlock := flag.String("dump-block", "", "将纯域名阻断表原始行写入该文件（对拍 Rust 用）")
	appScopeDrop := flag.Bool("app-scope-drop", false, "按旧口径整条丢弃 $app 规则（应与 uci netsanitizer.main.app_scope_drop 一致）")
	flag.Parse()
	rulepkg.SetAppScopeDrop(*appScopeDrop)

	start := time.Now()
	a := audit{Schema: schema, GeneratedAt: time.Now().Format(time.RFC3339)}
	a.Source.Dir = *dir
	a.Files = []fileStats{}
	a.Duplicates.Top = []dupItem{}
	a.Conflicts.Top = []conflictItem{}
	a.Expired.List = []expiredItem{}
	a.Source.UnsupportedModifiers = map[string]int{}

	rules := make(map[string]*dupMeta, 500000)
	domains := make(map[string]*domainMeta, 200000)
	important := make(map[string]bool, 1024)

	files, err := filepath.Glob(filepath.Join(*dir, "*.txt"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sort.Strings(files)
	for _, path := range files {
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() {
			continue
		}
		fs := fileStats{Name: filepath.Base(path), Bytes: fi.Size(), MTime: fi.ModTime().Format("2006-01-02 15:04")}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
		lineNo := 0
		expiresDays := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimPrefix(sc.Text(), "\ufeff")
			fs.Lines++
			a.Source.Lines++
			if expiresDays == 0 && lineNo <= 40 {
				if m := reExpires.FindStringSubmatch(line); len(m) >= 2 {
					fmt.Sscanf(m[1], "%d", &expiresDays)
				}
			}
			if strings.TrimSpace(line) == "" {
				continue
			}
			key, kind, domain := normalizeRule(line)
			if key == "" {
				continue
			}
			a.Source.Rules++
			fs.Rules++
			unsupportedRule := false
			if isPureModifier(line) {
				a.Source.PureModifier++
				unsupportedRule = true
			}
			lowLine := strings.ToLower(line)
			if name := scriptletName(line); name != "" {
				a.Source.ScriptletRules++
				if supportedScriptlets[name] {
					a.Source.ScriptletSupported++
				} else {
					a.Source.UnsupportedModifiers["scriptlet:"+name]++
					unsupportedRule = true
				}
			}
			if strings.Contains(lowLine, "#%#") {
				a.Source.RawScriptRules++
			}
			if strings.Contains(lowLine, "##^") || strings.Contains(lowLine, "$$") {
				a.Source.HTMLFilterRules++
				if strings.Contains(lowLine, "##^") {
					a.Source.UnsupportedModifiers["##^"]++
					unsupportedRule = true
				}
			}
			isCosmeticLine := strings.Contains(lowLine, "##+js(") || strings.Contains(lowLine, "#%#") ||
				strings.Contains(lowLine, "#$#") || strings.Contains(lowLine, "#?#") || strings.Contains(lowLine, "##^")
			if kind != "cosmetic" && kind != "hosts" && !isCosmeticLine {
				if i, opts := optionStart(line); i >= 0 {
					for _, name := range optionNames(opts) {
						if name == "app" {
							a.Source.AppScoped++
						}
						ok, known := supportedModifiers[name]
						if !known || !ok {
							a.Source.UnsupportedModifiers[name]++
							unsupportedRule = true
						}
					}
				}
			}
			if unsupportedRule {
				a.Source.Unsupported++
			}
			switch kind {
			case "cosmetic":
				a.Source.Cosmetic++
			case "network":
				a.Source.Network++
			case "allow":
				a.Source.Allow++
			case "regex":
				a.Source.Regex++
			case "hosts":
				a.Source.Hosts++
			}
			m := rules[key]
			if m == nil {
				rules[key] = &dupMeta{Count: 1, First: fs.Name}
			} else {
				m.Count++
				if m.Files == nil {
					m.Files = map[string]bool{m.First: true}
				}
				m.Files[fs.Name] = true
			}
			if domain != "" {
				d := domains[domain]
				if d == nil {
					d = &domainMeta{}
					domains[domain] = d
				}
				global := conflictScope(line, kind) == "global"
				if global && kind == "network" && strings.Contains(strings.ToLower(line), "$important") {
					// 本地 $important 阻断会压过订阅里的全局例外，冲突已被治理。
					important[domain] = true
				}
				switch {
				case kind == "allow" && global:
					d.Allow++
				case kind == "allow":
					d.ScopedAllow++
				case global:
					d.Block++
				default:
					d.ScopedBlock++
				}
			}
		}
		if err := sc.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "scan %s: %v\n", path, err)
		}
		f.Close()
		if expiresDays > 0 {
			fs.Expires = fmt.Sprintf("%d days", expiresDays)
			age := int(time.Since(fi.ModTime()).Hours() / 24)
			if age < 0 {
				age = 0
			}
			if age > expiresDays {
				a.Expired.Files++
				a.Expired.List = append(a.Expired.List, expiredItem{
					File: fs.Name, ExpiresDays: expiresDays, AgeDays: age,
					StaleDays: age - expiresDays, MTime: fs.MTime,
				})
			}
		}
		a.Source.Files++
		a.Source.Unique = len(rules)
		a.Files = append(a.Files, fs)
	}

	// 真实解析器统计：静态表只能表达"声明"，这里给出实际加载/丢弃口径。
	// 两者差异就是订阅里真正的语法损耗，用来对齐 Go / Rust 两套引擎。
	a.Source.Parser.Declared = a.Source.Unsupported
	a.Source.Parser.AppScope = "ignore-scope"
	if *appScopeDrop {
		a.Source.Parser.AppScope = "drop"
	}
	{
		ps := rulepkg.New()
		if err := ps.LoadDir(*dir); err == nil {
			ps.Finalize()
			a.Source.Parser.Loaded = ps.Count()
			a.Source.Parser.Network = ps.CountNet()
			a.Source.Parser.Cosmetic = ps.CountCSS()
			a.Source.Parser.Rejected = ps.CountRejected()
			a.Source.Parser.Samples = ps.RejectSamples()
			// 运行时 rules_rejected 与静态表口径一致化：以解析器为准。
			a.Source.Unsupported = ps.CountRejected()
			if *dumpNet != "" {
				_ = os.WriteFile(*dumpNet, []byte(strings.Join(ps.DumpNetRules(), "\n")+"\n"), 0644)
			}
			if *dumpBlock != "" {
				_ = os.WriteFile(*dumpBlock, []byte(strings.Join(ps.DumpBlockRules(), "\n")+"\n"), 0644)
			}
		} else {
			fmt.Fprintf(os.Stderr, "parser load %s: %v\n", *dir, err)
		}
	}

	for _, m := range rules {
		if m.Count > 1 {
			a.Duplicates.Groups++
			a.Duplicates.Entries += m.Count - 1
		}
	}
	for d, m := range domains {
		if important[d] && m.Block > 0 && m.Allow > 0 {
			a.Conflicts.Resolved++
			continue
		}
		global := m.Block > 0 && m.Allow > 0
		if global {
			a.Conflicts.Domains++
		} else if m.ScopedBlock > 0 && m.ScopedAllow > 0 {
			a.Conflicts.ScopedDomains++
		}
	}

	// Duplicate examples: sort by count desc, then rule text.
	type pair struct {
		K string
		M *dupMeta
	}
	ps := make([]pair, 0, a.Duplicates.Groups)
	for k, m := range rules {
		if m.Count > 1 {
			ps = append(ps, pair{k, m})
		}
	}
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].M.Count != ps[j].M.Count {
			return ps[i].M.Count > ps[j].M.Count
		}
		return ps[i].K < ps[j].K
	})
	for i := 0; i < len(ps) && i < 20; i++ {
		fs := []string{}
		for f := range ps[i].M.Files {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		a.Duplicates.Top = append(a.Duplicates.Top, dupItem{
			Rule: truncate(ps[i].K, 180), Count: ps[i].M.Count, Files: fs,
		})
	}

	// Conflicts: sort by total volume, then domain.
	type cpair struct {
		D string
		M *domainMeta
	}
	cs := make([]cpair, 0, a.Conflicts.Domains)
	for d, m := range domains {
		if important[d] {
			continue
		}
		if m.Block > 0 && m.Allow > 0 {
			cs = append(cs, cpair{d, m})
		}
	}
	sort.Slice(cs, func(i, j int) bool {
		ti := cs[i].M.Block + cs[i].M.Allow
		tj := cs[j].M.Block + cs[j].M.Allow
		if ti != tj {
			return ti > tj
		}
		return cs[i].D < cs[j].D
	})
	for i := 0; i < len(cs) && i < 20; i++ {
		a.Conflicts.Top = append(a.Conflicts.Top, conflictItem{
			Domain: cs[i].D, Block: cs[i].M.Block, Allow: cs[i].M.Allow,
		})
	}

	// Hit window: current log plus persistent daily stats (top-N capped).
	hitRules := map[string]bool{}
	hitDomains := map[string]bool{}
	a.LogWindow.Path = *logPath
	statsRuleSet := map[string]bool{}
	if sfiles, err := filepath.Glob(*statsGlob); err == nil {
		type statsDay struct {
			Rules map[string]int `json:"rules"`
		}
		type statsDoc struct {
			Days map[string]statsDay `json:"days"`
		}
		for _, sf := range sfiles {
			b, err := os.ReadFile(sf)
			if err != nil {
				continue
			}
			var doc statsDoc
			if json.Unmarshal(b, &doc) != nil {
				continue
			}
			a.LogWindow.StatsFiles++
			for _, day := range doc.Days {
				for rule := range day.Rules {
					statsRuleSet[rule] = true
				}
			}
		}
	}
	for rule := range statsRuleSet {
		hitRules[rule] = true
		if d := domainFromRule(rule); d != "" {
			hitDomains[d] = true
		}
	}
	a.LogWindow.StatsRules = len(statsRuleSet)
	if fi, err := os.Stat(*logPath); err == nil {
		a.LogWindow.Exists = true
		a.LogWindow.Bytes = fi.Size()
		f, err := os.Open(*logPath)
		if err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 256*1024), 2*1024*1024)
			for sc.Scan() {
				line := sc.Text()
				for _, marker := range []string{"rule=", "reason="} {
					idx := strings.Index(line, marker)
					if idx < 0 {
						continue
					}
					v := line[idx+len(marker):]
					if sp := strings.IndexAny(v, " \t"); sp >= 0 {
						v = v[:sp]
					}
					v = strings.TrimSpace(v)
					v = strings.TrimPrefix(v, "sni:")
					if v == "" || v == "rule-allow" || v == "dns" {
						continue
					}
					hitRules[v] = true
					if d := domainFromRule(v); d != "" {
						hitDomains[d] = true
					}
				}
			}
			f.Close()
		}
	}
	a.LogWindow.HitRules = len(hitRules)
	a.LogWindow.CombinedRules = len(hitRules)
	if a.LogWindow.CombinedRules == 0 {
		a.LogWindow.CombinedRules = len(statsRuleSet)
	}
	for d, m := range domains {
		if m.Block == 0 {
			continue
		}
		a.LogWindow.ActiveDomains++
		if !hitDomains[d] {
			a.LogWindow.UnhitDomains++
		}
	}
	if a.LogWindow.ActiveDomains > 0 {
		a.LogWindow.UnhitRatio = float64(a.LogWindow.UnhitDomains) * 100 / float64(a.LogWindow.ActiveDomains)
		a.LogWindow.CoveragePct = 100 - a.LogWindow.UnhitRatio
	}
	a.LogWindow.Note = "命中观测仅覆盖当前日志与每日 stats 的 top-N；未命中占比不能直接判定规则无效。"

	a.ElapsedMS = time.Since(start).Milliseconds()
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, append(b, '\n'), 0644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("rules=%d unique=%d dup_groups=%d dup_entries=%d conflicts=%d resolved=%d scoped_conflicts=%d expired=%d unhit=%d/%d\n",
		a.Source.Rules, a.Source.Unique, a.Duplicates.Groups, a.Duplicates.Entries,
		a.Conflicts.Domains, a.Conflicts.Resolved, a.Conflicts.ScopedDomains, a.Expired.Files, a.LogWindow.UnhitDomains, a.LogWindow.ActiveDomains)
}

func domainFromRule(v string) string {
	s := strings.TrimSpace(v)
	if strings.HasPrefix(s, "@@") {
		s = s[2:]
	}
	if strings.HasPrefix(s, "||") {
		s = s[2:]
	}
	for i, r := range s {
		if r == '^' || r == '/' || r == '$' || r == '|' || r == '*' {
			s = s[:i]
			break
		}
	}
	s = strings.TrimSpace(strings.ToLower(s))
	if reDomain.MatchString(s) {
		return s
	}
	return ""
}
