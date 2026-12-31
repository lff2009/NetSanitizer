package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/policy"
	"github.com/netsanitizer/netsanitizer/internal/rules"
)

type ProbeRequest struct {
	URL     string `json:"url"`
	Client  string `json:"client"`
	Referer string `json:"referer"`
	Method  string `json:"method"`
	Dest    string `json:"dest"`
}

type ProbeResult struct {
	OK           bool   `json:"ok"`
	URL          string `json:"url"`
	Host         string `json:"host"`
	Client       string `json:"client"`
	PolicyAction string `json:"policy_action"`
	PolicyReason string `json:"policy_reason"`
	RuleBlocked  bool   `json:"rule_blocked"`
	Rule         string `json:"rule"`
	RuleSource   string `json:"rule_source"`
	Effective    string `json:"effective"`
	Summary      string `json:"summary"`
	Error        string `json:"error,omitempty"`
}

// runProbe 以离线方式加载当前快照/规则目录，回答“这个 URL 为什么会被拦”。
// 它只读规则与策略，不启动监听，也不写统计；供 LuCI 诊断页调用。
func runProbe(cfg *config.Runtime, req ProbeRequest, logger *log.Logger) {
	_ = logger
	res := ProbeResult{OK: true, URL: req.URL, Client: req.Client}
	defer func() {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	}()

	if strings.TrimSpace(req.URL) == "" {
		res.OK = false
		res.Error = "empty url"
		return
	}
	if !strings.Contains(req.URL, "://") {
		req.URL = "https://" + req.URL
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Hostname() == "" {
		res.OK = false
		res.Error = "invalid url"
		return
	}
	res.URL = req.URL
	res.Host = strings.ToLower(u.Hostname())
	if req.Method == "" {
		req.Method = "GET"
	}

	rs := rules.New()
	if err := rs.LoadSnapshot(cfg.RuleSnapshot); err != nil {
		_ = rs.LoadDir("/etc/netsanitizer/rules.d")
		rs.Finalize()
	} else {
		// 诊断请求每次新建规则集；不释放会按请求次数累积快照映射。
		defer rs.ReleaseSnapshot()
	}
	res.Rule = ""
	res.RuleBlocked = false
	m := rs.MatchRequest(res.Host, req.URL, req.Dest, req.Referer, req.Method)
	if m.Block {
		res.RuleBlocked = true
		res.Rule = m.Rule
		res.RuleSource = findRuleSource("/etc/netsanitizer/rules.d", m.Rule)
	} else if m.Rule != "" {
		res.Rule = m.Rule
		res.RuleSource = findRuleSource("/etc/netsanitizer/rules.d", m.Rule)
	}

	pol := policy.New(cfg.DecryptMode, cfg.Domains, cfg.Clients,
		cfg.PinningLearn, cfg.PinningThreshold, cfg.PassthroughTTL, cfg.PinningState)
	loadDomainList(pol, "/etc/netsanitizer/passthrough.list", "passthrough")
	loadDomainList(pol, "/etc/netsanitizer/decrypt.list", "decrypt")
	dec := pol.Decide(req.Client, res.Host)
	res.PolicyAction = dec.Action.String()
	res.PolicyReason = dec.Reason

	switch {
	case dec.Action == policy.Block:
		res.Effective = "block"
		res.Summary = "策略层阻断：" + dec.Reason
	case res.RuleBlocked:
		res.Effective = "block"
		res.Summary = "规则命中：" + m.Rule
		if res.RuleSource != "" {
			res.Summary += "（" + res.RuleSource + "）"
		}
	case dec.Action == policy.Passthrough:
		res.Effective = "passthrough"
		res.Summary = "策略直通，不解密：" + dec.Reason
	case dec.Action == policy.DecryptURL:
		res.Effective = "decrypt-url"
		res.Summary = "只做 URL 级过滤，不缓冲响应体"
	default:
		res.Effective = "decrypt"
		res.Summary = "会解密并进入内容管线"
	}
}

func findRuleSource(dir, rule string) string {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".list" {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		line := 0
		for sc.Scan() {
			line++
			if strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff")) == rule {
				f.Close()
				return fmt.Sprintf("%s:%d", e.Name(), line)
			}
		}
		f.Close()
	}
	return ""
}
