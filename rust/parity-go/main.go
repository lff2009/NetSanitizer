package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/semantic"
)

type request struct {
	Host    string `json:"host"`
	URL     string `json:"url"`
	Dest    string `json:"dest"`
	Referer string `json:"referer"`
	Method  string `json:"method"`
}

type semanticCase struct {
	Host   string          `json:"host"`
	Sites  []string        `json:"sites"`
	Mode   string          `json:"mode"`
	Body   json.RawMessage `json:"body"`
	Custom json.RawMessage `json:"custom"`
}

type input struct {
	RulesDir string         `json:"rules_dir"`
	Requests []request      `json:"requests"`
	Semantic *semanticCase  `json:"semantic"`
	CSSHosts []string       `json:"css_hosts"`
}

func main() {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		panic(err)
	}
	rs := rules.New()
	if err := rs.LoadDir(in.RulesDir); err != nil {
		panic(err)
	}
	out := map[string]interface{}{}
	var results []map[string]interface{}
	for _, r := range in.Requests {
		m := rs.MatchRequest(r.Host, r.URL, r.Dest, r.Referer, r.Method)
		results = append(results, map[string]interface{}{
			"block": m.Block, "rule": m.Rule,
			"redirect": m.Redirect, "remove_params": m.RemoveParams,
			"remove_cookies": m.RemoveCookies, "remove_headers": m.RemoveRespHdr,
			"csp": m.CSP, "permissions": m.Permissions,
			"inline_script": m.InlineScript, "inline_font": m.InlineFont,
			"strip_cookie": m.StripSetCookie, "webrtc": m.WebRTC,
		})
	}
	out["matches"] = results
	var css []map[string]interface{}
	for _, h := range in.CSSHosts {
		s, n := rs.CSSFor(h, 1536*1024)
		css = append(css, map[string]interface{}{"host": h, "count": n, "css": s})
	}
	out["css"] = css
	if in.Semantic != nil {
		var custom []semantic.CustomRule
		if len(in.Semantic.Custom) > 0 {
			c, err := semantic.ParseRules(in.Semantic.Custom)
			if err != nil {
				panic(err)
			}
			custom = c
		}
		mode := in.Semantic.Mode
		if mode == "" {
			mode = "shadow"
		}
		sem, err := semantic.NewConfigured(in.Semantic.Sites, mode, 0.85, "", "")
		if err != nil {
			panic(err)
		}
		if len(custom) > 0 {
			if err := sem.LoadCustom(custom); err != nil {
				panic(err)
			}
		}
		body, dropped, changed := sem.RewriteJSON(in.Semantic.Host, in.Semantic.Body)
		out["semantic"] = map[string]interface{}{
			"dropped": dropped, "changed": changed, "body": string(body),
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
