// netsanitizer-policy-ai 是策略候选的本地判断 CLI，不联网。
//
// 用法：
//
//	netsanitizer-policy-ai -store /etc/netsanitizer/policy-candidates.json judge <key>
//	netsanitizer-policy-ai -store /etc/netsanitizer/policy-candidates.json judgeall
//	netsanitizer-policy-ai -store /etc/netsanitizer/policy-candidates.json export
//	netsanitizer-policy-ai -model /etc/netsanitizer/policy-ai.json version
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/netsanitizer/netsanitizer/internal/policyai"
)

func main() {
	storePath := flag.String("store", "/etc/netsanitizer/policy-candidates.json", "policy store path")
	modelPath := flag.String("model", "/etc/netsanitizer/policy-ai.json", "local model config path")
	resultsPath := flag.String("results", "/etc/netsanitizer/policy-ai-results.json", "persisted AI result sidecar")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-store path] [-model path] [-results path] judge <key> | record <key> | recordall | judgeall | results | export | version\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	cmd := flag.Arg(0)
	if cmd == "" {
		flag.Usage()
		os.Exit(2)
	}

	cfg, cfgErr := policyai.LoadConfig(*modelPath)
	if cfgErr != nil {
		fmt.Fprintf(os.Stderr, "warning: %v (using built-in defaults)\n", cfgErr)
	}

	switch cmd {
	case "version":
		writeJSON(map[string]any{
			"ok":      true,
			"model":   cfg.Version,
			"backend": "linear-local",
			"store":   *storePath,
			"config":  *modelPath,
			"results": *resultsPath,
		})
	case "judge":
		key := flag.Arg(1)
		if key == "" {
			fail("missing key")
		}
		st, err := policyai.LoadStore(*storePath)
		if err != nil {
			fail(err.Error())
		}
		e, ok := st.Find(key)
		if !ok {
			fail("candidate not found: " + key)
		}
		writeJSON(map[string]any{"ok": true, "data": cfg.Judge(*e)})
	case "record":
		key := flag.Arg(1)
		if key == "" {
			fail("missing key")
		}
		st, err := policyai.LoadStore(*storePath)
		if err != nil {
			fail(err.Error())
		}
		e, ok := st.Find(key)
		if !ok {
			fail("candidate not found: " + key)
		}
		r := cfg.Judge(*e)
		rs, err := policyai.LoadResultStore(*resultsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: load results: %v\n", err)
		}
		rs.Put(r)
		if err := rs.Save(*resultsPath); err != nil {
			fail(err.Error())
		}
		writeJSON(map[string]any{"ok": true, "data": r, "results": *resultsPath})
	case "recordall":
		st, err := policyai.LoadStore(*storePath)
		if err != nil {
			fail(err.Error())
		}
		rs, err := policyai.LoadResultStore(*resultsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: load results: %v\n", err)
		}
		for _, e := range st.Entries {
			rs.Put(cfg.Judge(e))
		}
		if err := rs.Save(*resultsPath); err != nil {
			fail(err.Error())
		}
		writeJSON(map[string]any{
			"ok":         true,
			"total":      len(st.Entries),
			"results":    *resultsPath,
			"model":      cfg.Version,
			"updated_at": rs.UpdatedAt,
		})
	case "results":
		rs, err := policyai.LoadResultStore(*resultsPath)
		if err != nil {
			fail(err.Error())
		}
		writeJSON(rs)
	case "judgeall":
		st, err := policyai.LoadStore(*storePath)
		if err != nil {
			fail(err.Error())
		}
		results := make([]policyai.Result, 0, len(st.Entries))
		for _, e := range st.Entries {
			results = append(results, cfg.Judge(e))
		}
		writeJSON(map[string]any{
			"ok":      true,
			"model":   cfg.Version,
			"total":   len(results),
			"entries": results,
		})
	case "export":
		st, err := policyai.LoadStore(*storePath)
		if err != nil {
			fail(err.Error())
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		for _, e := range st.Entries {
			row := map[string]any{
				"entry":  e,
				"result": cfg.Judge(e),
				"label":  e.State,
				"model":  cfg.Version,
			}
			if err := enc.Encode(row); err != nil {
				fail(err.Error())
			}
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	writeJSON(map[string]any{"ok": false, "error": msg})
	os.Exit(1)
}
