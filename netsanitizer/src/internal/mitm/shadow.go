package mitm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/config"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
	"github.com/netsanitizer/netsanitizer/internal/semantic"
)

// shadowEngine 在 shadow 模式下把同一请求同时交给 Go 和 Rust，只记录差异。
// 它不参与响应决策；sidecar 超时/崩溃只影响日志，不影响线上过滤。
type shadowEngine struct {
	cli    *rustengine.Client
	path   string
	sample uint64
	inst   int

	fileMu sync.Mutex
	file   *os.File

	seq      atomic.Uint64
	inflight atomic.Int32

	matches   atomic.Uint64
	matchDiff atomic.Uint64
	css       atomic.Uint64
	cssDiff   atomic.Uint64
	rewrites  atomic.Uint64
	rewDiff   atomic.Uint64
	errors    atomic.Uint64
	dropped   atomic.Uint64
}

type shadowStatus struct {
	Mode      string `json:"mode"`
	Path      string `json:"path"`
	Sample    uint64 `json:"sample"`
	Matches   uint64 `json:"matches"`
	MatchDiff uint64 `json:"match_diffs"`
	CSS       uint64 `json:"css"`
	CSSDiff   uint64 `json:"css_diffs"`
	Rewrites  uint64 `json:"rewrites"`
	RewDiff   uint64 `json:"rewrite_diffs"`
	Errors    uint64 `json:"errors"`
	Inflight  int32  `json:"inflight"`
	Dropped   uint64 `json:"dropped"`
}

func newShadow(cli *rustengine.Client, cfg *config.Runtime, instance int) *shadowEngine {
	if cli == nil {
		return nil
	}
	path := cfg.EngineShadowLog
	if path == "" {
		path = "/tmp/netsanitizer-shadow.jsonl"
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		_ = os.MkdirAll(dir, 0755)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil
	}
	sample := cfg.EngineShadowSample
	if sample <= 0 {
		sample = 1
	}
	return &shadowEngine{cli: cli, path: path, sample: uint64(sample), inst: instance, file: f}
}

func (s *shadowEngine) status() *shadowStatus {
	if s == nil {
		return nil
	}
	return &shadowStatus{
		Mode: "shadow", Path: s.path, Sample: s.sample,
		Matches: s.matches.Load(), MatchDiff: s.matchDiff.Load(),
		CSS: s.css.Load(), CSSDiff: s.cssDiff.Load(),
		Rewrites: s.rewrites.Load(), RewDiff: s.rewDiff.Load(),
		Errors: s.errors.Load(), Inflight: s.inflight.Load(),
		Dropped: s.dropped.Load(),
	}
}

func (s *shadowEngine) begin() bool {
	if s == nil || s.cli == nil {
		return false
	}
	n := s.seq.Add(1)
	if s.sample > 1 && n%s.sample != 0 {
		return false
	}
	if s.inflight.Add(1) > 64 {
		s.inflight.Add(-1)
		s.dropped.Add(1)
		return false
	}
	return true
}

func (s *shadowEngine) write(v any) {
	if s == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if s.file == nil {
		return
	}
	_, _ = s.file.Write(b)
	// 单文件超过 32MB 时滚动到 .1，避免长期 shadow 把 /tmp 写满。
	if n := s.seq.Load(); n%1024 == 0 {
		if st, err := s.file.Stat(); err == nil && st.Size() > 32<<20 {
			_ = s.file.Close()
			_ = os.Rename(s.path, s.path+".1")
			s.file, _ = os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		}
	}
}

func (s *shadowEngine) close() {
	if s == nil {
		return
	}
	s.fileMu.Lock()
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	s.fileMu.Unlock()
}

func normalStrings(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	return v
}

func matchEqual(g rules.Result, r rustengine.MatchResult) bool {
	if g.Block != r.Block || g.Rule != r.Rule || g.Redirect != r.Redirect {
		return false
	}
	// 阻断后响应不会下发，removeparam/CSP 等修饰不再有意义；只比较阻断结论。
	if g.Block {
		return true
	}
	return reflect.DeepEqual(normalStrings(g.RemoveParams), normalStrings(r.RemoveParams)) &&
		reflect.DeepEqual(normalStrings(g.RemoveCookies), normalStrings(r.RemoveCookies)) &&
		reflect.DeepEqual(normalStrings(g.RemoveRespHdr), normalStrings(r.RemoveHeaders)) &&
		g.CSP == r.CSP &&
		g.Permissions == r.Permissions &&
		g.InlineScript == r.InlineScript &&
		g.InlineFont == r.InlineFont &&
		g.StripSetCookie == r.StripSetCookie &&
		reflect.DeepEqual(normalStrings(g.SetCookieNames), normalStrings(r.SetCookieNames)) &&
		g.WebRTC == r.WebRTC
}

// Match 异步对比网络规则结果。shadow 调用永远不阻塞请求路径。
func (s *shadowEngine) Match(host, url, dest, referer, method string, g rules.Result) {
	if !s.begin() {
		return
	}
	go func() {
		defer s.inflight.Add(-1)
		s.matches.Add(1)
		r, err := s.cli.Match(context.Background(), host, url, dest, referer, method)
		if err != nil {
			s.errors.Add(1)
			s.write(map[string]any{
				"t": time.Now().Format(time.RFC3339Nano), "kind": "match", "instance": s.inst,
				"host": host, "url": url, "dest": dest, "error": err.Error(),
			})
			return
		}
		diff := !matchEqual(g, r)
		if diff {
			s.matchDiff.Add(1)
		}
		s.write(map[string]any{
			"t": time.Now().Format(time.RFC3339Nano), "kind": "match", "instance": s.inst,
			"host": host, "url": url, "dest": dest,
			"go_block": g.Block, "go_rule": g.Rule,
			"rust_block": r.Block, "rust_rule": r.Rule, "diff": diff,
			"go": g, "rust": r,
		})
	}()
}

// CSS 异步对比元素隐藏输出；只对已经生成 CSS 的页面调用，避免额外扫描。
func (s *shadowEngine) CSS(host, goCSS string, goCount, maxBytes int) {
	if !s.begin() {
		return
	}
	go func() {
		defer s.inflight.Add(-1)
		s.css.Add(1)
		r, err := s.cli.CSS(context.Background(), host, maxBytes)
		if err != nil {
			s.errors.Add(1)
			s.write(map[string]any{
				"t": time.Now().Format(time.RFC3339Nano), "kind": "css", "instance": s.inst,
				"host": host, "error": err.Error(),
			})
			return
		}
		diff := goCSS != r.CSS || goCount != r.Count
		if diff {
			s.cssDiff.Add(1)
		}
		s.write(map[string]any{
			"t": time.Now().Format(time.RFC3339Nano), "kind": "css", "instance": s.inst,
			"host": host, "go_count": goCount, "rust_count": r.Count,
			"go_bytes": len(goCSS), "rust_bytes": len(r.CSS), "diff": diff,
		})
	}()
}

func jsonEqual(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil {
		return reflect.DeepEqual(x, y)
	}
	return bytes.Equal(a, b)
}

// Rewrite 异步对比内容层结果。传入 Go 改写前的 plain body，Rust 使用同一份输入。
func (s *shadowEngine) Rewrite(host string, plain []byte, g semantic.Result) {
	if !s.begin() {
		return
	}
	body := append([]byte(nil), plain...)
	changed := g.Changed
	dropped := g.Dropped
	gb := g.Body
	if !changed || len(gb) == 0 {
		gb = body
	}
	go func() {
		defer s.inflight.Add(-1)
		s.rewrites.Add(1)
		r, err := s.cli.Rewrite(context.Background(), host, string(body))
		if err != nil {
			s.errors.Add(1)
			s.write(map[string]any{
				"t": time.Now().Format(time.RFC3339Nano), "kind": "rewrite", "instance": s.inst,
				"host": host, "error": err.Error(),
			})
			return
		}
		same := jsonEqual(gb, []byte(r.Body))
		diff := dropped != r.Dropped || changed != r.Changed || !same
		if diff {
			s.rewDiff.Add(1)
		}
		s.write(map[string]any{
			"t": time.Now().Format(time.RFC3339Nano), "kind": "rewrite", "instance": s.inst,
			"host": host, "go_dropped": dropped, "rust_dropped": r.Dropped,
			"go_changed": changed, "rust_changed": r.Changed,
			"body_equal": same, "go_bytes": len(gb), "rust_bytes": len(r.Body), "diff": diff,
		})
	}()
}

func (s *shadowEngine) String() string {
	if s == nil {
		return "off"
	}
	return fmt.Sprintf("shadow->%s", s.path)
}
