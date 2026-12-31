package mitm

import (
	"context"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"github.com/netsanitizer/netsanitizer/internal/rustengine"
	"github.com/netsanitizer/netsanitizer/internal/semantic"
)

const (
	rustFailLimit      = 8
	rustCircuitBackoff = 5 * time.Second
)

func (s *Server) rustMode() bool {
	return s != nil && strings.EqualFold(s.cfg.EngineMode, "rust")
}

// rustUsable 是每请求的快速可用性判断：进程活着且熔断器未打开。
func (s *Server) rustUsable() bool {
	if s.rust == nil || !s.rust.Ready() {
		return false
	}
	if until := s.rustCircuitUntil.Load(); until > time.Now().UnixNano() {
		return false
	}
	return true
}

func (s *Server) rustOK(elapsed time.Duration) {
	s.rustFailStreak.Store(0)
	s.rustCircuitUntil.Store(0)
	if s.orch != nil {
		s.orch.Record(orchestrator.EngineRust, orchestrator.OutcomeOK, elapsed, "")
	}
}

func (s *Server) rustBad(op string, err error) {
	s.rustErrors.Add(1)
	if s.orch != nil {
		s.orch.Record(orchestrator.EngineRust, orchestrator.OutcomeError, 0, op+": "+err.Error())
	}
	n := s.rustFailStreak.Add(1)
	if n >= rustFailLimit {
		s.rustCircuitUntil.Store(time.Now().Add(rustCircuitBackoff).UnixNano())
	}
	s.log.Printf("rust %s failed (%d/%d): %v", op, n, rustFailLimit, err)
}

func (s *Server) rustTimeoutDuration(mult time.Duration) time.Duration {
	ms := s.cfg.EnginePrimaryTimeoutMS
	if ms <= 0 {
		ms = 150
	}
	d := time.Duration(ms) * time.Millisecond * mult
	if d < 20*time.Millisecond {
		d = 20 * time.Millisecond
	}
	return d
}

func (s *Server) rustTimeout(mult time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), s.rustTimeoutDuration(mult))
}

// rustTimeoutFrom 在响应体总预算内再套一层引擎超时：取两者更早的 deadline，
// 避免 YARA/语义/DASH 各自计时后叠加成超长尾延迟。
func (s *Server) rustTimeoutFrom(parent context.Context, mult time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	d := s.rustTimeoutDuration(mult)
	if deadline, ok := parent.Deadline(); ok {
		if remain := time.Until(deadline); remain < d {
			d = remain
		}
	}
	if d < 20*time.Millisecond {
		d = 20 * time.Millisecond
	}
	return context.WithTimeout(parent, d)
}

func resultFromRust(r rustengine.MatchResult) rules.Result {
	out := rules.Result{
		Block:          r.Block,
		Rule:           r.Rule,
		Engine:         "rust",
		Redirect:       r.Redirect,
		Cached:         r.Cached,
		RemoveParams:   r.RemoveParams,
		RemoveCookies:  r.RemoveCookies,
		RemoveReqHdr:   r.RemoveReqHeaders,
		RemoveRespHdr:  r.RemoveHeaders,
		SetRespHdr:     r.SetResponseHeaders,
		JSONPrune:      r.JSONPrune,
		CSP:            r.CSP,
		Permissions:    r.Permissions,
		InlineScript:   r.InlineScript,
		InlineFont:     r.InlineFont,
		StripSetCookie: r.StripSetCookie,
		SetCookieNames: r.SetCookieNames,
		WebRTC:         r.WebRTC,
	}
	if r.Replace != nil {
		out.Replace = &rules.Replace{Src: r.Replace.Src, Repl: r.Replace.Repl}
	}
	for _, spec := range r.HLS {
		if h, ok := rules.ParseHLSSpec(spec); ok {
			out.HLS = append(out.HLS, h)
		}
	}
	if r.URLTransform != nil {
		out.URLTransform = &rules.Replace{Src: r.URLTransform.Src, Repl: r.URLTransform.Repl}
	}
	return out
}

// matchRequest 在 rust 模式下先问 Rust；超时、异常或熔断时用 Go 规则集回退。
func (s *Server) matchRequest(rs *rules.Set, host, rawURL, dest, referer, method string) (rules.Result, bool) {
	if rs == nil {
		rs = s.rules.Load()
	}
	aliases := s.cnameAliases(host)
	// 纯域名阻断规则不需要进入 18 万条规则扫描，也不必等 Rust 回包。
	// QuickBlock 只接受 host 及其父域都无附加条件；命中阻断后才复核少量通用例外。
	if rs != nil {
		if src, ok := rs.QuickBlockAliases(host, rawURL, dest, referer, method, aliases); ok {
			s.quickBlocks.Add(1)
			return rules.Result{Block: true, Rule: src, Engine: "go-quick"}, false
		}
	}
	if s.rustMode() {
		if s.rustUsable() {
			start := time.Now()
			r, err := s.rust.MatchWithAliasesTimeout(host, rawURL, dest, referer, method, aliases, s.rustTimeoutDuration(1))
			if err == nil {
				s.rustOK(time.Since(start))
				s.rustMatchOK.Add(1)
				return resultFromRust(r), true
			}
			s.rustBad("match", err)
		}
		s.rustMatchFB.Add(1)
	}
	if rs == nil {
		return rules.Result{}, false
	}
	res := rs.MatchRequestAliases(host, rawURL, dest, referer, method, aliases)
	res.Engine = "go"
	return res, false
}

func (s *Server) cssFor(parent context.Context, rs *rules.Set, host string, maxBytes int) (string, int, bool) {
	if s.rustMode() {
		if s.rustUsable() {
			ctx, cancel := s.rustTimeoutFrom(parent, 3)
			defer cancel()
			start := time.Now()
			r, err := s.rust.CSS(ctx, host, maxBytes)
			if err == nil {
				s.rustOK(time.Since(start))
				s.rustCSSOK.Add(1)
				css, n := rules.SanitizeCSS(r.CSS, host)
				return css, n, true
			}
			s.rustBad("css", err)
		}
		s.rustCSSFB.Add(1)
	}
	if rs == nil {
		rs = s.rules.Load()
	}
	if rs == nil {
		return "", 0, false
	}
	css, n := rs.CSSFor(host, maxBytes)
	return css, n, false
}

// extendedFor 取扩展 CSS（#?#/#$?#）运行时；仅 Rust 侧支持，Go 回退为空。
func (s *Server) extendedFor(parent context.Context, host string, maxBytes int) (string, int) {
	if !s.rustMode() || !s.rustUsable() {
		return "", 0
	}
	ctx, cancel := s.rustTimeoutFrom(parent, 3)
	defer cancel()
	start := time.Now()
	r, err := s.rust.Extended(ctx, host, maxBytes)
	if err != nil {
		s.rustBad("extended", err)
		return "", 0
	}
	s.rustOK(time.Since(start))
	if r.JS == "" {
		return "", 0
	}
	// Rust 返回的 Count 是规则库里的扩展规则总数，不是本次真正下发的
	// 条数（extended_js 最多收集 300 条）。按运行时 JSON 里的规则项计数，
	// 避免 HIDE 日志把站点写成 4000+ 条而造成误判。
	return r.JS, strings.Count(r.JS, `"s":`)
}

// rewriteSemantic 在 rust 模式下由 Rust 主过滤 JSON；Go 第二引擎只在侧车不可用时回退。
func (s *Server) rewriteSemantic(host string, plain []byte, sem *semantic.Engine) (semantic.Result, bool) {
	return s.rewriteSemanticCtx(context.Background(), host, plain, sem)
}

// rewriteSemanticCtx 让语义改写共享响应体总预算。
func (s *Server) rewriteSemanticCtx(parent context.Context, host string, plain []byte, sem *semantic.Engine) (semantic.Result, bool) {
	if s.rustMode() {
		if s.rustUsable() {
			ctx, cancel := s.rustTimeoutFrom(parent, 4)
			defer cancel()
			start := time.Now()
			r, err := s.rust.Rewrite(ctx, host, string(plain))
			if err == nil {
				s.rustOK(time.Since(start))
				s.rustSemOK.Add(1)
				body := []byte(r.Body)
				if !r.Changed || len(body) == 0 {
					body = plain
				}
				cands := make([]semantic.Candidate, 0, len(r.Candidates))
				for _, c := range r.Candidates {
					cands = append(cands, semantic.Candidate{
						Path: c.Path, Score: c.Score, Reasons: c.Reasons, Action: c.Action,
					})
				}
				return semantic.Result{
					Body: body, Dropped: r.Dropped, Changed: r.Changed,
					Candidates: cands, Engine: "rust",
					Scanned: r.Scanned, MaxScore: r.MaxScore, TopPath: r.TopPath,
					TopReasons: r.TopReasons, Threshold: r.Threshold, Skip: r.Skip,
				}, true
			}
			s.rustBad("rewrite", err)
		}
		s.rustSemFB.Add(1)
	}
	if sem == nil {
		return semantic.Result{Body: plain, Engine: "go"}, false
	}
	return sem.Rewrite(host, plain), false
}
