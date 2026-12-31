package mitm

// Go 动作委派服务：Rust 主边缘已经负责 TLS/HTTP、网络阻断和常用动作，
// 这里只把 Rust 尚未执行的内容/策略动作交给 Go：
//   $replace、$urltransform、$jsonprune、HTMLFilter/DOMClean、WebRTC、
//   #%# 裸脚本、页面选择助手、第三方 Cookie、页面级 page flags。
//
// 协议是 Unix socket 上的长度前缀 JSON，避免在 N100 上再跑一层 HTTP。
// Rust 不在时 Go 仍是完整边缘，不依赖本服务。

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/cross"
	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
	"github.com/netsanitizer/netsanitizer/internal/rules"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
)

const (
	goActionMaxBody = 1536 * 1024
	goActionVersion = 1
)

type goActionRequest struct {
	Cmd         string `json:"cmd"`
	Host        string `json:"host"`
	URL         string `json:"url"`
	Method      string `json:"method"`
	Dest        string `json:"dest"`
	Referer     string `json:"referer"`
	PageHost    string `json:"page_host"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	// BodyB64 是二进制安全的正文通道：GBK/Shift-JIS 这类非 UTF-8 页面
	// 放进 JSON 字符串会被替换成 U+FFFD（整页中文变乱码），所以走 base64。
	BodyB64      string `json:"body_b64"`
	Cookie       string `json:"cookie"`
	SecFetchSite string `json:"sec_fetch_site"`
	Status       int    `json:"status"`
	// ViaRust 表示请求来自 Rust 主边缘。页面端脚本（选择助手、WebRTC）由 Rust
	// 自己注入，Go 只负责内容动作；否则同一页面会出现两份助手脚本，且 Go 生成的
	// token 会覆盖 Rust 的那份，导致页面保存规则必然 403。
	ViaRust bool `json:"via_rust"`
	// 页面端事件 / 潜在模型信号由 Rust 主边缘异步上报，用于补齐 Go 侧 cross 账本
	// （NoteExternal）与 pageguard 风险分；Rust 自己不维护跨引擎账本。
	PageType    string  `json:"page_type"`
	PageKind    string  `json:"page_kind"`
	PageDetail  string  `json:"page_detail"`
	LatentScore float64 `json:"latent_score"`
	LatentMode  string  `json:"latent_mode"`
	LatentModel string  `json:"latent_model"`
	LatentNote  string  `json:"latent_note"`
}

type goActionReply struct {
	OK             bool   `json:"ok"`
	Changed        bool   `json:"changed"`
	URL            string `json:"url,omitempty"`
	Cookie         string `json:"cookie,omitempty"`
	StripCookie    bool   `json:"strip_cookie,omitempty"`
	StripSetCookie bool   `json:"strip_set_cookie,omitempty"`
	Flags          uint8  `json:"flags,omitempty"`
	Body           string `json:"body,omitempty"`
	// BodyB64 只在正文不是合法 UTF-8（GBK 页面等）时返回，避免 JSON 字符串
	// 再次把中文换成 U+FFFD。
	BodyB64 string `json:"body_b64,omitempty"`
	// status
	Ready       bool     `json:"ready,omitempty"`
	PID         int      `json:"pid,omitempty"`
	Rules       int      `json:"rules,omitempty"`
	NetRules    int      `json:"net_rules,omitempty"`
	CSSRules    int      `json:"css_rules,omitempty"`
	Requests    uint64   `json:"requests,omitempty"`
	Rewrites    uint64   `json:"rewrites,omitempty"`
	Errors      uint64   `json:"errors,omitempty"`
	Started     int64    `json:"started,omitempty"`
	Socket      string   `json:"socket,omitempty"`
	Features    []string `json:"features,omitempty"`
	Block3P     bool     `json:"block_3p_cookies,omitempty"`
	RawScript   bool     `json:"raw_scriptlets,omitempty"`
	Assistant   bool     `json:"assistant,omitempty"`
	DOMClean    bool     `json:"dom_clean,omitempty"`
	HLSFilter   bool     `json:"hls_filter,omitempty"`
	Version     int      `json:"version,omitempty"`
	LastError   string   `json:"last_error,omitempty"`
	LastAction  string   `json:"last_action,omitempty"`
	LastAt      int64    `json:"last_at,omitempty"`
	ActionCalls uint64   `json:"action_calls,omitempty"`
	ActionFails uint64   `json:"action_fails,omitempty"`
}

func (s *Server) ServeGoActions(socket string, logger *log.Logger) error {
	if socket == "" {
		return nil
	}
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("go action listen %s: %w", socket, err)
	}
	_ = os.Chmod(socket, 0600)
	s.goActionSocket = socket
	s.goActionStarted.Store(time.Now().Unix())
	if logger != nil {
		logger.Printf("go action socket: %s (Rust 主边缘可委派内容动作)", socket)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serveGoActionConn(c)
	}
}

func (s *Server) serveGoActionConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 8*1024*1024 {
		return
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	var req goActionRequest
	if err := json.Unmarshal(buf, &req); err != nil {
		s.writeGoAction(c, goActionReply{OK: false, LastError: "bad json"})
		return
	}
	// status 只是 Rust 每 2 秒的健康轮询，不计入“委派次数”，也不覆盖最近动作。
	if req.Cmd != "status" && req.Cmd != "ping" {
		s.goActionCalls.Add(1)
		s.goActionLastAction.Store(req.Cmd)
		s.goActionLastAt.Store(time.Now().Unix())
	}
	reply := s.handleGoAction(&req)
	if !reply.OK {
		s.goActionFails.Add(1)
		if reply.LastError == "" {
			reply.LastError = "action failed"
		}
	}
	s.writeGoAction(c, reply)
}

func (s *Server) writeGoAction(c net.Conn, reply goActionReply) {
	b, err := json.Marshal(reply)
	if err != nil {
		return
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	_, _ = c.Write(hdr[:])
	_, _ = c.Write(b)
}

func (s *Server) handleGoAction(req *goActionRequest) goActionReply {
	switch req.Cmd {
	case "status", "ping":
		return s.goActionStatus(req.Cmd)
	case "request":
		return s.goActionRequest(req)
	case "response":
		return s.goActionResponse(req)
	case "page":
		return s.goActionPageSignal(req)
	case "latent":
		return s.goActionLatentSignal(req)
	default:
		return goActionReply{OK: false, LastError: "unknown cmd"}
	}
}

func goActionString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func (s *Server) goActionStatus(cmd string) goActionReply {
	rs := s.rules.Load()
	r := goActionReply{
		OK:          true,
		Ready:       true,
		PID:         os.Getpid(),
		Started:     s.goActionStarted.Load(),
		Socket:      s.goActionSocket,
		Version:     goActionVersion,
		Requests:    s.goActionCalls.Load(),
		Rewrites:    s.goActionRewrites.Load(),
		Errors:      s.goActionFails.Load(),
		ActionCalls: s.goActionCalls.Load(),
		ActionFails: s.goActionFails.Load(),
		LastAction:  goActionString(s.goActionLastAction.Load()),
		LastAt:      s.goActionLastAt.Load(),
		Block3P:     s.cfg.Block3PCookies,
		RawScript:   s.cfg.RawScriptlets,
		Assistant:   s.cfg.Assistant,
		DOMClean:    s.cfg.DOMClean,
		HLSFilter:   s.cfg.HLSFilter,
	}
	if rs != nil {
		r.Rules = rs.Count()
		r.NetRules = rs.CountNet()
		r.CSSRules = rs.CountCSS()
	}
	r.Features = []string{
		"$replace", "$urltransform", "$jsonprune", "HTMLFilter/DOMClean",
		"WebRTC", "#%# raw scriptlets", "assistant", "third-party cookies", "page flags",
	}
	if cmd == "ping" {
		r.Features = nil
	}
	return r
}

func (s *Server) goActionRequest(req *goActionRequest) goActionReply {
	rs := s.rules.Load()
	if rs == nil {
		return goActionReply{OK: false, LastError: "rules not loaded"}
	}
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	if host == "" && req.URL != "" {
		if u, err := url.Parse(req.URL); err == nil {
			host = strings.ToLower(u.Hostname())
		}
	}
	pageHost := strings.ToLower(strings.TrimSuffix(req.PageHost, "."))
	if pageHost == "" {
		pageHost = hostFromURL(req.Referer)
	}
	flags := rs.PageFlags(pageHost)
	match := rs.MatchRequest(host, req.URL, req.Dest, req.Referer, req.Method)

	outURL := req.URL
	if match.URLTransform != nil {
		if u, err := url.Parse(req.URL); err == nil {
			applyURLTransform(u, match.URLTransform, host)
			outURL = u.String()
		}
	}
	cookie := req.Cookie
	stripCookie := false
	if s.cfg.Block3PCookies && !s.allow3PCookie(host) && goCrossSite(req.SecFetchSite, req.Referer, host) {
		stripCookie = true
		cookie = ""
	} else if len(match.RemoveCookies) > 0 {
		h := http.Header{}
		if cookie != "" {
			h.Set("Cookie", cookie)
		}
		filterCookieHeader(h, match.RemoveCookies)
		cookie = h.Get("Cookie")
	}
	if outURL != req.URL || cookie != req.Cookie || stripCookie {
		s.goActionRewrites.Add(1)
	}
	return goActionReply{
		OK:          true,
		Changed:     outURL != req.URL || cookie != req.Cookie || stripCookie,
		URL:         outURL,
		Cookie:      cookie,
		StripCookie: stripCookie,
		Flags:       flags,
	}
}

func goCrossSite(site, referer, target string) bool {
	switch strings.ToLower(strings.TrimSpace(site)) {
	case "cross-site":
		return true
	case "same-origin", "same-site", "none":
		return false
	}
	ref := hostFromURL(referer)
	return ref != "" && !sameSite(ref, target)
}

func (s *Server) goActionResponse(req *goActionRequest) goActionReply {
	if len(req.Body) > goActionMaxBody {
		return goActionReply{OK: false, LastError: "body too large"}
	}
	rs := s.rules.Load()
	if rs == nil {
		return goActionReply{OK: false, LastError: "rules not loaded"}
	}
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	pageHost := strings.ToLower(strings.TrimSuffix(req.PageHost, "."))
	if pageHost == "" {
		pageHost = hostFromURL(req.Referer)
	}
	flags := rs.PageFlags(pageHost)
	match := rs.MatchRequest(host, req.URL, req.Dest, req.Referer, req.Method)
	raw := []byte(req.Body)
	if req.BodyB64 != "" {
		if b, err := base64.StdEncoding.DecodeString(req.BodyB64); err == nil {
			raw = b
		}
	}
	// 非 UTF-8 页面（GBK 论坛站等）先按 Content-Type 的 charset 解成 UTF-8 再
	// 处理，返回前按原编码写回。否则 x/net/html 的 parse/render 会把每个中文
	// 字节换成 U+FFFD，浏览器按 gbk 解码就是整页乱码。
	enc := textCharset(req.ContentType)
	text := string(raw)
	if enc != nil {
		if decoded, err := enc.NewDecoder().String(text); err == nil {
			text = decoded
		} else {
			enc = nil
		}
	}
	out := []byte(text)
	changed := false
	// hideSelectors 收集侧车“命中广告但内容太重、改判 CSS 隐藏”的容器选择器，
	// 物理删除优先，删不掉的在页面里补一条隐藏规则。
	var hideSelectors []string
	// sideRemoved / rulesRemoved 用于把净化动作写进「最近拦截」：
	// 线上流量由 Rust 边缘接管、内容动作全委派到这里，mitm.go 的 noteHTML
	// 只在 Go 自己收流量时才执行，不补记的话界面上永远看不到删除动作。
	var sideRemoved int
	var rulesRemoved int
	// 侧车已经判定的跳过原因（hydration / non-utf8 …），用于避免 Go 兜底重复计数。
	var sideSkipReason string

	ct := strings.ToLower(req.ContentType)
	isHTML := strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml")
	isJSON := strings.Contains(ct, "application/json") || strings.Contains(ct, "+json")

	if isHTML && flags&rules.PageContentOff == 0 {
		// 空体委派是“净化触发少”的主要来源：Rust 边缘有些响应只把头部交给
		// Go、body 为空。采样打印（每 25 页一条），既能看出有多少页是空体，
		// 也能看出它们的 host / 状态码 / content-type 分布。
		if len(out) == 0 {
			if n := s.htmlEmptySeen.Add(1); n%25 == 1 {
				s.log.Printf("HTML-SKIP-EMPTY host=%s status=%d ct=%s seq=%d", host, req.Status, req.ContentType, n)
			}
		}
		// Rust HTML 侧车必须在这里调用。线上流量走 Rust 主边缘，内容动作全部
		// 委派到本函数；mitm.go 里的侧车分支只在 Go 自己收流量时才执行。
		// 以前这里只跑 HTMLCleanEx，所以侧车在现网永远 0 次尝试。
		cssRemove := s.cfg.HTMLCleanCSS
		if s.rhtml != nil && s.cfg.RustHTMLClean {
			s.stats.HTMLCleanCandidates.Add(1)
			selectors := rs.CSSRemoveSelectors(host)
			if len(selectors) == 0 {
				// 该站点没有 CSS 选择器：侧车按广告词根 + 结构证据走通用模式，
				// 否则没有站点规则的页面永远不参与净化。
				s.stats.HTMLRustGeneric.Add(1)
			}
			if s.htmlCircuitUntil.Load() > time.Now().UnixNano() {
				s.stats.HTMLRustSkip.Add(1)
			} else {
				s.stats.HTMLRustAttempt.Add(1)
				ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
				sideStart := time.Now()
				rb, sideN, sideChanged, aborted, sideHide, err := s.rhtml.CleanEx(ctx, host, out, selectors)
				cancel()
				if s.orch != nil {
					switch {
					case err != nil:
						s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeError, time.Since(sideStart), err.Error())
					case aborted != "":
						s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeSkip, time.Since(sideStart), aborted)
					default:
						s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeOK, time.Since(sideStart), "")
					}
				}
				switch {
				case err != nil:
					s.stats.HTMLRustFail.Add(1)
					s.stats.HTMLRustFB.Add(1)
					if s.htmlFailStreak.Add(1) >= 3 {
						s.htmlCircuitUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
						s.htmlFailStreak.Store(0)
						s.log.Printf("HTML-CLEAN circuit open host=%s err=%v", host, err)
					}
				case aborted != "":
					s.stats.HTMLRustFB.Add(1)
					sideSkipReason = aborted
					if aborted == "hydration" {
						s.stats.HTMLRulesSkipHydration.Add(1)
					}
					if s.cfg.Verbose {
						s.log.Printf("HTML-CLEAN abort host=%s reason=%s removed=%d", host, aborted, sideN)
					}
				case sideChanged:
					s.htmlFailStreak.Store(0)
					s.stats.HTMLRustOK.Add(1)
					s.stats.HTMLRustRemoved.Add(uint64(sideN))
					sideRemoved = sideN
					if len(sideHide) > 0 {
						s.stats.HTMLRustHide.Add(uint64(len(sideHide)))
					}
					if s.cfg.HTMLCleanShadow {
						s.stats.HTMLRustShadow.Add(1)
					} else {
						out = rb
						changed = true
						cssRemove = false
						hideSelectors = sideHide
						s.log.Printf("HTML-CLEAN host=%s removed=%d hide=%d engine=rust-html", host, sideN, len(sideHide))
					}
				default:
					s.htmlFailStreak.Store(0)
					s.stats.HTMLRustOK.Add(1)
					// 一节点没删、但有改判隐藏的容器：也要把隐藏规则落到页面。
					if len(sideHide) > 0 && !s.cfg.HTMLCleanShadow {
						hideSelectors = sideHide
						s.stats.HTMLRustHide.Add(uint64(len(sideHide)))
					}
					if s.cfg.HTMLCleanShadow {
						s.stats.HTMLRustShadow.Add(1)
					}
				}
			}
		}
		if s.cfg.DOMClean || (s.cfg.HTMLCleanCSS && cssRemove) {
			cleanStart := time.Now()
			cleaned, n, _, ok, cleanSkip := rs.HTMLCleanEx(host, string(out), s.cfg.DOMClean, cssRemove)
			// seen 只统计“真的解析过正文”的页面：空体/保护站/非 UTF-8/超宽
			// 都在 HTMLCleanEx 内部提前返回，把它们算进 seen 会让“净化 N 页”
			// 大幅虚高（实测 44 页里 38 页是空体），也会让删除数恒为 0 显得像失效。
			scanned := cleanSkip == ""
			// 跳过原因只记一次：同一页会先走 Rust 侧车、再走 Go 兜底，两边都会
			// 判出同一个 hydration/non-utf8，两个分支各加一次会让“跳过保护站 4 页”
			// 大于“已扫描 3 页”，看着像计数错乱。侧车已经判过的原因不再重复计。
			if sideSkipReason == "" {
				switch cleanSkip {
				case "hydration":
					s.stats.HTMLRulesSkipHydration.Add(1)
				case "non-utf8":
					s.stats.HTMLRulesSkipEncoding.Add(1)
				case "empty":
					s.stats.HTMLRulesSkipEmpty.Add(1)
				case "overwide":
					s.stats.HTMLRulesSkipOverwide.Add(1)
				}
			}
			if ok && n > 0 {
				out = []byte(cleaned)
				changed = true
			}
			// Rust 主边缘的页面也是走这里净化；计入 html_rules_*，
			// 否则概览上“净化引擎”永远是 0 页、看着像失效。
			if scanned {
				s.stats.HTMLRulesSeen.Add(1)
			}
			if n > 0 {
				s.stats.HTMLRulesPages.Add(1)
				s.stats.HTMLRulesRemoved.Add(uint64(n))
				rulesRemoved = n
			}
			if s.orch != nil {
				s.orch.Record(orchestrator.EngineHTML, orchestrator.OutcomeOK, time.Since(cleanStart), "")
			}
		}
		// 把净化动作写进「最近拦截」：侧车删除 + 规则引擎 DOMClean 删除合并成一条，
		// 隐藏容器数一并带上。按 host 90 秒节流，避免刷屏把网络拦截记录挤掉。
		s.noteHTMLContent(host, req.URL, sideRemoved+rulesRemoved, len(hideSelectors))
		if match.Replace != nil {
			if replaced := match.Replace.Apply(out); string(replaced) != string(out) {
				out = replaced
				changed = true
			}
		}
		// 块级候选观测（shadow）：线上页面走这里，mitm.go 的分支只在 Go 独立
		// 收流量时执行，所以块级打分也必须在这里跑，否则永远是 0 页。
		if s.cfg.SemanticBlockShadow && len(out) <= 1024*1024 {
			if sem := s.sem.Load(); sem != nil {
				rep := sem.ScoreBlocks(host, out, 3)
				if rep.Scanned > 0 {
					s.stats.SemBlockPages.Add(1)
					if rep.Above > 0 {
						s.stats.SemBlockAbove.Add(1)
						s.stats.SemBlockCands.Add(uint64(rep.Above))
						s.stats.SemBlockBytes.Add(uint64(rep.Bytes))
					}
					if rep.Max > 0 {
						bits := math.Float64bits(rep.Max)
						for {
							cur := s.stats.SemBlockMax.Load()
							if math.Float64frombits(cur) >= rep.Max || s.stats.SemBlockMax.CompareAndSwap(cur, bits) {
								break
							}
						}
					}
					if s.cfg.Verbose && rep.Above > 0 && len(rep.Top) > 0 {
						s.log.Printf("SEM-BLOCK host=%s scanned=%d cand=%d bytes=%d max=%.2f top=%s",
							host, rep.Scanned, rep.Above, rep.Bytes, rep.Max, rep.Top[0].Path)
					}
				}
			}
		}
	}

	if isHTML && flags&rules.PageContentOff == 0 {
		// “先删、删不掉的隐藏”：侧车判定内容太重的广告容器不物理删除，
		// 这里把它的选择器变成一条隐藏规则注入，避免广告位残留占位。
		if len(hideSelectors) > 0 {
			if injected, ok := injectHideCSS(out, hideSelectors); ok {
				out = injected
				changed = true
				s.stats.HTMLRustHideCSS.Add(1)
				s.log.Printf("HTML-HIDE host=%s rules=%d", host, len(hideSelectors))
			}
		}
		var js strings.Builder
		if flags&rules.PageJSInjectOff == 0 {
			if s.cfg.RawScriptlets {
				if raw := rs.RawScriptJS(host, 4096); raw != "" {
					js.WriteString(raw)
				}
			}
			if s.cfg.Assistant && !req.ViaRust {
				if a := s.assistantScript(); a != "" {
					js.WriteString(a)
				}
			}
		}
		if rs.WebRTCFor(host) && !req.ViaRust {
			js.WriteString(nowebrtcJS)
		}
		if js.Len() > 0 {
			if injected, ok := injectGoScript(out, js.String()); ok {
				out = injected
				changed = true
			}
		}
	}

	if isJSON && len(out) <= 512*1024 && len(match.JSONPrune) > 0 {
		if pruned, n, ok := rules.PruneJSON(out, match.JSONPrune); ok && n > 0 {
			out = pruned
			changed = true
		}
	}

	stripSetCookie := s.cfg.Block3PCookies && !s.allow3PCookie(host) &&
		goCrossSite(req.SecFetchSite, req.Referer, host)
	if changed || stripSetCookie {
		s.goActionRewrites.Add(1)
	}
	reply := goActionReply{
		OK:             true,
		Changed:        changed || stripSetCookie,
		Flags:          flags,
		StripSetCookie: stripSetCookie,
	}
	bodyOut := out
	if enc != nil {
		encoded, err := enc.NewEncoder().String(string(out))
		if err != nil {
			// 编码回原 charset 失败（出现该字符集没有的字符）：放弃本次改写，
			// 把原始字节直接返还，避免把页面写成 UTF-8 却仍声明 gbk。
			bodyOut = raw
			reply.Changed = stripSetCookie
		} else {
			bodyOut = []byte(encoded)
		}
	}
	if reply.Changed {
		if enc != nil {
			reply.BodyB64 = base64.StdEncoding.EncodeToString(bodyOut)
		} else {
			reply.Body = string(bodyOut)
		}
	}
	return reply
}

// textCharset 从 Content-Type 里取 charset 并映射成 x/text 编码器。
// 返回 nil 表示按 UTF-8 处理（也是 charset 缺失时的安全默认值）。
func textCharset(ct string) encoding.Encoding {
	lower := strings.ToLower(ct)
	i := strings.Index(lower, "charset=")
	if i < 0 {
		return nil
	}
	label := strings.TrimSpace(lower[i+len("charset="):])
	if j := strings.IndexAny(label, "; \t"); j >= 0 {
		label = label[:j]
	}
	label = strings.Trim(label, `"'`)
	if label == "" || label == "utf-8" || label == "utf8" || label == "unicode-1-1-utf-8" {
		return nil
	}
	e, err := htmlindex.Get(label)
	if err != nil || e == nil || e == encoding.Nop {
		return nil
	}
	return e
}

// injectGoScript 只注入一次 Go 动作脚本，避免和 Rust 的 #netsanitizer-scriptlet 重名。
func injectGoScript(html []byte, js string) ([]byte, bool) {
	js = strings.TrimSpace(js)
	if js == "" {
		return html, false
	}
	text := string(html)
	if strings.Contains(text, `id="netsanitizer-go-actions"`) || strings.Contains(text, `id='netsanitizer-go-actions'`) {
		return html, false
	}
	// 非 UTF-8 页面（GBK 论坛站等）注入必须保持纯 ASCII，否则脚本按页面编码解码会出乱码。
	if pageNeedsASCII(html) {
		js = escapeJSSnippet(js)
	}
	tag := `<script id="netsanitizer-go-actions">` + strings.ReplaceAll(js, "</script", `<\/script`) + `</script>`
	lower := strings.ToLower(text)
	pos := strings.Index(lower, "</head>")
	if pos < 0 {
		pos = strings.LastIndex(lower, "</body>")
	}
	if pos < 0 {
		pos = len(text)
	}
	return []byte(text[:pos] + tag + text[pos:]), true
}

// injectHideCSS 把“删不掉的广告容器”选择器拼成一条隐藏规则注入页面。
// 与 Rust 侧的 #netsanitizer-inject 分开命名，避免同 id 冲突；非 UTF-8 页面
// 只注入 ASCII，防止破坏原编码。
func injectHideCSS(body []byte, selectors []string) ([]byte, bool) {
	if len(selectors) == 0 {
		return body, false
	}
	text := string(body)
	if strings.Contains(text, `id="netsanitizer-hide"`) || strings.Contains(text, `id='netsanitizer-hide'`) {
		return body, false
	}
	var b strings.Builder
	b.WriteString(`<style id="netsanitizer-hide">`)
	for _, s := range selectors {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		b.WriteString(s)
		b.WriteString(`{display:none!important}`)
	}
	b.WriteString(`</style>`)
	block := b.String()
	if len(block) <= len(`<style id="netsanitizer-hide"></style>`) {
		return body, false
	}
	if pageNeedsASCII(body) {
		block = escapeCSSSnippet(block)
	}
	lower := strings.ToLower(text)
	pos := strings.Index(lower, "</head>")
	if pos < 0 {
		pos = strings.LastIndex(lower, "</body>")
	}
	if pos < 0 {
		pos = len(text)
	}
	return []byte(text[:pos] + block + text[pos:]), true
}

// noteHTMLContent 把一次 HTML 净化写进「最近拦截」。线上流量走 Rust 主边缘，
// 内容动作全部委派到 goActionResponse；mitm.go 的 noteHTML 只在 Go 自己收
// 流量时执行，不在这里补记，界面上的「最近拦截」就永远看不到删除动作。
// 与 noteHTML 共用 s.htmlHit 节流表：同一站点 90 秒内只留一条，避免净化
// 记录把网络拦截刷下去。
func (s *Server) noteHTMLContent(host, url string, removed, hidden int) {
	if removed <= 0 && hidden <= 0 {
		return
	}
	s.htmlMu.Lock()
	last := s.htmlHit[host]
	if time.Since(last) < 90*time.Second {
		s.htmlMu.Unlock()
		return
	}
	s.htmlHit[host] = time.Now()
	if len(s.htmlHit) > 512 {
		s.htmlHit = map[string]time.Time{}
	}
	s.htmlMu.Unlock()

	rule := fmt.Sprintf("HTML 净化 %d 节点", removed)
	if hidden > 0 {
		rule = fmt.Sprintf("HTML 净化 %d 节点 · 隐藏 %d 容器", removed, hidden)
	}
	s.recordHit(Hit{
		Time:   time.Now().Format("15:04:05"),
		Host:   host,
		URL:    url,
		Rule:   rule,
		Kind:   "html",
		Engine: "rust-html",
	})
}

// goActionPageSignal 承接 Rust 主边缘的页面事件：Rust 只有 pageguard 状态，
// 没有 cross 账本，这里按 Go 本地同样的口径补写 NoteExternal，保证
// 反拦截/行为证据能进入跨引擎账本并触发 DFI focus。
func (s *Server) goActionPageSignal(req *goActionRequest) goActionReply {
	host := strings.TrimSpace(req.Host)
	if host == "" || req.PageType == "" {
		return goActionReply{OK: false, LastError: "bad page event"}
	}
	start := time.Now()
	switch req.PageType {
	case "anti":
		s.cross.NoteExternal(cross.EngineAnti, host, "predict", "page-"+req.PageKind, req.PageDetail, true)
	case "behavior":
		s.cross.NoteExternal(cross.EngineBehavior, host, "defer", "page-"+req.PageKind, req.PageDetail, true)
	case "break":
		s.cross.NoteExternal(cross.EngineAnti, host, "break", "page-break", req.PageDetail, false)
	default:
		return goActionReply{OK: false, LastError: "unknown page type"}
	}
	if s.orch != nil {
		s.orch.Record(orchestrator.EnginePageGuard, orchestrator.OutcomeOK, time.Since(start), "rust")
	}
	return goActionReply{OK: true}
}

// goActionLatentSignal 承接 Rust 上报的潜在模型分数：写入 cross 的 latent 维度，
// 并喂给 Go pageguard 的风险分（与本地 noteLatent 同一口径）。
func (s *Server) goActionLatentSignal(req *goActionRequest) goActionReply {
	host := strings.TrimSpace(req.Host)
	if host == "" {
		return goActionReply{OK: false, LastError: "bad latent signal"}
	}
	mode := normalizeLatentMode(req.LatentMode)
	detail := req.LatentNote
	if detail == "" {
		detail = "score=" + strconv.FormatFloat(req.LatentScore, 'f', 3, 64)
	}
	s.cross.NoteExternal(cross.EngineLatent, host, "diff", "latent-"+mode, detail, true)
	if s.page != nil {
		s.page.NoteLatent(host, req.LatentScore)
	}
	return goActionReply{OK: true}
}
