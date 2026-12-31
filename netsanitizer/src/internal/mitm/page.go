package mitm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/cross"
	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
	"github.com/netsanitizer/netsanitizer/internal/pageguard"
)

const pageEventPath = "/.well-known/netsanitizer-page/event"

// A/B 两个进程共享 18080，页面事件 POST 可能落到另一个实例。
// 用编译期固定 token 保证跨进程一致；该端点只影响影子计数，不参与放行/阻断。
const defaultPageToken = "752e0730e521e524a1aba3cf55a538283a2409829484d94d"

func (s *Server) currentPageToken() string {
	if s.pageToken == "" {
		s.pageToken = defaultPageToken
	}
	return s.pageToken
}

// handlePageEvent 接收页面端 pageguard 的同源上报。请求只用于观察，
// 不修改路由规则；token 只校验查询参数，避免第三方页面伪造计数。
func (s *Server) handlePageEvent(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != pageEventPath {
		return false
	}
	// domguard（主动 DOM 防护）不依赖 anti/behavior 两个引擎，且自带 token 校验；
	// 两者都关时仍要收它，否则 shadow 观察期拿不到命中分布。其余类型在下方按类型分发。
	if r.Method != http.MethodPost || s.currentPageToken() == "" || r.URL.Query().Get("token") != s.currentPageToken() {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"ok":false,"error":"token"}`)
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	var ev pageguard.Event
	if err := json.Unmarshal(body, &ev); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	if ev.Host == "" {
		ev.Host = hostOnly(r.Host)
	}
	if !ev.Valid() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"ok":false,"error":"invalid"}`)
		return true
	}
	pgStart := time.Now()
	if !s.page.Record(ev) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"dedup":true}`)
		if s.orch != nil {
			s.orch.Record(orchestrator.EnginePageGuard, orchestrator.OutcomeOK, time.Since(pgStart), "dedup")
		}
		return true
	}
	if s.orch != nil {
		s.orch.Record(orchestrator.EnginePageGuard, orchestrator.OutcomeOK, time.Since(pgStart), "")
	}
	// 页面事件是异步的，不能并入某一次 HTTP Tx；进入 cross 账本的 host 时间窗。
	switch ev.Type {
	case "anti":
		s.cross.NoteExternal(cross.EngineAnti, ev.Host, "predict", "page-"+ev.Kind, ev.Detail, true)
	case "behavior":
		if ev.Kind == "domguard" {
			// 主动 DOM 防护命中：进内容层命中环，LuCI「最近拦截」直接可见删/隐动作。
			// detail 形如 remove:overlay-full / hide:float-ad / would-svg-overlay（shadow 期）。
			s.recordHit(Hit{
				Time:   time.Now().Format("15:04:05"),
				Host:   ev.Host,
				URL:    ev.URL,
				Rule:   ev.Detail,
				Client: hostOnly(r.RemoteAddr),
				Kind:   "dom",
				Engine: "rust-dom",
			})
			break
		}
		// NoteExternal 会把 behavior 写入 cross 并触发 DFI focus；
		// occlusion 额外保留几何原因，便于 UI 区分“遮挡”与普通 DOM 突变。
		verdict := "defer"
		if ev.Kind == "occlusion" {
			verdict = "defer"
		}
		s.cross.NoteExternal(cross.EngineBehavior, ev.Host, verdict, "page-"+ev.Kind, ev.Detail, true)
	case "break":
		s.cross.NoteExternal(cross.EngineAnti, ev.Host, "break", "page-break", ev.Detail, false)
	}
	s.appendPageEvent(ev)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
	return true
}

func (s *Server) appendPageEvent(ev pageguard.Event) {
	path := s.cfg.PageEventLog
	if path == "" {
		return
	}
	s.pageLogMu.Lock()
	defer s.pageLogMu.Unlock()
	if fi, err := os.Stat(path); err == nil && fi.Size() > 8*1024*1024 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(ev)
	_, _ = f.Write(append(b, '\n'))
}

// pageScript 返回当前配置需要注入的页面代理；关闭两个引擎时不注入。
// host 用于判断该站点是否已越过页面端风险线；全局 shadow 时仍可对单站 enforce。
func (s *Server) pageScript(host string) string {
	if s.page == nil || (!s.cfg.AntiAdblock && !s.cfg.BehaviorGuard) {
		return ""
	}
	return s.page.ScriptForHost(s.currentPageToken(), s.cfg.AntiAdblock, s.cfg.BehaviorGuard, s.cfg.AntiMode, host)
}

// antiSurrogate 只对明确的动态 loader 生效；shadow 模式不替换响应，
// 由页面事件统计 would-surrogate，等观察期结束后再按站点开 enforce。
func (s *Server) antiSurrogate(host, fullURL string, isDocument bool) (string, string) {
	// 导航请求即使 URL 带 adblockdetect，也可能是反拦截库的演示页本身。
	// 不能把 text/html 文档替换成 JS surrogate，否则会直接打空页面。
	if isDocument {
		return "", ""
	}
	if !s.cfg.AntiAdblock || (s.cfg.AntiMode != "enforce" && !s.page.ShouldEnforce(host)) {
		return "", ""
	}
	kind := pageguard.SurrogateKind(fullURL)
	if kind == "" {
		return "", ""
	}
	return pageguard.Surrogate(kind), kind
}

func (s *Server) serveSurrogate(w http.ResponseWriter, host, fullURL, kind string) {
	body := pageguard.Surrogate(kind)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	_, _ = io.WriteString(w, body)
	s.page.Record(pageguard.Event{Type: "anti", Kind: "surrogate", Host: host, Detail: kind})
	s.recordHit(Hit{
		Time:   time.Now().Format("15:04:05"),
		Host:   host,
		URL:    fullURL,
		Rule:   "anti-surrogate:" + kind,
		Kind:   "anti",
		Engine: "anti",
	})
}

// noteLatent 只记录潜在特征模型的影子候选。它不会改变 allow/block 决策。
func (s *Server) noteLatent(host, path string, score float64, model string, reasons []string, mode string) {
	if !s.cfg.LatentEnabled || score < s.cfg.LatentThreshold {
		return
	}
	key := strings.ToLower(host) + "|" + path
	now := time.Now()
	s.latentMu.Lock()
	if last, ok := s.latentSeen[key]; ok && now.Sub(last) < 10*time.Minute {
		s.latentMu.Unlock()
		return
	}
	// 限流表不能无限增长。
	if len(s.latentSeen) > 2048 {
		for k, t := range s.latentSeen {
			if now.Sub(t) > 30*time.Minute {
				delete(s.latentSeen, k)
			}
		}
	}
	s.latentSeen[key] = now
	h := LatentHit{
		Time:    now.Format("15:04:05"),
		Host:    strings.ToLower(host),
		Path:    path,
		Score:   score,
		Model:   model,
		Verdict: mode,
		Reason:  strings.Join(reasons, ","),
	}
	s.latentRecent = append(s.latentRecent, h)
	if len(s.latentRecent) > recentMax {
		s.latentRecent = s.latentRecent[len(s.latentRecent)-recentMax:]
	}
	s.latentMu.Unlock()
	s.stats.LatentCandidates.Add(1)
	// shadow 只做观察；focus/enforce 才把 latent 证据交给页面风险和 DFI focus。
	// enforce 仍然不能单独拦截，必须与 anti/behavior/DFI 的规则/模型证据交叉。
	if mode != "shadow" {
		s.page.NoteLatent(host, score)
		s.cross.NoteExternal(cross.EngineLatent, host, "diff", "latent-"+mode,
			fmt.Sprintf("score=%.3f model=%s", score, model), true)
	}
}

func normalizeLatentMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "focus", "enforce":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "shadow"
	}
}

func pageURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}
