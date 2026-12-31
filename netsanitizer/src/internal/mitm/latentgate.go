package mitm

import (
	"fmt"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
)

// latentGate 是潜在特征引擎的“毕业门”。
//
// shadow 模式下 latent 只打分不参与任何决策，永远在观察。毕业门的作用是：
// 当模型就绪且影子样本足够、命中率落在合理区间时，自动把 latent 从
// shadow 提升到 focus 参与交叉证据（仍不能单独拦截），避免“永远 shadow”。
type latentGate struct {
	mu        sync.Mutex
	pages     uint64
	hits      uint64
	graduated bool
	since     time.Time
	state     string
	reason    string
	rate      float64
}

const (
	latentGatePages = 200   // 至少观察 200 页再谈毕业
	latentGateMin   = 0.001 // 命中率低于 0.1% 说明模型没学到东西
	latentGateMax   = 0.25  // 高于 25% 说明阈值太松，会污染交叉证据
)

// latentGateEvaluate 每页调用；只有 cfg.LatentAuto 打开且模型就绪才可能毕业。
func (s *Server) latentGateEvaluate(ready bool, model, version string, score, threshold float64, mode string) (string, bool) {
	g := &s.latentGate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state == "" {
		g.state = "shadow"
	}
	if score >= threshold {
		g.hits++
	}
	g.pages++
	if !ready {
		g.state = "model-not-ready"
		return mode, false
	}
	if !s.cfg.LatentAuto {
		g.state = "manual"
		return mode, false
	}
	if g.graduated {
		g.state = "graduated"
		if mode == "shadow" {
			return "focus", true
		}
		return mode, true
	}
	if g.pages < latentGatePages {
		g.state = "observing"
		g.reason = fmt.Sprintf("shadow 样本 %d/%d", g.pages, latentGatePages)
		return mode, false
	}
	g.rate = float64(g.hits) / float64(g.pages)
	if g.rate < latentGateMin || g.rate > latentGateMax {
		g.state = "hold"
		g.reason = fmt.Sprintf("命中率 %.2f%% 超出 [0.1%%,25%%]", g.rate*100)
		return mode, false
	}
	g.graduated = true
	g.since = time.Now()
	g.state = "graduated"
	g.reason = fmt.Sprintf("样本 %d 页、命中率 %.2f%%", g.pages, g.rate*100)
	s.log.Printf("latent gate graduated: %s model=%s version=%s -> focus（仍不单独拦截）", g.reason, model, version)
	if s.orch != nil {
		s.orch.Observe(orchestrator.Evidence{
			Engine: orchestrator.EngineLatent, Stage: "gate", Scope: "page",
			Action: "promote", Confidence: 0.7, Reason: g.reason,
		})
	}
	if mode == "shadow" {
		return "focus", true
	}
	return mode, false
}

// latentGateSnapshot 供 status 与 LuCI 展示。
func (s *Server) latentGateSnapshot() (state string, pages, hits uint64, rate float64, reason string, since time.Time) {
	s.latentGate.mu.Lock()
	defer s.latentGate.mu.Unlock()
	return s.latentGate.state, s.latentGate.pages, s.latentGate.hits, s.latentGate.rate, s.latentGate.reason, s.latentGate.since
}
