// Package decision 定义跨引擎的统一证据模型。
//
// 设计原则：引擎只负责产出 Evidence，不直接决定最终动作；准入、DFI、媒体
// 预检和规则层最终都通过同一个 Resolve 入口解释证据，避免“谁先返回谁赢”
// 的隐式优先级散落在各个调用点。
package decision

import "strings"

// Scope 表示证据作用的粒度。host 级证据可以影响 TLS 准入；url/content
// 级证据只应影响对应请求或响应体，不能升级成整域阻断。
type Scope string

const (
	ScopeHost    Scope = "host"
	ScopeURL     Scope = "url"
	ScopeContent Scope = "content"
	ScopeFlow    Scope = "flow"
	ScopePage    Scope = "page"
)

// Evidence 是一条可解释的引擎证据。Confidence 取值 0..1。
type Evidence struct {
	Engine     string
	Scope      Scope
	Confidence float64
	Reason     string
}

// Verdict 是统一仲裁后的结论。
type Verdict struct {
	Allow      bool
	Reason     string
	Confidence float64
}

const (
	// 准入只接受 host 级证据；低于该线视为弱信号，不单独放行 TLS 解密。
	minAdmitConfidence = 0.60
)

// ResolveAdmission 只处理 host 级准入证据。高置信证据优先；同分时按
// rule > media > semantic 的顺序解释，便于日志稳定。
func ResolveAdmission(ev []Evidence) Verdict {
	best := Verdict{}
	priority := func(e Evidence) int {
		switch strings.ToLower(e.Engine) {
		case "rule", "rust", "go":
			return 3
		case "media", "hls":
			return 2
		case "semantic":
			return 1
		default:
			return 0
		}
	}
	bestPri := -1
	for _, e := range ev {
		if e.Scope != ScopeHost || e.Confidence < minAdmitConfidence {
			continue
		}
		pri := priority(e)
		if e.Confidence > best.Confidence || (e.Confidence == best.Confidence && pri > bestPri) {
			best = Verdict{Allow: true, Reason: reasonOf(e), Confidence: e.Confidence}
			bestPri = pri
		}
	}
	if !best.Allow {
		return Verdict{Reason: "default:smart-no-rule"}
	}
	return best
}

func reasonOf(e Evidence) string {
	engine := strings.ToLower(strings.TrimSpace(e.Engine))
	if engine == "" {
		engine = "unknown"
	}
	reason := strings.TrimSpace(e.Reason)
	if reason == "" {
		reason = "evidence"
	}
	return engine + ":" + reason
}
