package dfi

import "fmt"

// AutoGate 是 DFI 从影子模式进入拦截模式的及格线。
// 只看 holdout 上的独立指标，不用训练集准确率自证，避免模型过拟合后
// 自己给自己发通行证。当前生产模型若 precision 不达标，会继续留在 shadow。
type AutoGate struct {
	MinSamples   uint64
	MinPositives uint64
	MinHoldout   uint64
	MinPrecision float64 // 0..1
	MinRecall    float64 // 0..1
	MinAccuracy  float64 // 0..1
}

// GateResult 是一次及格线判定结果；Reason 为第一个未达标项，便于 LuCI 展示。
type GateResult struct {
	Pass   bool
	Reason string
}

func (g AutoGate) Check(m *LinearModel, metrics Metrics) GateResult {
	if m == nil {
		return GateResult{Reason: "模型不存在"}
	}
	if m.Samples < g.MinSamples {
		return GateResult{Reason: fmt.Sprintf("样本不足：%d/%d", m.Samples, g.MinSamples)}
	}
	if m.Positives < g.MinPositives {
		return GateResult{Reason: fmt.Sprintf("正样本不足：%d/%d", m.Positives, g.MinPositives)}
	}
	if !metrics.EvaluationReady {
		return GateResult{Reason: "holdout 尚未达到评估条件"}
	}
	if metrics.PositiveFloorActive {
		return GateResult{Reason: "holdout 正样本仍在保底抽样阶段"}
	}
	if metrics.Samples < g.MinHoldout {
		return GateResult{Reason: fmt.Sprintf("holdout 样本不足：%d/%d", metrics.Samples, g.MinHoldout)}
	}
	if metrics.Positives < g.MinPositives {
		return GateResult{Reason: fmt.Sprintf("holdout 正样本不足：%d/%d", metrics.Positives, g.MinPositives)}
	}
	if metrics.Precision < g.MinPrecision {
		return GateResult{Reason: fmt.Sprintf("holdout precision 不足：%.1f%%/%.1f%%", metrics.Precision*100, g.MinPrecision*100)}
	}
	if metrics.Recall < g.MinRecall {
		return GateResult{Reason: fmt.Sprintf("holdout recall 不足：%.1f%%/%.1f%%", metrics.Recall*100, g.MinRecall*100)}
	}
	if metrics.Accuracy < g.MinAccuracy {
		return GateResult{Reason: fmt.Sprintf("holdout accuracy 不足：%.1f%%/%.1f%%", metrics.Accuracy*100, g.MinAccuracy*100)}
	}
	return GateResult{Pass: true, Reason: "达标"}
}
