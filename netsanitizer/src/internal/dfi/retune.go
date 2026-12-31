package dfi

import "math"

// DefaultRetuneGain 是自动调阈值要求的最小 F1 提升，避免阈值跟着噪声抖动。
const DefaultRetuneGain = 0.02

// ShouldRetune 判断是否用候选阈值替换当前阈值：
// holdout 样本够、正样本保底已退出、候选阈值在安全区间、precision 不低于门禁、
// 且 F1 比现状至少提升 gain。只做小幅校准，不改其它行为。
func ShouldRetune(cur, cand Metrics, current, candidate float64, minSamples uint64, minPrecision, gain float64) bool {
	if cur.PositiveFloorActive || cand.PositiveFloorActive {
		return false
	}
	if minSamples > 0 && (cur.Samples < minSamples || cand.Samples < minSamples) {
		return false
	}
	if candidate < 0.01 || candidate > 0.95 {
		return false
	}
	if math.Abs(candidate-current) < 0.02 {
		return false
	}
	if cand.Precision < minPrecision {
		return false
	}
	if gain <= 0 {
		gain = DefaultRetuneGain
	}
	return cand.F1 > cur.F1+gain
}
