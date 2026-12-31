package semantic

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ScoreMode 控制评分结果是只记录还是实际删除。
const (
	ScoreShadow  = "shadow"
	ScoreEnforce = "enforce"
)

// 启发过滤等级：只调整内置评分的触发门槛，站点阈值覆盖仍然优先。
// 数值不是固定阈值，而是相对 semantic_score 的偏移；这样用户仍可微调基础分。
const (
	LevelConservative = "conservative"
	LevelStandard     = "standard"
	LevelEnhanced     = "enhanced"
	LevelAggressive   = "aggressive"
)

// Candidate 是一次评分命中的可解释结果，供日志与影子模式使用。
type Candidate struct {
	Path    string
	Score   float64
	Reasons []string
	Action  string // shadow / drop / remove / rule
}

// Result 是一次响应体改写的完整结果，包含评分候选日志。
type Result struct {
	Body       []byte
	Dropped    int
	Changed    bool
	Candidates []Candidate
	Engine     string // go / rust
	// 观测字段：即使没有候选，也要知道引擎扫描了多少对象、最高分是多少。
	// 这样 0 候选可以区分“没扫到广告对象”和“分数差一点没过阈值”。
	Scanned    int
	Regions    int // HTML 内联数据块数量，用来区分“页面没有内联数据”和“解析失败”
	MaxScore   float64
	TopPath    string
	TopReasons []string
	Threshold  float64
	// Skip 记录提前返回的原因（prescreen/disabled/empty/oversize/decode），
	// 空字符串表示真正进入了逐对象评分。状态页靠它区分“没扫”与“扫了没命中”。
	Skip string
}

// LinearModel 是第二引擎的轻量线性评分模型。
// 特征名 -> 权重，运行时只做查表和一次 sigmoid，不依赖外部推理框架。
type LinearModel struct {
	Bias    float64            `json:"bias"`
	Weights map[string]float64 `json:"weights"`
	// Meta 记录训练来源、样本量和指标，方便线上核对模型是不是旧的。
	Meta map[string]interface{} `json:"meta,omitempty"`
}

// Scorer 负责把 JSON 对象转成特征并打分。
type Scorer struct {
	mode      string
	level     string
	threshold float64
	sites     map[string]float64
	siteModes map[string]string
	model     *LinearModel
}

// DefaultModel 是内置的手工权重；训练好后可用 semantic_model 指向 JSON 覆盖。
func DefaultModel() *LinearModel {
	return &LinearModel{
		Bias: -4.0,
		Weights: map[string]float64{
			"f:is_ad":               5,
			"f:is_ad_loc":           4,
			"f:cm_mark":             4,
			"f:card_type_ad":        3.5,
			"f:cardType_ad":         3.5,
			"f:card_goto_ad":        3,
			"f:cardGoto_ad":         3,
			"x:idx0":                0.8,
			"x:top3":                0.3,
			"c:zh_ad":               2.5,
			"f:is_advertising":      4.5,
			"f:is_advertisement":    4.5,
			"f:is_native_ad":        4,
			"f:native_ad":           3.5,
			"f:ad_break":            3.5,
			"f:ad_break_id":         3,
			"f:ad_slot_id":          3,
			"f:ad_source":           3,
			"f:adserver":            3,
			"f:advertiser":          3,
			"f:sponsor_id":          3,
			"f:promotion_id":        3,
			"f:is_sponsored":        5,
			"f:sponsored":           4,
			"f:is_promoted":         4,
			"f:is_advert":           4,
			"f:goto_ad":             5,
			"f:ad_type":             3,
			"f:ad_info":             4,
			"f:ad_id":               2,
			"f:creative_id":         2,
			"f:impression_id":       2,
			"c:creative_impression": 3,
			"c:ad_ids":              4,
			"k:ad":                  2,
			"k:ads":                 2,
			"k:advert":              2,
			"k:advertising":         2.5,
			"k:advertisement":       2.5,
			"k:adserver":            2.5,
			"k:adslot":              2.5,
			"k:adunit":              2.5,
			"k:adbreak":             2.5,
			"k:native":              1.5,
			"k:promotion":           1.5,
			"k:promo":               1.5,
			"k:sponsor":             2,
			"k:sponsored":           2,
			"k:promoted":            2,
			"k:creative":            1.5,
			"k:impression":          1.5,
			"k:campaign":            1.5,
			"k:commercial":          2,
			"k:monet":               1.5,
			"k:prebid":              2,
			"k:vast":                2,
			"v:ad":                  1.5,
			"v:vast":                2,
			"v:prebid":              2,
			"v:click":               1,
			"v:track":               1,
			"v:impression":          1.5,
			"v:sponsor":             1.5,
			"v:promo":               1,
			"p:ad":                  1.5,
			"p:ads":                 1.5,
			"p:sponsor":             1.5,
			"p:promoted":            1.5,
			"p:creative":            1,
			"p:impression":          1,
			"g:stock":               -5,
			"g:live":                -3,
			"g:vip":                 -3,
			"g:paid":                -3,
			"g:official":            -3,
			"g:search":              -3.5,
			"g:article":             -4,
			"g:comment":             -3.5,
			"g:detail":              -3,
			"g:product":             -3,
			"g:video":               -3,
			"p:search":              -3,
			"p:article":             -3,
			"p:detail":              -2,
			"p:comment":             -2,
			"p:product":             -2,
		},
	}
}

// LoadModelFile 读取模型 JSON；文件不存在时返回内置模型。
func LoadModelFile(path string) (*LinearModel, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultModel(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultModel(), nil
		}
		return nil, err
	}
	m := DefaultModel()
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if m.Weights == nil {
		m.Weights = map[string]float64{}
	}
	return m, nil
}

// NewScorer 构建评分器。siteSpec 形如 "bilibili.com=0.8,qznovelvod.com=0.7"。
// level 可选；标准、增强、激进会分别把全局阈值向下调整，站点覆盖阈值不受影响。
func NewScorer(mode string, threshold float64, siteSpec, modelPath string, level ...string) (*Scorer, error) {
	if mode != ScoreEnforce {
		mode = ScoreShadow
	}
	lv := LevelStandard
	if len(level) > 0 {
		lv = normalizeLevel(level[0])
	}
	if threshold <= 0 || threshold > 0.99 {
		threshold = 0.85
	}
	threshold = clampThreshold(threshold + levelOffset(lv))
	model, err := LoadModelFile(modelPath)
	if err != nil {
		return nil, err
	}
	s := &Scorer{
		mode:      mode,
		level:     lv,
		threshold: threshold,
		sites:     map[string]float64{},
		siteModes: map[string]string{},
		model:     model,
	}
	for _, part := range strings.Split(siteSpec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.LastIndex(part, "=")
		if eq <= 0 {
			continue
		}
		host := strings.ToLower(strings.Trim(strings.TrimSpace(part[:eq]), "."))
		v, err := strconv.ParseFloat(strings.TrimSpace(part[eq+1:]), 64)
		if err != nil || v <= 0 || v > 0.99 {
			continue
		}
		s.sites[host] = v
	}
	return s, nil
}

func normalizeLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case LevelConservative:
		return LevelConservative
	case LevelEnhanced:
		return LevelEnhanced
	case LevelAggressive:
		return LevelAggressive
	default:
		return LevelStandard
	}
}

func levelOffset(level string) float64 {
	switch level {
	case LevelConservative:
		return 0.05
	case LevelEnhanced:
		return -0.08
	case LevelAggressive:
		return -0.15
	default:
		return 0
	}
}

func clampThreshold(v float64) float64 {
	if v < 0.10 {
		return 0.10
	}
	if v > 0.99 {
		return 0.99
	}
	return v
}

func (s *Scorer) Level() string {
	if s == nil {
		return ""
	}
	return s.level
}

func (s *Scorer) Threshold() float64 {
	if s == nil {
		return 0
	}
	return s.threshold
}

func (s *Scorer) Mode() string {
	if s == nil {
		return ""
	}
	return s.mode
}

// SetSiteModes 解析 host=shadow/enforce 的站点级模式；未列出的站点沿用全局模式。
// 站点级模式让新站可以先影子观察，避免像 semantic_sites='*' 这样一上来就全量删除。
func (s *Scorer) SetSiteModes(spec string) {
	if s == nil {
		return
	}
	if s.siteModes == nil {
		s.siteModes = map[string]string{}
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.LastIndex(part, "=")
		if eq <= 0 {
			continue
		}
		host := normalizeHost(part[:eq])
		mode := strings.ToLower(strings.TrimSpace(part[eq+1:]))
		if host == "" || (mode != ScoreShadow && mode != ScoreEnforce) {
			continue
		}
		s.siteModes[host] = mode
	}
}

// ModeFor 返回该站点实际生效的模式：站点覆盖优先，否则用全局模式。
func (s *Scorer) ModeFor(host string) string {
	if s == nil {
		return ""
	}
	host = normalizeHost(host)
	for _, suf := range hostSuffixes(host) {
		if mode, ok := s.siteModes[suf]; ok {
			return mode
		}
	}
	return s.mode
}

func (s *Scorer) ThresholdFor(host string) float64 {
	if s == nil {
		return 0
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	for i := range labels {
		if v, ok := s.sites[strings.Join(labels[i:], ".")]; ok {
			return v
		}
	}
	return s.threshold
}

// ScoreObject 对单个 JSON 对象打分，reasons 只保留权重最高的几个特征。
func (s *Scorer) ScoreObject(m map[string]interface{}, host, path string) (float64, []string) {
	score, _, reasons := s.scoreObject(m, host, path, false)
	return score, reasons
}

// ScoreAndFeatures 与 ScoreObject 相同，但额外返回用于离线训练的完整特征名。
func (s *Scorer) ScoreAndFeatures(m map[string]interface{}, host, path string) (float64, []string, []string) {
	return s.scoreObject(m, host, path, true)
}

// FeatureNames 只返回特征名，不重复计算分数；用于采样和训练。
func (s *Scorer) FeatureNames(m map[string]interface{}, host, path string) []string {
	if s == nil || m == nil {
		return nil
	}
	return s.logFeatures(s.featureSet(m, host, path))
}

func (s *Scorer) scoreObject(m map[string]interface{}, host, path string, wantFeatures bool) (float64, []string, []string) {
	if s == nil || m == nil {
		return 0, nil, nil
	}
	features := s.featureSet(m, host, path)

	sum := s.model.Bias
	type scoredFeature struct {
		name   string
		weight float64
	}
	var used []scoredFeature
	for name := range features {
		if w, ok := s.model.Weights[name]; ok && w != 0 {
			sum += w
			used = append(used, scoredFeature{name, w})
		}
	}
	sort.Slice(used, func(i, j int) bool {
		return math.Abs(used[i].weight) > math.Abs(used[j].weight)
	})
	reasons := make([]string, 0, 6)
	for i, f := range used {
		if i >= 6 {
			break
		}
		sign := "+"
		if f.weight < 0 {
			sign = ""
		}
		reasons = append(reasons, fmt.Sprintf("%s%s%.1f", f.name, sign, f.weight))
	}
	var names []string
	if wantFeatures {
		names = s.logFeatures(features)
	}
	return sigmoid(sum), names, reasons
}

func (s *Scorer) featureSet(m map[string]interface{}, host, path string) map[string]bool {
	if m == nil {
		return nil
	}
	features := map[string]bool{}
	has := func(k string, v interface{}) bool {
		if v, ok := m[k]; ok && nonEmpty(v) {
			return true
		}
		return false
	}

	for _, k := range []string{"is_ad", "is_ad_loc", "is_advertising", "is_advertisement",
		"is_native_ad", "native_ad", "is_sponsored", "sponsored",
		"is_promoted", "is_advert", "is_commercial"} {
		if v, ok := m[k]; ok && truthy(v) {
			features["f:"+k] = true
		}
	}
	if cmMark(m) {
		features["f:cm_mark"] = true
	}
	for _, k := range []string{"card_type", "cardType", "card_goto", "cardGoto"} {
		if v, ok := m[k].(string); ok && isAdCardValue(v) {
			features["f:"+k+"_ad"] = true
		}
	}
	if idx, ok := arrayIndex(path); ok {
		if idx == 0 {
			features["x:idx0"] = true
		}
		if idx < 3 {
			features["x:top3"] = true
		}
	}
	if hasZhAdText(m) {
		features["c:zh_ad"] = true
	}
	if g, ok := m["goto"].(string); ok {
		switch strings.ToLower(g) {
		case "ad", "ads", "cm", "ad_goods", "promotion", "promoted":
			features["f:goto_ad"] = true
		}
	}
	if has("ad_type", m["ad_type"]) {
		features["f:ad_type"] = true
	}
	for _, k := range []string{"ad_info", "ad_callback", "ad_extra", "commercial_info",
		"ad_break", "ad_break_id", "ad_slot_id", "ad_source", "adserver", "advertiser",
		"sponsor_id", "promotion_id"} {
		if has(k, m[k]) {
			features["f:"+k] = true
		}
	}
	for _, k := range []string{"ad_id", "creative_id", "impression_id"} {
		if has(k, m[k]) {
			features["f:"+k] = true
		}
	}
	if features["f:creative_id"] && features["f:impression_id"] {
		features["c:creative_impression"] = true
	}
	if features["f:ad_id"] && features["f:creative_id"] && features["f:impression_id"] {
		features["c:ad_ids"] = true
	}

	for k, v := range m {
		for _, tok := range keyTokens(k) {
			features["k:"+tok] = true
		}
		if str, ok := v.(string); ok && str != "" && len(str) <= 2048 {
			for _, tok := range valueTokens(str) {
				features["v:"+tok] = true
			}
		}
	}

	for _, tok := range pathTokens(path) {
		features["p:"+tok] = true
	}

	for _, g := range []string{"is_stock", "is_live", "is_vip", "is_paid", "is_official",
		"is_search", "is_article", "is_comment", "is_detail", "is_product", "is_video"} {
		if v, ok := m[g]; ok && truthy(v) {
			features["g:"+strings.TrimPrefix(g, "is_")] = true
		}
	}
	return features
}

// logFeatures 将特征名压缩成稳定顺序：已建模的特征优先，其次是字段/组合/保护位，
// 最后才是开放字段名和值 token。限制长度，避免一条样本写出几百个弱特征。
func (s *Scorer) logFeatures(features map[string]bool) []string {
	if len(features) == 0 {
		return nil
	}
	names := make([]string, 0, len(features))
	for name := range features {
		if strings.HasPrefix(name, "v:") {
			if _, known := s.model.Weights[name]; !known && !safeLogValue(strings.TrimPrefix(name, "v:")) {
				continue
			}
		}
		names = append(names, name)
	}
	rank := func(name string) int {
		if _, ok := s.model.Weights[name]; ok {
			return 0
		}
		switch {
		case strings.HasPrefix(name, "f:"):
			return 1
		case strings.HasPrefix(name, "c:"):
			return 2
		case strings.HasPrefix(name, "g:"):
			return 3
		case strings.HasPrefix(name, "p:"):
			return 4
		default:
			return 5
		}
	}
	sort.Slice(names, func(i, j int) bool {
		ri, rj := rank(names[i]), rank(names[j])
		if ri != rj {
			return ri < rj
		}
		return names[i] < names[j]
	})
	const maxFeatures = 96
	if len(names) > maxFeatures {
		names = names[:maxFeatures]
	}
	return names
}

// arrayIndex 取路径末尾的数组下标，用于“首页第一条更可能是广告位”这类位置特征。
func arrayIndex(path string) (int, bool) {
	i := strings.LastIndex(path, "[")
	if i < 0 || !strings.HasSuffix(path, "]") {
		return 0, false
	}
	n, err := strconv.Atoi(path[i+1 : len(path)-1])
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// hasZhAdText 只看长度受限的短字符串，命中常见中文广告词。
// 不作为强规则，只给模型一个弱特征，避免把标题里出现“推广”的正常内容一刀切。
func hasZhAdText(m map[string]interface{}) bool {
	words := []string{"广告", "推广", "赞助", "商单", "带货", "品牌合作"}
	for _, v := range m {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 256 {
			continue
		}
		for _, w := range words {
			if strings.Contains(s, w) {
				return true
			}
		}
	}
	return false
}

// safeLogValue 过滤掉请求级随机值（长数字、哈希、带长数字的 ID），
// 只保留稳定的语义 token，避免模型把某条内容 ID 当成广告特征。
func safeLogValue(tok string) bool {
	if tok == "" || len(tok) > 24 {
		return false
	}
	digits, hexLike, hasDigit := 0, true, false
	for _, r := range tok {
		if r >= '0' && r <= '9' {
			digits++
			hasDigit = true
			continue
		}
		hexLike = false
	}
	if digits == len(tok) {
		return false
	}
	if hexLike && len(tok) >= 12 {
		return false
	}
	if hasDigit && len(tok) >= 10 {
		return false
	}
	return true
}

func sigmoid(x float64) float64 {
	if x < -20 {
		return 0
	}
	if x > 20 {
		return 1
	}
	return 1 / (1 + math.Exp(-x))
}

func keyTokens(k string) []string {
	var b strings.Builder
	for i, r := range k {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			b.WriteByte(' ')
			continue
		}
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := rune(k[i-1])
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
				b.WriteByte(' ')
			}
		}
		b.WriteRune(r)
	}
	return splitTokens(b.String())
}

func valueTokens(v string) []string {
	var b strings.Builder
	for _, r := range v {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return splitTokens(b.String())
}

func pathTokens(p string) []string {
	p = strings.NewReplacer("[", ".", "]", ".", "_", ".", "-", ".").Replace(p)
	return splitTokens(normalizeDigits(p))
}

func normalizeDigits(s string) string {
	var b strings.Builder
	inDigit := false
	for _, r := range s {
		if r >= '0' && r <= '9' {
			if !inDigit {
				b.WriteByte('#')
				inDigit = true
			}
			continue
		}
		inDigit = false
		b.WriteRune(r)
	}
	return b.String()
}

func splitTokens(s string) []string {
	parts := strings.Fields(strings.ToLower(s))
	out := parts[:0]
	for _, p := range parts {
		if len(p) >= 2 && len(p) <= 40 {
			out = append(out, p)
		}
	}
	return out
}
