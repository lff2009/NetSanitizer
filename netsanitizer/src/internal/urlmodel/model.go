// Package urlmodel 提供一个面向 URL 的轻量线性分类模型。
//
// 设计目标：
//   - 纯 Go 推理，不依赖 ONNX/Python，适合路由器侧车；
//   - 特征只取 host/path/query 的词法和字符 n-gram，不读取响应体；
//   - 模型文件是普通 JSON，可在 DFI 侧车和离线工具之间对拍；
//   - 默认先验很保守，必须靠本地标签在线学习后才可能进入拦截。
//
// 它只回答“这个 URL 像不像广告/追踪端点”，不单独决定是否阻断。
package urlmodel

import (
	"encoding/json"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDim 是字符 n-gram 哈希桶数量。4096 在 N100 上单次特征提取
	// 通常远低于 0.1ms，模型 JSON 也只有几百 KB。
	DefaultDim = 4096
	// maxPathRunes/maxQueryRunes 限制单条 URL 的特征计算量，避免超长 URL
	// 把一次扫描拖成毫秒级。
	maxPathRunes  = 512
	maxQueryRunes = 256
)

// Model 是 URL 线性模型。Weights 的 key 是可读 token（u:p:ad）或哈希桶
// （u:g:3:1234），方便直接看模型文件解释。
type Model struct {
	Version    int                `json:"version"`
	Dim        int                `json:"dim"`
	Bias       float64            `json:"bias"`
	Weights    map[string]float64 `json:"weights"`
	Samples    uint64             `json:"samples"`
	Positives  uint64             `json:"positives"`
	Negatives  uint64             `json:"negatives"`
	Correct    uint64             `json:"correct"`
	UpdatedAt  time.Time          `json:"updated_at"`
	LastLoss   float64            `json:"last_loss,omitempty"`
	LastSource string             `json:"last_source,omitempty"`
}

// Prior 是冷启动模型。权重刻意保守：只有多个广告词法信号叠加时才可能
// 越过 0.8；普通视频、登录、静态资源路径有负权重。
func Prior() *Model {
	return &Model{
		Version: 1,
		Dim:     DefaultDim,
		Bias:    -4.2,
		Weights: map[string]float64{
			"u:p:ad":         1.6,
			"u:p:ads":        1.8,
			"u:p:adv":        1.4,
			"u:p:advert":     1.8,
			"u:p:adserver":   2.2,
			"u:p:adservice":  2.0,
			"u:p:banner":     1.6,
			"u:p:promo":      1.4,
			"u:p:promotion":  1.4,
			"u:p:sponsor":    1.2,
			"u:p:track":      1.2,
			"u:p:tracking":   1.2,
			"u:p:analytics":  0.8,
			"u:p:impression": 1.6,
			"u:p:click":      1.0,
			"u:p:beacon":     1.2,
			"u:p:creative":   1.0,
			"u:p:campaign":   1.0,
			"u:p:adslot":     1.6,
			"u:p:adunit":     1.6,
			"u:q:adid":       1.4,
			"u:q:ad_id":      1.4,
			"u:q:adslot":     1.6,
			"u:q:adunit":     1.6,
			"u:q:creative":   1.0,
			"u:q:campaign":   1.0,
			"u:q:gdt":        1.0,
			"u:p:video":      -1.2,
			"u:p:play":       -0.8,
			"u:p:stream":     -0.8,
			"u:p:api":        -0.4,
			"u:p:login":      -1.2,
			"u:p:signin":     -1.2,
			"u:p:static":     -0.6,
			"u:p:index":      -0.8,
			"u:q:sign":       -0.6,
			"u:q:token":      -0.4,
		},
	}
}

// Load 读取模型；文件不存在时返回先验而不是错误，方便冷启动。
func Load(path string) (*Model, error) {
	if path == "" {
		return Prior(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Prior(), nil
		}
		return nil, err
	}
	m := &Model{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, err
	}
	if m.Weights == nil {
		m.Weights = map[string]float64{}
	}
	if m.Dim <= 0 {
		m.Dim = DefaultDim
	}
	if m.Version == 0 {
		m.Version = 1
	}
	return m, nil
}

// Save 原子写模型文件。
func (m *Model) Save(path string) error {
	if m == nil || path == "" {
		return nil
	}
	m.UpdatedAt = time.Now()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Features 把 URL 压成稀疏特征。特征值做有界化，避免长 URL 仅靠长度
// 把 logit 推高；字符 n-gram 用 1/sqrt(n) 归一化。
func (m *Model) Features(raw string) map[string]float64 {
	u, err := parseURL(raw)
	if err != nil {
		return map[string]float64{}
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	path := strings.ToLower(u.Path)
	query := strings.ToLower(u.RawQuery)
	if len(path) > maxPathRunes {
		path = path[:maxPathRunes]
	}
	if len(query) > maxQueryRunes {
		query = query[:maxQueryRunes]
	}

	x := make(map[string]float64, 64)
	addHostTokens(x, host)
	addPathTokens(x, path)
	addQueryTokens(x, query)
	addLexicalFeatures(x, path, query)
	addNgrams(x, path+"?"+query, m.Dim)
	return x
}

func parseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, strconv.ErrSyntax
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	return url.Parse(raw)
}

func addHostTokens(x map[string]float64, host string) {
	if host == "" {
		return
	}
	for _, label := range splitTokens(host) {
		if len(label) < 2 || len(label) > 40 {
			continue
		}
		x["u:h:"+label] = 1
	}
	// 后缀特征让模型能泛化到同一广告域的新子域。这里只做保守的两段后缀，
	// 不追求完整 PSL；误判成本远高于多一个特征。
	labels := strings.Split(host, ".")
	if len(labels) >= 2 {
		x["u:s:"+strings.Join(labels[len(labels)-2:], ".")] = 1
	}
}

func addPathTokens(x map[string]float64, path string) {
	for _, seg := range strings.Split(path, "/") {
		for _, tok := range splitTokens(seg) {
			if len(tok) < 2 || len(tok) > 40 {
				continue
			}
			x["u:p:"+tok] = 1
		}
	}
}

func addQueryTokens(x map[string]float64, query string) {
	if query == "" {
		return
	}
	for _, part := range strings.Split(query, "&") {
		key := part
		if i := strings.IndexByte(part, '='); i >= 0 {
			key = part[:i]
		}
		key = strings.TrimSpace(key)
		if key == "" || len(key) > 40 {
			continue
		}
		x["u:q:"+key] = 1
	}
}

func addLexicalFeatures(x map[string]float64, path, query string) {
	x["u:n:path_len"] = clamp01(float64(len(path)) / 160)
	x["u:n:depth"] = clamp01(float64(strings.Count(path, "/")) / 8)
	x["u:n:query_len"] = clamp01(float64(len(query)) / 160)
	digits, alpha := 0, 0
	for _, r := range path {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'z':
			alpha++
		}
	}
	if total := digits + alpha; total > 0 {
		x["u:n:digit_ratio"] = clamp01(float64(digits) / float64(total))
	}
	x["u:n:hyphen"] = clamp01(float64(strings.Count(path, "-")) / 8)
	x["u:n:underscore"] = clamp01(float64(strings.Count(path, "_")) / 8)
	x["u:n:pct"] = clamp01(float64(strings.Count(path, "%")) / 8)
	// 扩展名是强信号：.js/.json 更常见于 API，.mp4/.m3u8 是媒体。
	if i := strings.LastIndexByte(path, '.'); i >= 0 && i < len(path)-1 {
		ext := path[i+1:]
		if len(ext) <= 8 && !strings.ContainsAny(ext, "/?&=") {
			x["u:e:"+ext] = 1
		}
	}
}

func addNgrams(x map[string]float64, s string, dim int) {
	if dim <= 0 {
		dim = DefaultDim
	}
	// 只保留字母数字，减少分隔符 n-gram 的噪声。
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	clean := strings.Join(strings.Fields(b.String()), " ")
	if len(clean) < 3 {
		return
	}
	count := 0
	for n := 3; n <= 4; n++ {
		for i := 0; i+n <= len(clean); i++ {
			if strings.ContainsRune(clean[i:i+n], ' ') {
				continue
			}
			h := fnv32a(clean[i : i+n])
			x["u:g:"+strconv.Itoa(n)+":"+strconv.Itoa(int(h%uint32(dim)))] = 1
			count++
		}
	}
	if count == 0 {
		return
	}
	// 同一个 URL 的 n-gram 数量差异很大，按 sqrt 归一化，避免长查询串
	// 通过特征数量本身把概率推高。
	scale := 1 / math.Sqrt(float64(count))
	for k := range x {
		if strings.HasPrefix(k, "u:g:") {
			x[k] = scale
		}
	}
}

func splitTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '/' || r == '-' || r == '_' || r == '?' || r == '&' || r == '=' || r == ':' || r == ';' || r == ','
	})
}

func fnv32a(s string) uint32 {
	const offset = 2166136261
	const prime = 16777619
	h := uint32(offset)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= prime
	}
	return h
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// Probability 返回 URL 属于广告/追踪端点的概率。
func (m *Model) Probability(raw string) (float64, []string) {
	if m == nil {
		return 0, nil
	}
	x := m.Features(raw)
	z := m.Bias
	type term struct {
		name string
		w    float64
	}
	terms := make([]term, 0, len(x))
	for k, v := range x {
		if v == 0 {
			continue
		}
		w := m.Weights[k]
		z += w * v
		if w > 0 {
			terms = append(terms, term{k, w * v})
		}
	}
	sort.Slice(terms, func(i, j int) bool { return terms[i].w > terms[j].w })
	reasons := make([]string, 0, 4)
	for _, t := range terms {
		if strings.HasPrefix(t.name, "u:g:") {
			continue
		}
		reasons = append(reasons, strings.TrimPrefix(t.name, "u:"))
		if len(reasons) >= 4 {
			break
		}
	}
	return sigmoid(z), reasons
}

// Train 用一条 URL 标签做在线 SGD。label=1 表示广告/追踪端点。
// source 只用于诊断，不参与计算。
func (m *Model) Train(raw string, label int, source string, lr, sampleWeight float64) {
	if m == nil {
		return
	}
	x := m.Features(raw)
	if len(x) == 0 {
		return
	}
	if lr <= 0 {
		lr = 0.05
	}
	if m.Samples > 0 {
		lr /= 1 + float64(m.Samples)/1000
	}
	if sampleWeight <= 0 {
		sampleWeight = 1
	}
	p, _ := m.Probability(raw)
	y := 0.0
	if label > 0 {
		y = 1
	}
	err := y - p
	weight := sampleWeight
	if label > 0 {
		ratio := float64(m.Negatives+1) / float64(m.Positives+1)
		weight *= math.Min(6, math.Max(1, ratio))
	}
	m.Bias = clamp(m.Bias+lr*weight*err, -8, 2)
	for name, v := range x {
		if v == 0 {
			continue
		}
		w := m.Weights[name]
		w += lr * weight * (err*v - 0.0005*w)
		m.Weights[name] = clamp(w, -6, 6)
	}
	m.Samples++
	if label > 0 {
		m.Positives++
	} else {
		m.Negatives++
	}
	if (p >= 0.5) == (label > 0) {
		m.Correct++
	}
	m.LastLoss = math.Abs(err)
	m.LastSource = source
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Accuracy 返回累计弱标签准确率。
func (m *Model) Accuracy() float64 {
	if m == nil || m.Samples == 0 {
		return 0
	}
	return float64(m.Correct) * 100 / float64(m.Samples)
}

// Ready 表示模型已经积累了足够的本地标签，可以参与拦截门控。
func (m *Model) Ready(minSamples, minPositives uint64) bool {
	if m == nil {
		return false
	}
	if minSamples == 0 {
		minSamples = 200
	}
	if minPositives == 0 {
		minPositives = 20
	}
	return m.Samples >= minSamples && m.Positives >= minPositives
}

func sigmoid(z float64) float64 {
	if z < -18 {
		return 0
	}
	if z > 18 {
		return 1
	}
	return 1 / (1 + math.Exp(-z))
}
