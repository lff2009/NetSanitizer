package dfi

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

// LinearModel 是 DFI 的在线线性分类模型。它只需要几十个数值特征，
// 不依赖外部推理框架，路由器上可以把模型文件保持在几 KB。
//
// 模型输出的是"这条流像不像广告/追踪流量"的概率。学习模式下用现有引擎
// 的拦截结果做弱标签，拦截模式再把高置信度结果写入 block.json。
type LinearModel struct {
	Version    int                `json:"version"`
	Bias       float64            `json:"bias"`
	Weights    map[string]float64 `json:"weights"`
	Samples    uint64             `json:"samples"`
	Positives  uint64             `json:"positives"`
	Negatives  uint64             `json:"negatives"`
	Correct    uint64             `json:"correct"`
	UpdatedAt  time.Time          `json:"updated_at"`
	LastLoss   float64            `json:"last_loss"`
	LastSource string             `json:"last_source,omitempty"`

	// GBDT 是离线树模型，不写进 model.json（体积大、更新频率低）。
	// 它只提供融合概率；在线 SGD 仍只更新线性权重。
	GBDT       *GBDTModel `json:"-"`
	GBDTWeight float64    `json:"gbdt_weight,omitempty"`
}

// PriorModel 是冷启动权重，形状与 P1 启发式打分接近但更保守。
// 首次运行没有样本时，模型概率不会直接把普通 HTTPS 判成广告。
func PriorModel() *LinearModel {
	return &LinearModel{
		Version: 1,
		Bias:    -4.6,
		Weights: map[string]float64{
			"b:udp443":         1.8,
			"b:tcp443":         0.55,
			"b:tcp80":          0.25,
			"n:down_ratio":     2.4,
			"n:down_large":     1.2,
			"n:avg_down":       1.0,
			"n:bytes_mid":      0.8,
			"n:bursts":         0.8,
			"n:iat_slow":       0.7,
			"n:tiny":           -1.0,
			"n:avg_packet_low": -0.8,
			"n:bytes_huge":     -0.7,
			"n:duration_long":  -0.5,
			"n:packets_low":    -1.0,
		},
		Samples: 0,
	}
}

// LoadModel 读取模型；文件不存在或损坏时返回冷启动模型。
func LoadModel(path string) (*LinearModel, error) {
	if path == "" {
		return PriorModel(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return PriorModel(), nil
		}
		return nil, err
	}
	// 文件存在时从空模型开始反序列化。不能先放 PriorModel 再 unmarshal：
	// JSON 里缺失的权重会保留 prior 值，实际模型与文件内容不一致。
	m := &LinearModel{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if m.Weights == nil {
		m.Weights = map[string]float64{}
	}
	return m, nil
}

// Save 原子写模型文件，避免 DFI 重启时读到半截 JSON。
func (m *LinearModel) Save(path string) error {
	if path == "" {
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

// Features 把一条流压成模型输入。所有值都做了有界归一化，
// 避免 1GB 下载和 4KB 请求在权重上差出几个数量级。
// ModelFeatures 兼容旧调用：没有显式 host 时只从 Record.SNI 取域名。
func ModelFeatures(f Features, r flow.Record) map[string]float64 {
	return ModelFeaturesForHost(f, r, r.SNI)
}

// ModelFeaturesForHost 在流形状特征之外加入 host 词法特征。
//
// DFI 的线上 host 往往来自 DNS 映射或 QUIC SNI，并不一定是 Record.SNI，
// 所以调用方应把已经解析出的 host 显式传进来。
//
// 词法特征只使用域名标签，不把完整 host 当特征：
//   - lx:tok:*     广告/追踪/内容语义 token，例如 ad、ads、promotion、video、cdn
//   - lx:suffix:*  可注册后缀，例如 qznovelvod.com、zijieapi.com、bilivideo.cn
//
// 后缀特征让模型能识别同一广告 CDN 下的新子域；token 特征让模型在未见过的
// 域名上仍能利用 ad/ads/promotion 等词法信号。生产旧模型没有这些权重，
// 读到未知权重时按 0 处理，不会因为新增特征改变旧模型行为。
func ModelFeaturesForHost(f Features, r flow.Record, host string) map[string]float64 {
	x := modelFlowFeatures(f, r)
	addHostLexicalFeatures(x, host)
	return x
}

func modelFlowFeatures(f Features, r flow.Record) map[string]float64 {
	x := map[string]float64{
		"b:udp443": 0,
		"b:tcp443": 0,
		"b:tcp80":  0,
	}
	if r.Proto == "udp" && r.ServerPort == 443 {
		x["b:udp443"] = 1
	}
	if r.Proto == "tcp" && r.ServerPort == 443 {
		x["b:tcp443"] = 1
	}
	if r.Proto == "tcp" && r.ServerPort == 80 {
		x["b:tcp80"] = 1
	}
	x["n:down_ratio"] = clamp01(f.DownRatio)
	x["n:down_large"] = clamp01(f.LargePktRatio)
	x["n:tiny"] = clamp01(f.TinyPktRatio)
	x["n:avg_down"] = clamp01(math.Log1p(f.AvgDownPkt) / 8)
	x["n:avg_packet_low"] = 0
	if f.AvgPacket > 0 && f.AvgPacket < 300 {
		x["n:avg_packet_low"] = 1
	}
	x["n:bytes_mid"] = 0
	if f.Bytes >= 4096 && f.Bytes <= 300*1024 {
		x["n:bytes_mid"] = 1
	}
	x["n:bytes_huge"] = 0
	if f.Bytes > 2*1024*1024 {
		x["n:bytes_huge"] = 1
	}
	x["n:duration_long"] = 0
	if f.DurationMS > 120000 {
		x["n:duration_long"] = 1
	}
	x["n:packets_low"] = 0
	if f.Packets < 4 {
		x["n:packets_low"] = 1
	}
	x["n:bursts"] = clamp01(math.Log1p(float64(f.Bursts)) / 3)
	x["n:iat_slow"] = clamp01(float64(f.IATBins[5]+f.IATBins[6]+f.IATBins[7]) / math.Max(1, float64(f.Packets)))

	// v2：从“形状够大”扩展到下载结构、包长/间隔分布、首包序列和跨流 host 复用。
	x["n:down_pkt_ratio"] = clamp01(float64(f.DownPackets) / math.Max(1, float64(f.Packets)))
	x["n:dir_switch_rate"] = clamp01(float64(f.DirChanges) / math.Max(1, float64(f.Packets)))
	x["n:max_gap"] = clamp01(math.Log1p(float64(f.MaxGapMS)) / 10)
	x["n:down_bps"] = clamp01(math.Log1p(f.DownBPS) / 20)
	x["n:avg_up"] = clamp01(math.Log1p(f.AvgUpPacket) / 8)
	x["n:small_ratio"] = clamp01(f.SmallPktRatio)
	x["n:pkt_len_entropy"] = clamp01(entropyBins(f.PktLenBins) / 3)
	x["n:iat_entropy"] = clamp01(entropyBins(f.IATBins) / 3)
	x["n:syn_ratio"] = clamp01(float64(f.Syn) / math.Max(1, float64(f.Packets)))
	x["n:fin_ratio"] = clamp01(float64(f.Fin) / math.Max(1, float64(f.Packets)))
	x["n:rst_ratio"] = clamp01(float64(f.Rst) / math.Max(1, float64(f.Packets)))
	x["n:down_burst"] = clamp01(f.DownRatio) * clamp01(float64(f.Bursts)/4)
	if f.DurationMS > 0 {
		x["n:burst_rate"] = clamp01(float64(f.Bursts) / (float64(f.DurationMS) / 1000))
	}

	firstDown, firstUp, firstSpan, firstDownPkts, firstBurst := firstPacketStats(r)
	total := firstDown + firstUp
	if total > 0 {
		x["n:first_down"] = clamp01(firstDown / total)
		x["n:first_up"] = clamp01(firstUp / total)
	}
	x["n:first_down_pkts"] = clamp01(float64(firstDownPkts) / 16)
	x["n:first_span"] = clamp01(math.Log1p(firstSpan) / 10)
	if firstDown > 0 {
		x["n:first_burst"] = clamp01(firstBurst / firstDown)
	}
	return x
}

// hostLexicalTokens 是域名标签里常见的广告/追踪/内容语义词。
// 只做标签级匹配，避免把 download 里的 ad 子串误当成广告词。
var hostLexicalTokens = []string{
	"ad", "ads", "adv", "advert", "adserver", "adfox",
	"promotion", "promo", "sponsor", "banner",
	"track", "tracker", "telemetry", "analytics", "metric", "stat", "log", "logs",
	"beacon", "click", "impression", "imp",
	"video", "media", "cdn", "img", "image", "static", "play", "stream", "vod",
}

func addHostLexicalFeatures(x map[string]float64, host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return
	}
	labels := strings.FieldsFunc(host, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || r == '/'
	})
	for _, label := range labels {
		if label == "" {
			continue
		}
		for _, tok := range hostLexicalTokens {
			match := label == tok
			// ads3-normal-lq / adserver / tracker2 这类带数字或复合后缀的标签，
			// 对长度 >=3 的 token 允许前缀匹配；ad 本身太短，只接受精确标签。
			if !match && len(tok) >= 3 {
				match = strings.HasPrefix(label, tok)
			}
			if match {
				x["lx:tok:"+tok] = 1
			}
		}
	}
	if suffix := registrableSuffix(host); suffix != "" {
		x["lx:suffix:"+suffix] = 1
	}
}

// registrableSuffix 取主机名的可注册后缀，用于表达“同一个广告/CDN 域”。
// 不追求完整 PSL，覆盖常见二级 TLD 即可；无法判断时退化为最后两段。
func registrableSuffix(host string) string {
	labels := strings.Split(strings.Trim(host, "."), ".")
	if len(labels) < 2 {
		return ""
	}
	idx := len(labels) - 2
	switch labels[len(labels)-1] {
	case "cn", "uk", "jp", "kr", "de", "fr", "au", "nz", "br", "in", "ru",
		"es", "it", "nl", "se", "no", "fi", "pl", "pt", "ca", "us":
		if len(labels) >= 3 {
			switch labels[len(labels)-2] {
			case "com", "net", "org", "gov", "edu":
				idx = len(labels) - 3
			}
		}
	}
	if idx < 0 {
		return ""
	}
	suffix := strings.Join(labels[idx:], ".")
	if len(suffix) > 64 {
		return ""
	}
	return suffix
}

func entropyBins(bins [8]uint64) float64 {
	var total uint64
	for _, v := range bins {
		total += v
	}
	if total == 0 {
		return 0
	}
	var h float64
	for _, v := range bins {
		if v == 0 {
			continue
		}
		p := float64(v) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

func firstPacketStats(r flow.Record) (down, up, span float64, downPkts, maxBurst float64) {
	if len(r.FirstPackets) == 0 {
		return 0, 0, 0, 0, 0
	}
	start := r.FirstPackets[0].OffsetMS
	last := start
	for _, p := range r.FirstPackets {
		if p.OffsetMS < start {
			start = p.OffsetMS
		}
		if p.OffsetMS > last {
			last = p.OffsetMS
		}
		if p.Dir == "down" {
			down += float64(p.Len)
			downPkts++
		} else {
			up += float64(p.Len)
		}
	}
	span = float64(last - start)
	// 前 16 包里连续下行字节的最大连段，用来区分“一个下行 burst”和“上下行交替控制”。
	var cur float64
	for _, p := range r.FirstPackets {
		if p.Dir == "down" {
			cur += float64(p.Len)
			if cur > maxBurst {
				maxBurst = cur
			}
		} else {
			cur = 0
		}
	}
	return down, up, span, downPkts, maxBurst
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

// WithoutHostFeatures 返回去掉 h:* host 上下文的特征副本，用于
// flow-only 模型评估和未知 host 门控。请求上下文 c:* 保留。
func WithoutHostFeatures(x map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(x))
	for k, v := range x {
		if len(k) >= 2 && k[0] == 'h' && k[1] == ':' {
			continue
		}
		out[k] = v
	}
	return out
}

// Probability/linearProbability 的实现在 gbdt.go：前者负责线性+GBDT 融合，
// 后者保留旧线性解释路径；在线训练只更新线性部分。

func sortTerms[T any](items []T, weight func(T) float64) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && weight(items[j]) > weight(items[j-1]); j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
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

// Train 用一条弱标签样本更新模型。label=1 表示现有引擎已拦截或高置信度广告。
// 学习率随样本数衰减，避免后期单条误标把模型拉偏。
func (m *LinearModel) Train(x map[string]float64, label int, source string, lr float64) {
	m.TrainWeighted(x, label, source, lr, 1)
}

// TrainWeighted 在 Train 的基础上加入样本可信度权重。DFI 的标签来自现有引擎
// 和启发式，engine-block 是已知正例，engine-allow 只是低分弱负例，
// heuristic 标签更弱，因此不能和人工标签同权。
func (m *LinearModel) TrainWeighted(x map[string]float64, label int, source string, lr, sampleWeight float64) {
	if m == nil {
		return
	}
	if lr <= 0 {
		lr = 0.08
	}
	if m.Samples > 0 {
		lr /= (1 + float64(m.Samples)/800)
	}
	if sampleWeight <= 0 {
		sampleWeight = 1
	}
	p, _ := m.linearProbability(x)
	y := 0.0
	if label > 0 {
		y = 1.0
	}
	err := y - p
	// 弱标签天然不平衡：现有引擎拦截事件远少于普通流。给正例按负正比例加权，
	// 上限 8 倍，避免模型退化成“全部判负、准确率 100%”。
	weight := sampleWeight
	if label > 0 {
		ratio := float64(m.Negatives+1) / float64(m.Positives+1)
		weight *= math.Min(8, math.Max(1, ratio))
	}
	m.Bias += lr * weight * err
	for name, v := range x {
		if v == 0 {
			continue
		}
		w := m.Weights[name]
		w += lr * weight * (err*v - 0.0005*w)
		m.Weights[name] = w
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

// Accuracy 返回累计弱标签准确率。
func (m *LinearModel) Accuracy() float64 {
	if m == nil || m.Samples == 0 {
		return 0
	}
	return float64(m.Correct) * 100 / float64(m.Samples)
}

// Ready 表示模型是否已经积累了足够样本，可以进入拦截模式。
func (m *LinearModel) Ready(minSamples, minPositives uint64) bool {
	if m == nil {
		return false
	}
	if minSamples == 0 {
		minSamples = 200
	}
	if minPositives == 0 {
		minPositives = 30
	}
	return m.Samples >= minSamples && m.Positives >= minPositives
}
