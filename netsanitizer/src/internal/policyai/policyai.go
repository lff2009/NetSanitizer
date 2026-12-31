// Package policyai 提供策略候选的本地、可解释判断。
//
// 它只消费候选自身字段和 host/path 词法，不联网、不读取用户浏览内容。
// 当前版本是候选级线性评分模型（policy-local-v1）；等候选标签积累到
// 200-500 条后，可以把权重替换成同结构的 GBDT 模型，RPC 与 LuCI 不变。
package policyai

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Entry 是 policy-candidates.json 中单条候选的最小字段集。
type Entry struct {
	Key         string         `json:"key"`
	Engine      string         `json:"engine"`
	Scope       string         `json:"scope"`
	Host        string         `json:"host"`
	Path        string         `json:"path"`
	State       string         `json:"state"`
	Score       float64        `json:"score"`
	Probability float64        `json:"probability"`
	Hits        int            `json:"hits"`
	Allows      int            `json:"allows"`
	Ready       bool           `json:"ready"`
	Sources     []string       `json:"sources"`
	SourceHits  map[string]int `json:"source_hits"`
	Rule        string         `json:"rule"`
	Reason      string         `json:"reason"`
	FirstSeen   string         `json:"first_seen"`
	LastSeen    string         `json:"last_seen"`
	UpdatedAt   string         `json:"updated_at"`
}

// Store 是策略候选存储文件。
type Store struct {
	Version any     `json:"version"`
	Total   int     `json:"total"`
	Entries []Entry `json:"entries"`
}

// Thresholds 是裁决阈值。
type Thresholds struct {
	Ad    float64 `json:"ad"`
	Legit float64 `json:"legit"`
}

// Config 是本地候选模型。权重按“特征值 × 权重”累加到 logit。
type Config struct {
	Version          string             `json:"version"`
	Bias             float64            `json:"bias"`
	Weights          map[string]float64 `json:"weights"`
	Thresholds       Thresholds         `json:"thresholds"`
	KnownAdHosts     []string           `json:"known_ad_hosts"`
	KnownBenignHosts []string           `json:"known_benign_hosts"`
}

// Result 是单条候选的本地判断结果。
type Result struct {
	Key           string             `json:"key"`
	Host          string             `json:"host"`
	Path          string             `json:"path"`
	Verdict       string             `json:"verdict"` // ad / tracker / legit / unknown
	Action        string             `json:"action"`  // promote / reject / manual
	Label         string             `json:"label"`   // 建议晋级 / 建议拒绝 / 人工复核
	Confidence    float64            `json:"confidence"`
	Probability   float64            `json:"probability"`
	Score         int                `json:"score"`
	Model         string             `json:"model"`
	Reasons       []string           `json:"reasons"`
	Features      map[string]float64 `json:"features"`
	Contributions map[string]float64 `json:"contributions"`
	Thresholds    Thresholds         `json:"thresholds"`
}

var (
	adTokenSet = map[string]bool{
		"ad": true, "ads": true, "advert": true, "adverts": true,
		"adserver": true, "adserv": true, "adservice": true, "adsense": true,
		"adzone": true, "adunit": true, "banner": true, "banners": true,
		"promo": true, "promos": true, "promotion": true, "promotions": true,
		"track": true, "tracker": true, "trackers": true, "tracking": true,
		"click": true, "clicks": true, "imp": true, "impression": true,
		"impressions": true, "pixel": true, "pixels": true, "sponsor": true,
		"sponsored": true, "affiliate": true, "affiliates": true, "beacon": true,
		"beacons": true, "telemetry": true, "metrics": true, "analytics": true,
		"stat": true, "stats": true, "log": true, "logs": true,
		"preroll": true, "midroll": true, "vast": true, "vpaid": true,
		"doubleclick": true,
	}
	staticExt = map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
		".svg": true, ".ico": true, ".css": true, ".js": true, ".woff": true,
		".woff2": true, ".ttf": true, ".otf": true, ".mp4": true, ".m3u8": true,
		".ts": true, ".json": true,
	}
	smallImageRe = regexp.MustCompile(`[-_](\d{1,3})[-_](\d{1,3})\.(?:png|jpe?g|webp|gif)$`)
)

// DefaultConfig 返回内置基线。部署时会把同样内容写到
// /etc/netsanitizer/policy-ai.json，方便现场调权重和域名表。
func DefaultConfig() Config {
	return Config{
		Version: "policy-local-v1",
		Bias:    -1.2,
		Weights: map[string]float64{
			"known_ad_host": 3.2,
			"known_benign":  -2.8,
			"host_adword":   2.5,
			"path_adword":   2.0,
			"score":         1.2,
			"probability":   1.0,
			"allow_ratio":   -1.5,
			"hit_ratio":     0.8,
			"multi_source":  0.6,
			"ready":         0.2,
			"path_static":   -0.4,
			"image_small":   0.3,
			"host_entropy":  0.4,
			"path_entropy":  0.3,
			"reason_adword": 0.6,
		},
		Thresholds: Thresholds{Ad: 0.62, Legit: 0.38},
		KnownAdHosts: []string{
			"doubleclick.net", "googlesyndication.com", "googleadservices.com",
			"adservice.google.com", "amazon-adsystem.com", "adsrvr.org",
			"adnxs.com", "criteo.com", "criteo.net", "taboola.com",
			"outbrain.com", "scorecardresearch.com", "moatads.com",
			"adroll.com", "smartadserver.com", "pubmatic.com",
			"rubiconproject.com", "openx.net", "yieldmo.com", "zedo.com",
			"sizmek.com", "flashtalking.com", "lijit.com", "sovrn.com",
			"sharethrough.com", "teads.tv", "bidswitch.net", "casalemedia.com",
			"contextweb.com", "gumgum.com", "indexexchange.com", "innity.com",
			"districtm.io", "adform.net", "adsymptotic.com", "adsafeprotected.com",
			"ads3-normal-lq.zijieapi.com", "ads5-normal-lq.zijieapi.com",
			"p3-ad-sign.byteimg.com", "p9-ad-sign.byteimg.com",
			"v5-se-sjy-daily-reading-ad.qznovelvod.com",
			"v13-reading-ad.qznovelvod.com", "mon.snssdk.com",
			"px.wpk.quark.cn",
		},
		KnownBenignHosts: []string{
			"alicdn.com", "aliyuncs.com", "myqcloud.com", "qcloud.com",
			"qiniu.com", "bdstatic.com", "byteimg.com", "bytedance.com",
			"gstatic.com", "googleapis.com", "accounts.google.com",
			"www.google.com", "weixin.qq.com", "qq.com", "bilibili.com",
			"hdslb.com", "youku.com", "iqiyi.com", "qiyi.com", "douyin.com",
			"kuaishou.com", "xiaohongshu.com", "zhihu.com", "weibo.com",
			"sina.com.cn", "sohu.com", "163.com", "baidu.com", "bing.com",
			"microsoft.com", "apple.com", "icloud.com", "tmall.com",
			"taobao.com", "jd.com", "pinduoduo.com",
		},
	}
}

// LoadConfig 读取模型配置；文件不存在或解析失败时回退到内置基线。
// 返回的 error 仅用于提示，调用方应继续使用返回的 Config。
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	var user Config
	if err := json.Unmarshal(b, &user); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	mergeConfig(&cfg, user)
	return cfg, nil
}

func mergeConfig(dst *Config, src Config) {
	if src.Version != "" {
		dst.Version = src.Version
	}
	if src.Bias != 0 {
		dst.Bias = src.Bias
	}
	if src.Thresholds.Ad > 0 && src.Thresholds.Ad < 1 {
		dst.Thresholds.Ad = src.Thresholds.Ad
	}
	if src.Thresholds.Legit > 0 && src.Thresholds.Legit < 1 {
		dst.Thresholds.Legit = src.Thresholds.Legit
	}
	if len(src.Weights) > 0 {
		for k, v := range src.Weights {
			dst.Weights[k] = v
		}
	}
	if len(src.KnownAdHosts) > 0 {
		dst.KnownAdHosts = src.KnownAdHosts
	}
	if len(src.KnownBenignHosts) > 0 {
		dst.KnownBenignHosts = src.KnownBenignHosts
	}
}

// LoadStore 读取候选存储。
func LoadStore(path string) (*Store, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st Store
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &st, nil
}

// Find 按完整 key 查找；兼容直接传 host 的用法。
func (s *Store) Find(key string) (*Entry, bool) {
	key = strings.TrimSpace(key)
	for i := range s.Entries {
		if s.Entries[i].Key == key {
			return &s.Entries[i], true
		}
	}
	if key != "" {
		for i := range s.Entries {
			if strings.EqualFold(s.Entries[i].Host, key) {
				return &s.Entries[i], true
			}
		}
	}
	return nil, false
}

// Judge 对单条候选打分并给出本地建议。
func (c Config) Judge(e Entry) Result {
	features := extractFeatures(e, c)
	contributions := make(map[string]float64, len(features))
	logit := c.Bias
	for name, value := range features {
		w, ok := c.Weights[name]
		if !ok || w == 0 || value == 0 {
			continue
		}
		contrib := w * value
		contributions[name] = contrib
		logit += contrib
	}
	p := sigmoid(logit)
	verdict := "unknown"
	action := "manual"
	label := "人工复核"
	if p >= c.Thresholds.Ad {
		verdict = "ad"
		action = "promote"
		label = "建议晋级"
	} else if p <= c.Thresholds.Legit {
		verdict = "legit"
		action = "reject"
		label = "建议拒绝"
	}
	if verdict == "ad" && features["path_adword"] == 0 && features["host_adword"] == 0 &&
		features["known_ad_host"] == 0 {
		// 没有词法/域名证据、只是 DFI 分数高时，仍标成可疑，但不直接把
		// “可疑”说成广告，避免页面误导人工。
		verdict = "suspicious"
		label = "建议人工确认"
		action = "manual"
	}
	if verdict == "ad" && features["path_adword"] > 0 && features["known_ad_host"] == 0 &&
		features["host_adword"] == 0 {
		verdict = "tracker"
	}

	reasons := buildReasons(features, contributions)
	if len(reasons) == 0 {
		reasons = []string{"证据不足，建议人工复核"}
	}
	return Result{
		Key:           e.Key,
		Host:          e.Host,
		Path:          e.Path,
		Verdict:       verdict,
		Action:        action,
		Label:         label,
		Confidence:    round4(math.Max(p, 1-p)),
		Probability:   round4(p),
		Score:         int(math.Round(p * 100)),
		Model:         c.Version,
		Reasons:       reasons,
		Features:      features,
		Contributions: contributions,
		Thresholds:    c.Thresholds,
	}
}

func extractFeatures(e Entry, c Config) map[string]float64 {
	host := normalizeHost(e.Host)
	path := strings.ToLower(strings.TrimSpace(e.Path))
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	f := map[string]float64{
		"score":         clamp01(percent(e.Score)),
		"probability":   clamp01(percent(e.Probability)),
		"host_adword":   clamp01(float64(countAdTokens(host)) / 2.0),
		"path_adword":   clamp01(float64(countAdTokens(path)) / 2.0),
		"known_ad_host": boolFloat(matchHost(host, c.KnownAdHosts)),
		"known_benign":  boolFloat(matchHost(host, c.KnownBenignHosts)),
		"allow_ratio":   ratio(e.Allows, e.Hits),
		"hit_ratio":     ratio(e.Hits, e.Allows),
		"multi_source":  boolFloat(uniqueSources(e.Sources) >= 2),
		"ready":         boolFloat(e.Ready),
		"path_static":   boolFloat(isStaticPath(path) && countAdTokens(path) == 0),
		"image_small":   boolFloat(isSmallImage(path)),
		"host_entropy":  clamp01((entropy(host) - 2.8) / 1.2),
		"path_entropy":  clamp01((entropy(path) - 3.2) / 1.2),
		"reason_adword": boolFloat(countAdTokens(strings.ToLower(e.Reason)) > 0),
	}
	return f
}

func buildReasons(f map[string]float64, c map[string]float64) []string {
	type item struct {
		name  string
		text  string
		score float64
	}
	texts := map[string]string{
		"known_ad_host": "命中已知广告/追踪域名",
		"known_benign":  "命中已知正常/CDN 域名",
		"host_adword":   "Host 含广告/追踪词",
		"path_adword":   "路径含广告/追踪词",
		"score":         "DFI 评分较高",
		"probability":   "DFI 概率较高",
		"allow_ratio":   "放行次数偏高，误杀风险",
		"hit_ratio":     "命中次数偏高",
		"multi_source":  "多引擎/多来源共识",
		"ready":         "候选已可复核",
		"path_static":   "路径为静态资源",
		"image_small":   "小尺寸图片（常见广告像素）",
		"host_entropy":  "Host 随机度较高",
		"path_entropy":  "路径随机度较高",
		"reason_adword": "候选原因含广告/追踪词",
	}
	var items []item
	for name, contrib := range c {
		if math.Abs(contrib) < 0.15 {
			continue
		}
		// 大厂 CDN 子域既在 benign 表又在 known_ad 表时，不要再输出
		// “已知正常域名”，否则页面会同时显示互相矛盾的两条依据。
		if name == "known_benign" && f["known_ad_host"] > 0 {
			continue
		}
		text, ok := texts[name]
		if !ok {
			text = name
		}
		items = append(items, item{name: name, text: text, score: math.Abs(contrib)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].score > items[j].score })
	out := make([]string, 0, 5)
	for _, it := range items {
		if len(out) >= 5 {
			break
		}
		out = append(out, it.text)
	}
	return out
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	return host
}

func matchHost(host string, list []string) bool {
	if host == "" {
		return false
	}
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func countAdTokens(s string) int {
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
	n := 0
	for _, t := range tokens {
		if adTokenSet[t] {
			n++
		}
	}
	return n
}

func isStaticPath(path string) bool {
	for ext := range staticExt {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

func isSmallImage(path string) bool {
	m := smallImageRe.FindStringSubmatch(path)
	if len(m) != 3 {
		return false
	}
	var w, h int
	fmt.Sscanf(m[1], "%d", &w)
	fmt.Sscanf(m[2], "%d", &h)
	return w > 0 && h > 0 && w <= 120 && h <= 120
}

func uniqueSources(s []string) int {
	seen := map[string]bool{}
	for _, v := range s {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			seen[v] = true
		}
	}
	return len(seen)
}

func percent(v float64) float64 {
	if v > 1 {
		return v / 100.0
	}
	return v
}

func ratio(a, b int) float64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a+b == 0 {
		return 0
	}
	return float64(a) / float64(a+b+1)
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[byte]int{}
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	for _, n := range counts {
		p := float64(n) / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

func sigmoid(v float64) float64 {
	// 防止极端 logit 溢出；候选分数本身就在小范围内。
	if v > 40 {
		return 1
	}
	if v < -40 {
		return 0
	}
	return 1 / (1 + math.Exp(-v))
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

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
