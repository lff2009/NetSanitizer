// Package latent 是 AdVersa 类“难扰动特征”的轻量影子模型。
//
// 当前版本不加载外部大模型：它把 URL 的 host/path 结构、路径 token、
// 查询参数名，以及 HTML/JS 中的稳定结构 token 哈希到固定维度，再用离线
// 训练出的线性权重打分。模型文件不存在时退回保守的关键词/结构启发式，
// 仍然只记录 shadow 候选。
package latent

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

type Model struct {
	Dim       int       `json:"dim"`
	Bias      float64   `json:"bias"`
	Weights   []float64 `json:"weights"`
	Version   string    `json:"version"`
	HashMode  string    `json:"hash_mode,omitempty"`
	Threshold float64   `json:"threshold,omitempty"`
	Notes     string    `json:"notes,omitempty"`
}

type Result struct {
	Score   float64  `json:"score"`
	Model   string   `json:"model"`
	Reasons []string `json:"reasons,omitempty"`
}

func Load(path string) (*Model, error) {
	if path == "" {
		return nil, fmt.Errorf("empty model path")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Model
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Dim < 32 || m.Dim > 65536 || len(m.Weights) != m.Dim {
		return nil, fmt.Errorf("invalid latent model dim=%d weights=%d", m.Dim, len(m.Weights))
	}
	if m.HashMode == "" && m.Version == "latent-v2" {
		m.HashMode = "signed2"
	}
	return &m, nil
}

func (m *Model) Score(rawURL string, body []byte) Result {
	if m == nil || m.Dim == 0 {
		return heuristic(rawURL, body)
	}
	fs := FeatureKeys(rawURL, body)
	score := m.Bias
	contribs := make([]featureContrib, 0, len(fs))
	for _, f := range fs {
		i, sign := HashFeature(f, m.Dim, m.HashMode)
		w := m.Weights[i] * sign
		score += w
		contribs = append(contribs, featureContrib{key: f, value: w})
	}
	score = sigmoid(score)
	reasons := []string{}
	if score >= 0.50 {
		reasons = topFeatures(contribs, 4)
	}
	return Result{Score: score, Model: modelName(m.Version), Reasons: reasons}
}

// Store 负责模型文件热加载。Score 在每次调用时最多每 30 秒检查一次 mtime，
// 这样替换 /etc/netsanitizer/latent.model.json 后不需要重启 netsanitizerd。
type Store struct {
	path      string
	mu        sync.Mutex
	model     atomic.Pointer[Model]
	lastCheck atomic.Int64
	lastMod   int64
	lastSize  int64
	lastErr   string
	reloads   atomic.Uint64
}

func NewStore(path string) *Store {
	s := &Store{path: path}
	s.Reload(true)
	return s
}

func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Refresh 让状态/管理接口也能触发一次限流热加载，避免模型文件已替换但
// 还没有页面走过 Score 时，状态里仍显示旧模型的 version/dim。
func (s *Store) Refresh() {
	if s == nil {
		return
	}
	s.Reload(false)
}

func (s *Store) Reload(force bool) {
	if s == nil || s.path == "" {
		return
	}
	now := time.Now().UnixNano()
	if !force && now-s.lastCheck.Load() < int64(30*time.Second) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCheck.Store(now)
	info, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.model.Store(nil)
			s.lastErr = "model not found"
		} else {
			s.lastErr = err.Error()
		}
		return
	}
	if !force && info.ModTime().UnixNano() == s.lastMod && info.Size() == s.lastSize {
		return
	}
	m, err := Load(s.path)
	if err != nil {
		s.lastErr = err.Error()
		return
	}
	s.model.Store(m)
	s.lastMod = info.ModTime().UnixNano()
	s.lastSize = info.Size()
	s.lastErr = ""
	s.reloads.Add(1)
}

func (s *Store) Score(rawURL string, body []byte) Result {
	if s == nil {
		return heuristic(rawURL, body)
	}
	if looksLikeFilterList(body) {
		return Result{Score: 0, Model: "latent-filter-list"}
	}
	s.Reload(false)
	if m := s.model.Load(); m != nil {
		return m.Score(rawURL, body)
	}
	return heuristic(rawURL, body)
}

// looksLikeFilterList 防止把 AdGuard/ABP 规则文本本身当成广告页面。
// 订阅列表通常包含 ! Title:、[Adblock] 和大量 ||rule^；这类文本在
// text/plain 响应里很常见，若不拦掉会给 latent 造成明显假阳性。
func looksLikeFilterList(body []byte) bool {
	if len(body) < 64 {
		return false
	}
	// 规则列表只可能在前 256KB 出现；先截断再转小写，避免把整个响应体
	// 复制一遍。这个函数在 latent 影子路径上每个响应都会调用。
	head := body
	if len(head) > 256*1024 {
		head = head[:256*1024]
	}
	s := strings.ToLower(string(head))
	if strings.Contains(s, "[adblock") {
		return true
	}
	if strings.Contains(s, "! title:") &&
		(strings.Count(s, "||") >= 3 || strings.Count(s, "##") >= 2) {
		return true
	}
	return false
}

func (s *Store) Ready() bool {
	if s == nil {
		return false
	}
	m := s.model.Load()
	return m != nil && m.Dim > 0
}

func (s *Store) Version() string {
	if s == nil {
		return ""
	}
	if m := s.model.Load(); m != nil {
		return m.Version
	}
	return ""
}

func (s *Store) Dim() int {
	if s == nil {
		return 0
	}
	if m := s.model.Load(); m != nil {
		return m.Dim
	}
	return 0
}

func (s *Store) Error() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastErr
}

func (s *Store) Reloads() uint64 {
	if s == nil {
		return 0
	}
	return s.reloads.Load()
}

func heuristic(rawURL string, body []byte) Result {
	host, path, queryKeys := splitURL(rawURL)
	u := strings.ToLower(host + path)
	score := 0.0
	hits := []string{}
	for _, kw := range []string{"/ads/", "/ad/", "adserver", "advert", "banner", "sponsor", "promo", "preroll", "midroll", "vast", "doubleclick", "adslot", "adunit"} {
		if strings.Contains(u, kw) {
			score += 0.12
			hits = append(hits, kw)
		}
	}
	for _, k := range queryKeys {
		switch k {
		case "ad", "ads", "adid", "adslot", "adunit", "promo", "sponsor":
			score += 0.10
			hits = append(hits, "q:"+k)
		}
	}
	head := body
	if len(head) > 256*1024 {
		head = head[:256*1024]
	}
	b := strings.ToLower(string(head))
	for _, kw := range []string{"adsbygoogle", "googletag", "ima3", "vast", "preroll", "adunit", "adslot", "sponsored", "doubleclick", "prebid", "pbjs", "criteo"} {
		if strings.Contains(b, kw) {
			score += 0.10
			hits = append(hits, kw)
		}
	}
	score = sigmoid(score - 0.35)
	if score >= 0.60 {
		return Result{Score: score, Model: "latent-heuristic", Reasons: hits}
	}
	return Result{Score: score, Model: "latent-heuristic"}
}

// FeatureKeys 是训练器和线上打分共用的唯一特征定义。线上绝对不能另写一套
// 特征，否则离线模型会在生产上出现分布漂移。
func FeatureKeys(rawURL string, body []byte) []string {
	host, path, queryKeys := splitURL(rawURL)
	normPath := normalizePath(path)
	out := make([]string, 0, 96)

	if host != "" {
		out = append(out, "h:"+host)
		labels := strings.Split(host, ".")
		if len(labels) >= 2 {
			out = append(out, "hs:"+strings.Join(labels[len(labels)-2:], "."))
		}
		if len(labels) >= 3 {
			out = append(out, "h3:"+strings.Join(labels[len(labels)-3:], "."))
		}
	}

	// 只对 host+path 做字符 n-gram，不把 query value 和随机 ID 带进模型。
	base := host + "|" + normPath
	if len(base) > 512 {
		base = base[:512]
	}
	for _, n := range []int{3, 4} {
		for i := 0; i+n <= len(base); i++ {
			out = append(out, "u"+fmt.Sprint(n)+":"+base[i:i+n])
		}
	}
	for _, seg := range strings.Split(strings.Trim(normPath, "/"), "/") {
		if len(seg) >= 2 && len(seg) <= 64 {
			out = append(out, "p:"+seg)
		}
	}
	for _, k := range queryKeys {
		if len(k) >= 2 && len(k) <= 32 {
			out = append(out, "q:"+k)
		}
	}

	// 模型只消费前 256KB；先在原始字节上截断，再转小写，避免对 2-3MB
	// 的响应体做一次完整复制。训练器和线上共用同一段逻辑。
	rawHead := body
	if len(rawHead) > 256*1024 {
		rawHead = rawHead[:256*1024]
	}
	b := strings.ToLower(string(rawHead))
	for _, kw := range []string{
		"adsbygoogle", "googletag", "ima3", "vast", "preroll", "midroll",
		"adslot", "adunit", "sponsored", "doubleclick", "prebid", "pbjs",
		"criteo", "taboola", "outbrain", "adnxs", "adform", "adroll",
		"moat", "adrequest", "advert", "banner", "sponsor", "promo",
	} {
		n := strings.Count(b, kw)
		if n > 0 {
			out = append(out, "b:"+kw, "bc:"+kw+":"+bucket(n))
		}
	}
	for _, kw := range []string{"eval(", "atob(", "fromcharcode", "document.write", "unescape(", "new function", "settimeout("} {
		if strings.Contains(b, kw) {
			out = append(out, "js:"+kw)
		}
	}
	for _, kw := range []string{"<script", "<iframe", "<ins", "data-ad", "ad-slot", "ad-container", "class=\"ad", "id=\"ad"} {
		if strings.Contains(b, kw) {
			out = append(out, "s:"+kw)
		}
	}
	// 稳定结构：脚本数/iframe 数量分桶，避免单个属性扰动主导。
	out = append(out, "s:scripts="+bucket(strings.Count(b, "<script")))
	out = append(out, "s:iframes="+bucket(strings.Count(b, "<iframe")))
	out = append(out, "s:ads="+bucket(strings.Count(b, "data-ad")+strings.Count(b, "ad-slot")+strings.Count(b, "ad-container")))
	return out
}

func splitURL(rawURL string) (host, path string, queryKeys []string) {
	u, err := url.Parse(strings.ToLower(strings.TrimSpace(rawURL)))
	if err != nil || u == nil {
		return "", strings.ToLower(rawURL), nil
	}
	host = strings.TrimSuffix(u.Hostname(), ".")
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	q := u.Query()
	for k := range q {
		k = strings.ToLower(k)
		if k != "" {
			queryKeys = append(queryKeys, k)
		}
	}
	sort.Strings(queryKeys)
	return host, path, queryKeys
}

func normalizePath(path string) string {
	var b strings.Builder
	b.Grow(len(path))
	lastHash := false
	for _, r := range path {
		switch {
		case unicode.IsDigit(r):
			if !lastHash {
				b.WriteByte('#')
				lastHash = true
			}
		default:
			b.WriteRune(r)
			lastHash = false
		}
	}
	return strings.ToLower(b.String())
}

type featureContrib struct {
	key   string
	value float64
}

func topFeatures(cs []featureContrib, n int) []string {
	sort.SliceStable(cs, func(i, j int) bool {
		if math.Abs(cs[i].value) == math.Abs(cs[j].value) {
			return cs[i].key < cs[j].key
		}
		return math.Abs(cs[i].value) > math.Abs(cs[j].value)
	})
	out := make([]string, 0, n)
	for _, c := range cs {
		if len(out) >= n {
			break
		}
		if c.value > 0 {
			out = append(out, fmt.Sprintf("%s(%+.2f)", c.key, c.value))
		}
	}
	return out
}

func bucket(n int) string {
	switch {
	case n <= 0:
		return "0"
	case n < 5:
		return "1"
	case n < 15:
		return "2"
	case n < 40:
		return "3"
	default:
		return "4"
	}
}

// HashFeature 返回特征桶下标和符号。signed2 用哈希最低位决定符号，
// 避免无符号哈希的所有碰撞都正向累加；旧模型可继续使用 unsigned。
func HashFeature(s string, dim int, mode string) (int, float64) {
	if dim <= 0 {
		return 0, 1
	}
	v := fnv32(s)
	if normalizeHashMode(mode) == "unsigned" {
		return int(v % uint32(dim)), 1
	}
	i := int((v >> 1) % uint32(dim))
	if v&1 != 0 {
		return i, -1
	}
	return i, 1
}

func normalizeHashMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "signed", "signed2":
		return "signed2"
	default:
		return "unsigned"
	}
}

func modelName(v string) string {
	if v == "" {
		return "latent-v1"
	}
	if strings.HasPrefix(strings.ToLower(v), "latent-") {
		return v
	}
	return "latent-" + v
}

func sigmoid(x float64) float64 {
	if x < -30 {
		return 0
	}
	if x > 30 {
		return 1
	}
	return 1 / (1 + math.Exp(-x))
}

func fnv32(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

func (r Result) String() string {
	return fmt.Sprintf("%s %.3f", r.Model, r.Score)
}
