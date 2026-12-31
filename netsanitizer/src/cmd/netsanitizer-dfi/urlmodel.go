package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/dfi"
)

// urlCandidate 是 URL 线性模型产出的高置信请求端点。它只按 host+path
// 精确匹配，不带 query，避免同一个广告接口的不同参数被拆成无数条。
type urlCandidate struct {
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	Probability float64   `json:"probability"`
	Score       int       `json:"score"`
	Reason      string    `json:"reason,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type urlCandidateFile struct {
	GeneratedAt time.Time      `json:"generated_at"`
	Mode        string         `json:"mode"`
	Ready       bool           `json:"ready"`
	Threshold   float64        `json:"threshold"`
	Total       int            `json:"total"`
	Entries     []urlCandidate `json:"entries"`
}

// contextTail 增量读取 mitm 写出的 context.jsonl。它只在 DFI 侧车使用，
// 因此不需要跨平台文件锁；文件轮转后 size < offset 会自动从头读。
type contextTail struct {
	path        string
	offset      int64
	initialized bool
}

func newContextTail(path string) *contextTail {
	return &contextTail{path: path}
}

func (t *contextTail) Read(maxLines int) ([]dfi.ContextEntry, error) {
	if t == nil || t.path == "" {
		return nil, nil
	}
	f, err := os.Open(t.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if !t.initialized {
		// 冷启动只回放最近 2MB，避免第一次启动把数天的历史全部训练一遍。
		t.offset = size - 2*1024*1024
		if t.offset < 0 {
			t.offset = 0
		}
		t.initialized = true
	}
	if size < t.offset {
		t.offset = 0
	}
	if size == t.offset {
		return nil, nil
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}
	if maxLines <= 0 {
		maxLines = 2000
	}
	br := bufio.NewReaderSize(f, 64*1024)
	out := make([]dfi.ContextEntry, 0, 128)
	consumed := int64(0)
	for len(out) < maxLines {
		line, err := br.ReadBytes('\n')
		if err != nil {
			// 半行不消费；下一轮等完整换行后再解析。
			break
		}
		consumed += int64(len(line))
		var e dfi.ContextEntry
		if json.Unmarshal(line, &e) == nil && e.Host != "" {
			out = append(out, e)
		}
	}
	t.offset += consumed
	return out, nil
}

// scoreURLs 增量消费 context.jsonl：先训练 URL 线性模型，再产出候选。
// 它运行在 DFI 侧车，不在请求热路径；单轮最多处理 2000 条，避免突增流量
// 把 1 秒的扫描周期拖长。
func (r *runner) scoreURLs(now time.Time) {
	if r == nil || r.urlModel == nil || r.urlTail == nil {
		return
	}
	entries, err := r.urlTail.Read(2000)
	if err != nil {
		r.logger.Printf("url context: %v", err)
		return
	}
	if len(entries) == 0 {
		return
	}
	trained := 0
	for _, e := range entries {
		u := contextURL(e)
		if u == "" {
			continue
		}
		prob, reasons := r.urlModel.Probability(u)
		if prob > r.st.URLModelProbMax {
			r.st.URLModelProbMax = round3(prob)
		}
		r.st.URLModelScored++
		r.observeURLScore(prob)
		if r.o.urlLearn {
			label, source, weight := urlLabel(e)
			if label >= 0 && r.shouldTrainURL(u, now) {
				r.urlModel.Train(u, label, source, 0.05, weight)
				r.st.URLModelLearned++
				trained++
			}
		}
		if prob < r.o.urlThreshold {
			continue
		}
		r.st.URLModelAboveThreshold++
		// 分数过线后逐层记录护栏结果。影子模式不改变拦截，只把“过线但
		// 没形成候选”的原因暴露到 status，便于判断是阈值还是词法护栏。
		if !safeURLCandidate(e) {
			r.st.URLModelUnsafe++
			r.noteURLShadow(e, u, prob, "guard-reject", "unsafe-url")
			continue
		}
		if !adURLSignal(e) {
			r.st.URLModelNoAdSignal++
			r.noteURLShadow(e, u, prob, "guard-reject", "no-ad-token")
			continue
		}
		key := urlCandidateKey(e.Host, e.Path)
		c := urlCandidate{
			URL:         u,
			Host:        strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), ".")),
			Path:        e.Path,
			Probability: round3(prob),
			Score:       int(prob*100 + 0.5),
			Reason:      "url-model:" + strings.Join(reasons, ","),
			ExpiresAt:   now.Add(30 * time.Minute),
		}
		if old, ok := r.urlCandidates[key]; !ok || c.Probability >= old.Probability {
			r.urlCandidates[key] = c
		}
		r.noteURLShadow(e, u, prob, "candidate", strings.Join(reasons, ","))
	}
	if trained > 0 && r.o.verbose {
		r.logger.Printf("url model: +%d samples total=%d pos=%d neg=%d acc=%.2f",
			trained, r.urlModel.Samples, r.urlModel.Positives, r.urlModel.Negatives, r.urlModel.Accuracy())
	}
	r.st.URLModelSamples = r.urlModel.Samples
	r.st.URLModelPositives = r.urlModel.Positives
	r.st.URLModelNegatives = r.urlModel.Negatives
	r.st.URLModelAccuracy = round3(r.urlModel.Accuracy())
	r.st.URLModelReady = r.urlModel.Ready(r.o.urlMinSamples, r.o.urlMinPositives)
	r.st.URLModelCandidates = uint64(len(r.urlCandidates))
	r.finalizeURLShadow()
	r.writeURLCandidates(now)
}

// observeURLScore 用固定容量环形样本估算近期分数分布。4096 个 float64
// 约 32KB，足够覆盖一次页面加载的请求量级，又不会随运行时长增长。
func (r *runner) observeURLScore(prob float64) {
	const cap = 4096
	if r.urlScores == nil {
		r.urlScores = make([]float64, 0, cap)
	}
	if len(r.urlScores) < cap {
		r.urlScores = append(r.urlScores, prob)
		return
	}
	r.urlScores[r.urlScoreI%cap] = prob
	r.urlScoreI++
}

func (r *runner) updateURLPercentiles() {
	if len(r.urlScores) == 0 {
		r.st.URLModelP95 = 0
		r.st.URLModelP99 = 0
		return
	}
	cp := make([]float64, len(r.urlScores))
	copy(cp, r.urlScores)
	sort.Float64s(cp)
	r.st.URLModelP95 = round3(cp[percentileIndex(len(cp), 0.95)])
	r.st.URLModelP99 = round3(cp[percentileIndex(len(cp), 0.99)])
}

func percentileIndex(n int, p float64) int {
	if n <= 1 {
		return 0
	}
	i := int(float64(n)*p+0.999999) - 1
	if i < 0 {
		return 0
	}
	if i >= n {
		return n - 1
	}
	return i
}

func (r *runner) noteURLShadow(e dfi.ContextEntry, u string, prob float64, decision, reason string) {
	if r.urlShadow == nil {
		r.urlShadow = map[string]dfi.URLModelShadowEntry{}
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
	key := urlCandidateKey(host, e.Path)
	if old, ok := r.urlShadow[key]; ok && old.Probability > round3(prob) {
		return
	}
	r.urlShadow[key] = dfi.URLModelShadowEntry{
		URL: u, Host: host, Path: e.Path,
		Probability: round3(prob), Decision: decision, Reason: reason,
	}
	// 只保留高分样本，避免影子表无限膨胀；候选本身另有独立表。
	if len(r.urlShadow) > 64 {
		var lowestKey string
		lowest := 2.0
		for k, v := range r.urlShadow {
			if v.Probability < lowest {
				lowest = v.Probability
				lowestKey = k
			}
		}
		if lowestKey != "" {
			delete(r.urlShadow, lowestKey)
		}
	}
}

func (r *runner) finalizeURLShadow() {
	r.updateURLPercentiles()
	if len(r.urlShadow) == 0 {
		r.st.URLModelShadow = nil
		return
	}
	out := make([]dfi.URLModelShadowEntry, 0, len(r.urlShadow))
	for _, v := range r.urlShadow {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Probability > out[j].Probability })
	if len(out) > 20 {
		out = out[:20]
	}
	r.st.URLModelShadow = out
}

// urlLabel 只接受强证据，避免把 URL 模型训练成“规则命中复读机”：
//   - HTML/语义删除是广告内容被处理的直接证据；
//   - 正常返回的 HTML 页面且未被修改，作为负例；
//   - 广告 path 本身只作为候选/先验，不直接当正标签。
func urlLabel(e dfi.ContextEntry) (label int, source string, weight float64) {
	switch {
	case e.HTML > 0:
		return 1, "html-delete", 2.0
	case e.Semantic > 0:
		return 1, "semantic-delete", 2.0
	case e.Media:
		return 1, "media-ad", 1.5
	case e.Status >= 200 && e.Status < 400 && apiContent(e) && !adURLSignal(e):
		// 正常 API/脚本响应是高频负样本；没有它们，模型只见过广告正例，
		// 任何 B 站 API 的 n-gram 都会被推到 1.0。
		return 0, "api-pass", 0.3
	case e.Status >= 200 && e.Status < 400 && e.HTMLContent() && e.Length > 0:
		return 0, "html-pass", 0.5
	default:
		return -1, "", 0
	}
}

func (r *runner) shouldTrainURL(u string, now time.Time) bool {
	if u == "" {
		return false
	}
	if last, ok := r.urlTrained[u]; ok && now.Sub(last) < 10*time.Minute {
		return false
	}
	r.urlTrained[u] = now
	if len(r.urlTrained) > 8192 {
		for k, t := range r.urlTrained {
			if now.Sub(t) > 30*time.Minute {
				delete(r.urlTrained, k)
			}
		}
	}
	return true
}

func apiContent(e dfi.ContextEntry) bool {
	if e.HTMLContent() || e.Video() {
		return false
	}
	ct := strings.ToLower(e.ContentType)
	for _, tok := range []string{"json", "xml", "javascript", "text/plain", "text/event-stream"} {
		if strings.Contains(ct, tok) {
			return true
		}
	}
	return false
}

func contextURL(e dfi.ContextEntry) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
	if host == "" {
		return ""
	}
	p := e.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := "https://" + host + p
	if e.Query != "" {
		u += "?" + e.Query
	}
	return u
}

func safeURLCandidate(e dfi.ContextEntry) bool {
	if e.Host == "" || e.Path == "" || e.Path == "/" {
		return false
	}
	if e.Status >= 400 {
		return false
	}
	// 文档和视频本身不进 URL 模型候选；它们由规则/DFI/媒体旁路处理，
	// 按 URL 阻断这些请求只会把页面打坏。
	if e.HTMLContent() || e.Video() {
		return false
	}
	if isDFIInfraHost(e.Host) {
		return false
	}
	return true
}

func urlCandidateKey(host, path string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")) + "\x00" + path
}

// adURLSignal 要求 URL 自身带明确的广告/追踪语义。线性模型在样本很少时
// 会把高频 API 的 n-gram 误推到高概率，如果只按概率选候选，B 站播放、
// 心跳、弹幕接口会被当成广告。这里加一道词法护栏：host/path/query 必须
// 出现广告位、曝光、点击追踪等 token，才允许进入候选表。
func adURLSignal(e dfi.ContextEntry) bool {
	host := strings.ToLower(e.Host)
	path := strings.ToLower(e.Path)
	query := strings.ToLower(e.Query)
	text := host + " " + path + " " + query
	// 关键控制/播放接口永远不做 URL 级拦截，广告 token 出现在 query 里也不行。
	for _, bad := range []string{
		"/heartbeat", "/playurl", "/x/player/", "/player/wbi/", "/x/click-interface",
		"/x/web-interface/nav", "/x/web-interface/view", "/x/web-interface/wbi/index/top/feed",
		"/x/v2/dm/", "/session_svr/", "/link_setting/", "/msgfeed/", "/passport-login/",
		"/cookie/info", "/api/play", "/getplayinfo", "/manifest", ".m3u8", ".mpd",
	} {
		if strings.Contains(path, bad) {
			return false
		}
	}
	for _, tok := range []string{
		"advert", "adserver", "adservice", "adsystem", "adx", "doubleclick",
		"/ad/", "/ads/", "/ad-", "/ads-", "ad_banner", "banner", "promo", "sponsor",
		"impression", "tracking", "/track", "/click", "/log/", "/logs/", "/metrics",
		"/beacon", "/analytics", "/report", "conversion", "campaign",
	} {
		if strings.Contains(text, tok) {
			return true
		}
	}
	for _, key := range []string{
		"ad_id=", "adid=", "ad_slot", "adslot", "campaign_id=", "creative_id=",
		"impression_id=", "click_id=", "track_id=", "sponsor_id=",
	} {
		if strings.Contains(query, key) {
			return true
		}
	}
	return false
}

func round3(v float64) float64 {
	return float64(int(v*1000+0.5)) / 1000
}

// writeURLCandidates 每 5 秒最多落盘一次；文件原子替换，netsanitizerd 只读。
func (r *runner) writeURLCandidates(now time.Time) {
	if r == nil || r.o.urlCandidatesPath == "" {
		return
	}
	if !r.urlSaved.IsZero() && now.Sub(r.urlSaved) < 5*time.Second {
		return
	}
	entries := make([]urlCandidate, 0, len(r.urlCandidates))
	ready := r.urlModel != nil && r.urlModel.Ready(r.o.urlMinSamples, r.o.urlMinPositives)
	for k, c := range r.urlCandidates {
		if !ready {
			break
		}
		if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			delete(r.urlCandidates, k)
			continue
		}
		entries = append(entries, c)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Probability > entries[j].Probability })
	if len(entries) > 500 {
		entries = entries[:500]
	}
	f := urlCandidateFile{
		GeneratedAt: now,
		Mode:        r.o.urlModelMode,
		Ready:       ready,
		Threshold:   r.o.urlThreshold,
		Total:       len(entries),
		Entries:     entries,
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(r.o.urlCandidatesPath), 0o755); err != nil {
		return
	}
	tmp := r.o.urlCandidatesPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, r.o.urlCandidatesPath)
	r.urlSaved = now
	r.st.URLModelCandidates = uint64(len(entries))
}

// saveURLModel 把模型写到 /tmp；init 停止时再同步到 /etc，避免每 30 秒
// 擦写一次闪存。
func (r *runner) saveURLModel(force bool) {
	if r == nil || r.urlModel == nil || r.o.urlModelPath == "" {
		return
	}
	now := time.Now()
	if !force && !r.urlModelSaved.IsZero() && now.Sub(r.urlModelSaved) < 30*time.Second {
		return
	}
	if err := r.urlModel.Save(r.o.urlModelPath); err != nil {
		r.logger.Printf("save url model: %v", err)
		return
	}
	r.urlModelSaved = now
}
