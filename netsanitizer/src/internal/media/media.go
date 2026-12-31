// Package media 定义 N100 核显媒体旁路（media-tap）的结论格式。
//
// media-tap 只做“采样 + 解释”，不参与拦截；结论写入 JSONL，由 DFI 读取并
// 作为旁路证据附加到流记录。这样即使旁路模型判断错，也不会单独触发 block。
package media

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	EngineName = "media-tap"
	ModeShadow = "shadow"
)

// Candidate 是旁路采样输入。生产侧按 URL/flow 写入 spool，media-tap 逐行消费。
type Candidate struct {
	ID          string    `json:"id,omitempty"`
	FlowID      string    `json:"flow_id,omitempty"`
	Host        string    `json:"host"`
	URL         string    `json:"url"`
	ContentType string    `json:"content_type,omitempty"`
	Client      string    `json:"client,omitempty"`
	Referer     string    `json:"referer,omitempty"`
	Cookie      string    `json:"cookie,omitempty"`
	CapturedAt  time.Time `json:"captured_at,omitempty"`
	// Priority 是采样优先级：3=广告特征/首方视频，2=清单，1=普通视频，0=直播长流。
	// PriorityReason 只用于日志和状态页归因。
	Priority       int    `json:"priority,omitempty"`
	PriorityReason string `json:"priority_reason,omitempty"`
}

// Evidence 是一条媒体旁路结论。Score 是解释性风险分，不是 DFI 的拦截概率。
type Evidence struct {
	ID             string         `json:"id,omitempty"`
	FlowID         string         `json:"flow_id,omitempty"`
	Host           string         `json:"host"`
	URL            string         `json:"url,omitempty"`
	ContentType    string         `json:"content_type,omitempty"`
	Kind           string         `json:"kind,omitempty"`   // frame / hls / dash / flv-header / mp4-header / bvc2-metadata
	Source         string         `json:"source,omitempty"` // media-tap / mitm-preflight
	Confidence     int            `json:"confidence,omitempty"`
	Action         string         `json:"action,omitempty"` // pass / suspect / block
	CapturedAt     time.Time      `json:"captured_at,omitempty"`
	DurationMS     int64          `json:"duration_ms"`
	Frames         int            `json:"frames"`
	Width          int            `json:"width"`
	Height         int            `json:"height"`
	Container      string         `json:"container,omitempty"`
	Codec          string         `json:"codec,omitempty"`
	Tracks         int            `json:"tracks,omitempty"`
	Bitrate        int            `json:"bitrate,omitempty"` // kbps
	Encrypted      bool           `json:"encrypted,omitempty"`
	OriginalFormat string         `json:"original_format,omitempty"`
	Scheme         string         `json:"scheme,omitempty"`
	MetadataOnly   bool           `json:"metadata_only,omitempty"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	Fingerprints   []string       `json:"fingerprints,omitempty"`
	SceneChanges   int            `json:"scene_changes"`
	BlackRatio     float64        `json:"black_ratio"`
	Motion         float64        `json:"motion"`
	Segments       int            `json:"segments,omitempty"`
	AdSegments     int            `json:"ad_segments,omitempty"`
	Structure      *StructureInfo `json:"structure,omitempty"`
	Audio          *AudioInfo     `json:"audio,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	Score          int            `json:"score"`
	Verdict        string         `json:"verdict"`
	Reasons        []string       `json:"reasons,omitempty"`
	Engine         string         `json:"engine"`
	Mode           string         `json:"mode"`
	Hardware       bool           `json:"hardware,omitempty"`
	DecodeEngine   string         `json:"decode_engine,omitempty"` // vaapi / cpu
	DecodeIssue    string         `json:"decode_issue,omitempty"`  // hw-init/hw-driver/codec-encrypted/format/network/timeout/empty
	Error          string         `json:"error,omitempty"`
}

// FingerprintEntry 是已知视频指纹。没有指纹库时，media-tap 绝不把泛化特征判成 ad。
// 单条记录可以是一帧（hash），也可以是一组帧（hashes）。多帧记录要求至少两帧
// 同时命中，避免直播/动态流首帧变化导致误判。
type FingerprintEntry struct {
	Hash   string   `json:"hash,omitempty"`
	Hashes []string `json:"hashes,omitempty"`
	Label  string   `json:"label"`
	Source string   `json:"source,omitempty"`
}

func (e FingerprintEntry) hashes() []string {
	if len(e.Hashes) > 0 {
		return e.Hashes
	}
	if e.Hash != "" {
		return []string{e.Hash}
	}
	return nil
}

type fingerprintDB struct {
	entries []FingerprintEntry
	modTime time.Time
	// idx 是 4×16bit 分块索引。64 位 dHash 的 Hamming 距离 ≤8 时，按鸽笼原理
	// 至少有一个 16bit 分块的差 ≤2，因此每个候选帧只需查 4×5 个桶即可覆盖全部
	// 可能命中的条目，避免指纹库变大后每条候选都全表扫描。
	idx [4]map[uint16][]int
}

// DefaultDBMaxEntries 是指纹库自动沉淀的默认上限。超过后拒绝新增，
// 避免无人值守时把指纹库撑到全表扫描不可控的规模。
const DefaultDBMaxEntries = 4096

// ErrDBFull 表示指纹库已达到上限，本次沉淀被丢弃。
var ErrDBFull = fmt.Errorf("fingerprint db is full")

// DB 是已知指纹库。文件不存在时返回空库，不报错。Add 需要 path 可写。
type DB struct {
	path string
	max  int
	mu   sync.RWMutex
	db   fingerprintDB
}

func NewDB(path string) *DB {
	d := &DB{path: path, max: DefaultDBMaxEntries}
	d.Reload()
	return d
}

// SetMax 调整自动沉淀上限；<=0 时恢复默认。
func (d *DB) SetMax(n int) {
	if d == nil {
		return
	}
	if n <= 0 {
		n = DefaultDBMaxEntries
	}
	d.mu.Lock()
	d.max = n
	d.mu.Unlock()
}

func (d *DB) Reload() {
	if d == nil || d.path == "" {
		return
	}
	st, err := os.Stat(d.path)
	if err != nil || (st.ModTime().Equal(d.db.modTime) && len(d.db.entries) > 0) {
		return
	}
	f, err := os.Open(d.path)
	if err != nil {
		return
	}
	defer f.Close()
	var entries []FingerprintEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e FingerprintEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		e.Hash = strings.ToLower(strings.TrimSpace(e.Hash))
		if len(e.Hashes) > 0 {
			hs := make([]string, 0, len(e.Hashes))
			for _, h := range e.Hashes {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					hs = append(hs, h)
				}
			}
			e.Hashes = hs
		}
		if e.Hash == "" && len(e.Hashes) == 0 {
			continue
		}
		if e.Label == "" {
			e.Label = "ad"
		}
		entries = append(entries, e)
	}
	var idx [4]map[uint16][]int
	for i := range idx {
		idx[i] = map[uint16][]int{}
	}
	for i, e := range entries {
		for _, h := range e.hashes() {
			if len(h) != 16 {
				continue
			}
			for c := 0; c < 4; c++ {
				idx[c][chunk16(h, c)] = append(idx[c][chunk16(h, c)], i)
			}
		}
	}
	d.mu.Lock()
	d.db = fingerprintDB{entries: entries, modTime: st.ModTime(), idx: idx}
	d.mu.Unlock()
}

// chunk16 取 64 位十六进制哈希的第 c 个 16bit 分块（c=0..3）。
func chunk16(h string, c int) uint16 {
	h = strings.ToLower(strings.TrimSpace(h))
	if len(h) != 16 || c < 0 || c > 3 {
		return 0
	}
	var v uint16
	for i := 0; i < 4; i++ {
		v = v<<4 | uint16(hexVal(h[c*4+i]))
	}
	return v
}

// Add 把一条“已确认广告”的指纹沉淀进库：追加写 JSONL 后立即重载索引。
// 已能被现有条目覆盖（≥2 帧命中）的不重复写入；超过上限返回 ErrDBFull。
func (d *DB) Add(e FingerprintEntry) (bool, error) {
	if d == nil || d.path == "" {
		return false, fmt.Errorf("fingerprint db has no writable path")
	}
	hs := dedupHashes(e.hashes())
	if len(hs) < 2 {
		return false, fmt.Errorf("need at least 2 hashes")
	}
	if e.Label == "" {
		e.Label = "ad"
	}
	e.Hash, e.Hashes = "", hs
	if _, hits := d.MatchFrames(hs); hits >= 2 {
		return false, nil
	}
	d.mu.RLock()
	n, max := len(d.db.entries), d.max
	d.mu.RUnlock()
	if n >= max {
		return false, ErrDBFull
	}
	b, err := json.Marshal(e)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(d.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	d.Reload()
	if d.Count() == n {
		// 重载没生效（例如 modTime 精度问题）时，至少让本次条目即时可用。
		d.mu.Lock()
		d.db.entries = append(d.db.entries, e)
		d.db.modTime = time.Time{}
		d.mu.Unlock()
	}
	return true, nil
}

// Match 返回 Hamming 距离最近的已知指纹；阈值按 64 位 dHash 的 8 位容错。
func (d *DB) Match(hash string) (FingerprintEntry, bool) {
	if d == nil || hash == "" {
		return FingerprintEntry{}, false
	}
	best, hits := d.MatchFrames([]string{hash})
	return best, hits > 0
}

// MatchFrames 用一帧或多帧候选去匹配指纹库。返回命中的条目和“命中的帧数”。
// 多帧条目要求 hits>=2 才认为广告；单条旧格式仍保留一帧命中能力，但由
// ScoreEvidence 降级为 suspect，不直接给 ad。
func (d *DB) MatchFrames(hashes []string) (FingerprintEntry, int) {
	if d == nil {
		return FingerprintEntry{}, 0
	}
	hashes = dedupHashes(hashes)
	if len(hashes) == 0 {
		return FingerprintEntry{}, 0
	}
	d.mu.RLock()
	entries := d.db.entries
	idx := d.db.idx
	d.mu.RUnlock()
	if len(entries) == 0 {
		return FingerprintEntry{}, 0
	}
	// 用 4×16bit 分块索引挑出可能命中的条目（Hamming ≤8 必有一个分块 ≤2），
	// 剩下的再做精确 Hamming 校验。索引缺失时回退全表扫描，保证正确性。
	cands := map[int]struct{}{}
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		for c := 0; c < 4; c++ {
			if idx[c] == nil {
				continue
			}
			v := chunk16(h, c)
			for dv := -2; dv <= 2; dv++ {
				nv := int(v) + dv
				if nv < 0 || nv > 0xFFFF {
					continue
				}
				for _, i := range idx[c][uint16(nv)] {
					cands[i] = struct{}{}
				}
			}
		}
	}
	check := make([]int, 0, len(cands))
	for i := range cands {
		check = append(check, i)
	}
	sort.Ints(check)
	if len(check) == 0 {
		// 索引没给出候选时仍走一遍全表，防止索引失效导致漏检。
		check = make([]int, len(entries))
		for i := range entries {
			check[i] = i
		}
	}
	bestHits := 0
	bestDist := 65
	var best FingerprintEntry
	for _, i := range check {
		e := entries[i]
		entryHashes := e.hashes()
		if len(entryHashes) == 0 {
			continue
		}
		hits := 0
		bestForEntry := 65
		for _, h := range hashes {
			frameBest := 65
			for _, eh := range entryHashes {
				dist := HammingHex(h, eh)
				if dist < frameBest {
					frameBest = dist
				}
			}
			if frameBest < bestForEntry {
				bestForEntry = frameBest
			}
			if frameBest <= 8 {
				hits++
			}
		}
		if hits > bestHits || (hits == bestHits && bestForEntry < bestDist) {
			bestHits, bestDist, best = hits, bestForEntry, e
		}
	}
	return best, bestHits
}

func dedupHashes(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) != 16 {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

func (d *DB) Count() int {
	if d == nil {
		return 0
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.db.entries)
}

// Store 是 DFI 侧的只读证据视图。按 host、host+路径前缀和 flow_id 索引，
// 保留最近 maxAge。路径前缀让一条广告的结论只作用于同一目录下的流，
// 避免同 host 的正片/广告互相污染（红果这类“同域名、不同 bucket”的场景）。
type Store struct {
	path    string
	maxAge  time.Duration
	mu      sync.RWMutex
	byHost  map[string]Evidence
	byScope map[string]Evidence
	byFlow  map[string]Evidence
	total   int
	ad      int
	updated time.Time
	// offset 是 verdicts.jsonl 已消费的字节位置；DFI 每 30s 重扫时只读新增尾部，
	// 不再把整份证据文件 Alloc/Unmarshal 一遍。
	offset int64
}

// DefaultEvidenceTTL 是媒体证据默认保留时长：30 分钟足够覆盖一次观看会话，
// 又不会让旧广告结论长期祸及其他流。
const DefaultEvidenceTTL = 30 * time.Minute

func NewStore(path string, maxAge time.Duration) *Store {
	if maxAge <= 0 {
		maxAge = DefaultEvidenceTTL
	}
	return &Store{
		path: path, maxAge: maxAge,
		byHost:  map[string]Evidence{},
		byScope: map[string]Evidence{},
		byFlow:  map[string]Evidence{},
	}
}

// PathScope 把 URL/路径归一成目录前缀，用于媒体证据作用域。
// 例：/2010/05/sintel/trailer.mp4 → /2010/05/sintel；/v5/xxx/1.mp4 → /v5/xxx；
// /ad/break1.m3u8 → /ad。
// 旧实现只截前 3 段，浅路径会把文件名留在作用域里（/ad/break1.m3u8 变成
// 只对 break1.m3u8 生效），同一目录下的插播清单互相看不见。这里按
// “末段是文件”的口径先去掉文件名；以 / 结尾的路径视为目录，保留末段。
func PathScope(raw string) string {
	if raw == "" {
		return ""
	}
	p := raw
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
		}
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" {
		return "/"
	}
	dirPath := strings.HasSuffix(p, "/")
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return "/"
	}
	if !dirPath {
		segs = segs[:len(segs)-1]
		if len(segs) == 0 {
			return "/"
		}
	}
	if len(segs) > 3 {
		segs = segs[:3]
	}
	return "/" + strings.Join(segs, "/")
}

func scopeKey(host, path string) string {
	host = NormalizeHost(host)
	scope := PathScope(path)
	if host == "" || scope == "" || scope == "/" {
		return ""
	}
	return host + "|" + scope
}

// Load 读取 JSONL 并做去重/过期裁剪。坏行直接跳过，不能影响 DFI 主循环。
// 首轮从 0 读，之后只读追加尾部；文件被截断/轮转时自动从头重建。
func (s *Store) Load(now time.Time) error {
	if s == nil || s.path == "" {
		return nil
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.mu.Lock()
			// 三个索引必须一起清空：只重置 byHost/byFlow 会留下旧的路径作用域
			// 证据，文件被删/轮转后仍按旧结论下发。
			s.byHost, s.byScope, s.byFlow = map[string]Evidence{}, map[string]Evidence{}, map[string]Evidence{}
			s.total, s.ad, s.offset = 0, 0, 0
			s.mu.Unlock()
			return nil
		}
		return err
	}
	s.mu.Lock()
	if fi.Size() < s.offset {
		s.byHost, s.byScope, s.byFlow = map[string]Evidence{}, map[string]Evidence{}, map[string]Evidence{}
		s.total, s.ad = 0, 0
		s.offset = 0
	}
	off := s.offset
	s.mu.Unlock()

	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(off, 0); err != nil {
		return err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		var e Evidence
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		ts := e.CapturedAt
		if ts.IsZero() {
			ts = now
		}
		if now.Sub(ts) > s.maxAge {
			continue
		}
		host := NormalizeHost(e.Host)
		if host == "" {
			continue
		}
		e.Host = host
		s.mu.Lock()
		if prev, ok := s.byHost[host]; ok && prev.Verdict == "ad" && prev.Confidence >= 85 && e.Verdict != "ad" {
			// 高置信广告证据不被后续同 host 的 pass/suspect 覆盖；这是统一
			// 证据仲裁的一部分，避免清单轮询把已确认广告冲掉。
			s.mu.Unlock()
			continue
		}
		s.byHost[host] = e
		if key := scopeKey(host, e.URL); key != "" {
			if prev, ok := s.byScope[key]; ok && prev.Verdict == "ad" && prev.Confidence >= 85 && e.Verdict != "ad" {
				// 作用域内的高置信广告证据同样不被冲掉。
			} else {
				s.byScope[key] = e
			}
		}
		if e.FlowID != "" {
			s.byFlow[e.FlowID] = e
		}
		s.mu.Unlock()
	}
	if err := sc.Err(); err != nil {
		return err
	}
	// 只推进到本轮 stat 看到的大小；扫描期间追加的尾部下一轮会再读一次，
	// 重复整行由 byHost/byFlow 覆盖，不会跳过。
	off = fi.Size()
	ad, total := 0, 0
	s.mu.Lock()
	for k, e := range s.byHost {
		if e.CapturedAt.IsZero() || now.Sub(e.CapturedAt) > s.maxAge {
			delete(s.byHost, k)
			continue
		}
		total++
		if e.Verdict == "ad" {
			ad++
		}
	}
	for k, e := range s.byScope {
		if e.CapturedAt.IsZero() || now.Sub(e.CapturedAt) > s.maxAge {
			delete(s.byScope, k)
		}
	}
	for k, e := range s.byFlow {
		if e.CapturedAt.IsZero() || now.Sub(e.CapturedAt) > s.maxAge {
			delete(s.byFlow, k)
		}
	}
	s.total, s.ad, s.updated, s.offset = total, ad, now, off
	s.mu.Unlock()
	return nil
}

// Lookup 按 flow_id → host+路径前缀 → host 的顺序取证据。
// 传了 path 时只认同前缀的证据，不再退化到整 host，避免广告结论污染同域正片；
// path 为空（DFI 拿不到请求路径）才沿用旧的整 host 口径。
func (s *Store) Lookup(host, flowID, path string) (Evidence, bool) {
	if s == nil {
		return Evidence{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if flowID != "" {
		if e, ok := s.byFlow[flowID]; ok {
			return e, true
		}
	}
	if path != "" {
		if e, ok := s.byScope[scopeKey(host, path)]; ok {
			return e, true
		}
		return Evidence{}, false
	}
	if e, ok := s.byHost[NormalizeHost(host)]; ok {
		return e, true
	}
	return Evidence{}, false
}

func (s *Store) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.total
}

func (s *Store) AdCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ad
}

func (s *Store) Age(now time.Time) int64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.updated.IsZero() {
		return 0
	}
	return int64(now.Sub(s.updated).Seconds())
}

func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	return host
}

// IsAdSlotHost 判断 host 是否是“按命名即广告位”的精确端点。
// 只认已经写进窄广告规则的固定后缀，避免把 reading-video / videocdn
// 这类正片 CDN 当成广告位。加密素材（BVC2/ByteVC1）无法解码时，host
// 语义是唯一可靠的媒体级证据。
func IsAdSlotHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	for _, suf := range []string{
		"-ad.qznovelvod.com",
		"-ad-sign.byteimg.com",
		"-orange-sign.byteimg.com",
	} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// WriteAppend 以单行 JSON 追加结论；调用方负责并发串行化。
func WriteAppend(path string, e Evidence) error {
	if path == "" {
		return fmt.Errorf("empty evidence path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// HammingHex 比较两个 64 位十六进制 dHash。
func HammingHex(a, b string) int {
	a = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), "0x")
	b = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(b)), "0x")
	if len(a) != 16 || len(b) != 16 {
		return 64
	}
	var ha, hb uint64
	for i := 0; i < 16; i++ {
		ha = ha<<4 | uint64(hexVal(a[i]))
		hb = hb<<4 | uint64(hexVal(b[i]))
	}
	x := ha ^ hb
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	default:
		return 0
	}
}
