package mitm

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/enginepolicy"
	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
)

// dfiBlockEntry 是 netsanitizer-dfi 在拦截模式下产出的高置信度域名。
// 只按 host 匹配，不按裸 IP 匹配；这样不会把同一 CDN IP 上的正常站点一起阻断。
type dfiBlockEntry struct {
	Host        string    `json:"host"`
	Port        int       `json:"port,omitempty"`
	Proto       string    `json:"proto,omitempty"`
	Score       int       `json:"score"`
	Probability float64   `json:"probability"`
	Class       string    `json:"class"`
	Reason      string    `json:"reason"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type dfiBlockFile struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Mode        string          `json:"mode"`
	Ready       bool            `json:"ready"`
	Threshold   float64         `json:"threshold"`
	Entries     []dfiBlockEntry `json:"entries"`
}

type dfiBlocklist struct {
	mu      sync.RWMutex
	loaded  time.Time
	ready   bool
	mode    string
	entries map[string]dfiBlockEntry
}

func newDFIBlocklist() *dfiBlocklist {
	return &dfiBlocklist{entries: map[string]dfiBlockEntry{}}
}

func dfiBlockKey(host string, port int, proto string) string {
	return host + "\x00" + strconv.Itoa(port) + "\x00" + strings.ToLower(proto)
}

func (b *dfiBlocklist) replace(f dfiBlockFile) {
	m := make(map[string]dfiBlockEntry, len(f.Entries))
	now := time.Now()
	for _, e := range f.Entries {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
		if host == "" || !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			continue
		}
		if e.Port < 0 {
			e.Port = 0
		}
		e.Proto = strings.ToLower(strings.TrimSpace(e.Proto))
		m[dfiBlockKey(host, e.Port, e.Proto)] = e
	}
	b.mu.Lock()
	b.entries = m
	b.loaded = now
	b.ready = f.Ready
	b.mode = f.Mode
	b.mu.Unlock()
}

// lookup 按 host 后缀 + 目标端口/协议匹配。Port=0 或 Proto 为空表示通配，
// 兼容旧 block.json；非标端口条目不会误伤同 host 的 443 内容流。
func (b *dfiBlocklist) lookup(host string, port int, proto string) (dfiBlockEntry, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if port <= 0 {
		port = 443
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	ports := []int{port, 0}
	protos := []string{proto, ""}
	b.mu.RLock()
	defer b.mu.RUnlock()
	// Ready=false 或 mode 不是 block 时，block.json 里即使还残留条目也
	// 不能继续阻断。否则从 enforce 切回 shadow/learn 后，旧文件里的
	// 域名仍会被 Go 边缘拦截，模式开关形同虚设。
	if len(b.entries) == 0 || !b.ready || !strings.EqualFold(b.mode, "block") {
		return dfiBlockEntry{}, false
	}
	for i := 0; i < len(host); i++ {
		if i == 0 || host[i-1] == '.' {
			suffix := host[i:]
			for _, p := range ports {
				for _, pr := range protos {
					if e, ok := b.entries[dfiBlockKey(suffix, p, pr)]; ok {
						if e.ExpiresAt.IsZero() || time.Now().Before(e.ExpiresAt) {
							return e, true
						}
					}
				}
			}
		}
	}
	return dfiBlockEntry{}, false
}

func (b *dfiBlocklist) stats() (int, bool, string, time.Time) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries), b.ready, b.mode, b.loaded
}

// initDFIBlock 启动 block.json 的周期刷新。文件不存在时保持空表，不影响原链路。
func (s *Server) initDFIBlock(path string) {
	if s == nil || s.cfg == nil || !s.cfg.DFIEnabled || path == "" {
		return
	}
	s.dfiBlocks = newDFIBlocklist()
	s.refreshDFIBlock(path)
	go func() {
		// DFI 的关联证据是分钟级窗口，但下发延迟不能是 30 秒：改为 1 秒轮询，
		// 每个请求仍然在本地表同步 lookup，保证“请求时查询”而不是只在启动时查。
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		tick := 0
		for range t.C {
			s.refreshDFIBlock(path)
			tick++
			// 每 30 秒做一次下发自检，避免每秒读两个 JSON 放大 IO。
			if tick%30 == 0 {
				s.checkDFIStall()
			}
		}
	}()
}

func (s *Server) refreshDFIBlock(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f dfiBlockFile
	if err := json.Unmarshal(b, &f); err != nil {
		return
	}
	if s.dfiBlocks != nil {
		s.dfiBlocks.replace(f)
	}
}

// dfiMediaRequest 判断请求是否明确是媒体流请求。DFI 的 host 封禁只允许
// 作用在这类请求上：判据必须窄，否则一条 video-stream 误判会把文档、脚本、
// XHR 一并 403（实测 v.qq.com/、v.qq.com/pwa-sw.js、fe-static.deepseek.com）。
func dfiMediaRequest(method, path, accept string) bool {
	switch method {
	case http.MethodGet, http.MethodHead:
	default:
		return false
	}
	p := path
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	p = strings.ToLower(p)
	for _, suf := range []string{
		".m4s", ".mp4", ".m4v", ".ts", ".m3u8", ".mpd", ".flv", ".m4a", ".mp3",
		".aac", ".webm", ".mkv", ".mov", ".f4v",
	} {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	a := strings.ToLower(accept)
	return strings.Contains(a, "video/") || strings.Contains(a, "audio/") ||
		strings.Contains(a, "application/octet-stream") || strings.Contains(a, "dash+xml")
}

// dfiContentHost 是 DFI host 封禁的内容域/共享视频 CDN 保护。
// 正片与贴片广告共用同一 host 时，host 级封禁在物理上不可分，必须交给
// path/分片级规则处理。与 cmd/netsanitizer-dfi 的 isDFIContentHost 保持同口径。
func dfiContentHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, suf := range []string{
		".hdslb.com", ".bilivideo.com", ".bilivideo.cn", ".bilibili.com",
		".douyin.com", ".iesdouyin.com", ".douyinvod.com",
		".byteimg.com", ".pstatp.com", ".ixigua.com", ".ixiguavideo.com",
		".snssdk.com", ".amemv.com", ".huoshan.com", ".zjcdn.com",
		".mountaintoys.cn", ".deepseek.com", ".nexitech.cn", ".huatongcloud.com",
		".doubao.com", ".feishu.cn", ".larkoffice.com",
		".v.qq.com", ".video.qq.com", ".qqvideo.com", ".tc.qq.com",
		".iqiyi.com", ".iqiyi.net", ".youku.com", ".mgtv.com", ".le.com",
	} {
		if h == strings.TrimPrefix(suf, ".") || strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// dfiDocumentBypass 判断当前请求是否是“文档/页面静态资源”。DFI 的条目标是
// 媒体流形状（host+port 粒度），对文档导航与页面资源一律放行：否则一条被
// 误判成 video-stream 的条目会把整站 HTML/JS 一起 403，页面直接白屏。
func dfiDocumentBypass(dest, path, accept string) bool {
	switch strings.ToLower(strings.TrimSpace(dest)) {
	case "document", "iframe", "frame", "script", "style", "image", "font", "manifest":
		return true
	}
	a := strings.ToLower(accept)
	if strings.Contains(a, "text/html") || strings.Contains(a, "application/xhtml") ||
		strings.Contains(a, "text/css") {
		return true
	}
	p := path
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	p = strings.ToLower(p)
	if i := strings.LastIndexByte(p, '.'); i >= 0 {
		switch p[i+1:] {
		case "html", "htm", "xhtml", "js", "mjs", "css", "json", "ico", "svg",
			"png", "jpg", "jpeg", "gif", "webp", "woff", "woff2", "ttf":
			return true
		}
	}
	return false
}

// dfiBlockHit 只对 DFI 拦截模式且模型已就绪的高置信度域名生效。
func (s *Server) dfiBlockHit(host string, port int, proto string) (dfiBlockEntry, bool) {
	if s == nil || s.dfiBlocks == nil {
		return dfiBlockEntry{}, false
	}
	start := time.Now()
	e, ok := s.dfiBlocks.lookup(host, port, proto)
	if s.orch != nil {
		// DFI 每次请求只做一次内存后缀查找，耗时很低；记录后健康页才能
		// 区分“没启用”和“启用了但一直没命中”。
		s.orch.Record(orchestrator.EngineDFI, orchestrator.OutcomeOK, time.Since(start), "")
	}
	return e, ok
}

// dfiBlockSummary 返回当前条目数与最近刷新时间，供 status/调试使用。
func (s *Server) dfiBlockSummary() (int, bool, string, time.Time) {
	if s == nil || s.dfiBlocks == nil {
		return 0, false, "", time.Time{}
	}
	return s.dfiBlocks.stats()
}

// dfiCandidateEntry 是 DFI 发现-求证流水线产出的“影子规则”。它只记录命中，
// 不阻断请求；只有人工复核后才进入 rules.d。
type dfiCandidateEntry struct {
	Host        string  `json:"host"`
	Rule        string  `json:"rule,omitempty"`
	Scope       string  `json:"scope,omitempty"`
	Status      string  `json:"status"`
	Path        string  `json:"path,omitempty"`
	Score       int     `json:"score"`
	Probability float64 `json:"probability"`
	Flows       uint64  `json:"flows"`
	Reason      string  `json:"reason,omitempty"`
}

type dfiCandidateFile struct {
	GeneratedAt time.Time           `json:"generated_at"`
	Mode        string              `json:"mode"`
	Total       int                 `json:"total"`
	Verified    int                 `json:"verified"`
	Confirmed   int                 `json:"confirmed"`
	Entries     []dfiCandidateEntry `json:"entries"`
}

type dfiCandidateList struct {
	mu      sync.RWMutex
	loaded  time.Time
	entries []dfiCandidateEntry
	byHost  map[string][]dfiCandidateEntry
	srcMod  time.Time
	srcSize int64
}

// candRepeat 是候选 host 的重复出现计数。单次关联只能给 verified（影子观察），
// 在多个生成周期里反复被关联到才允许 confirmed，避免偶发的体量差造成误报。
type candRepeat struct {
	count int
	last  time.Time
}

// dfiCandConfirmCycles 是升级 confirmed 所需的最少生成周期数。
const dfiCandConfirmCycles = 3

// dfiCandRepeatTTL 内没有再次出现就清零，防止陈旧计数把一次性候选顶成确认。
const dfiCandRepeatTTL = 30 * time.Minute

func newDFICandidateList() *dfiCandidateList {
	return &dfiCandidateList{byHost: map[string][]dfiCandidateEntry{}}
}

func (b *dfiCandidateList) replace(f dfiCandidateFile) {
	now := time.Now()
	// DFI 每 5 秒重写；超过 10 分钟未更新说明进程已停，旧影子规则必须失效。
	if !f.GeneratedAt.IsZero() && now.Sub(f.GeneratedAt) > 10*time.Minute {
		f.Entries = nil
	}
	out := make([]dfiCandidateEntry, 0, len(f.Entries))
	byHost := make(map[string][]dfiCandidateEntry, len(f.Entries))
	for _, e := range f.Entries {
		e.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.Host), "."))
		e.Path = strings.TrimSpace(e.Path)
		e.Status = strings.ToLower(strings.TrimSpace(e.Status))
		if e.Host == "" || (e.Status != "verified" && e.Status != "confirmed") {
			continue
		}
		out = append(out, e)
		byHost[e.Host] = append(byHost[e.Host], e)
	}
	b.mu.Lock()
	b.entries = out
	b.byHost = byHost
	b.loaded = now
	b.mu.Unlock()
}

// needsReload 用文件元信息跳过每秒重复的 read+unmarshal。DFI 写文件是
// rename 原子替换，mtime/size 变化足够可靠。文件长时间不变时才按 30 秒
// 节奏复查一次 stale：不能无条件每 30 秒重读，否则同一批候选会被
// Ingest 反复计为命中，把 hits 刷成假数据。
func (b *dfiCandidateList) needsReload(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return true
	}
	b.mu.RLock()
	loaded := b.loaded
	mod, size := b.srcMod, b.srcSize
	b.mu.RUnlock()
	if !st.ModTime().Equal(mod) || st.Size() != size {
		return true
	}
	if time.Since(loaded) >= 30*time.Second && time.Since(st.ModTime()) >= 10*time.Minute {
		return true
	}
	return false
}

func (b *dfiCandidateList) markSource(mod time.Time, size int64) {
	b.mu.Lock()
	b.srcMod = mod
	b.srcSize = size
	b.mu.Unlock()
}

func (b *dfiCandidateList) lookup(host, path string) (dfiCandidateEntry, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	b.mu.RLock()
	defer b.mu.RUnlock()
	// 按域名标签从最具体到最宽逐级查 host 索引，替代每次请求遍历全部
	// 候选并逐字符比较后缀。父域命中仍然有效，顺序保证精确 host 优先。
	for i := 0; i < len(host); i++ {
		if i != 0 && host[i-1] != '.' {
			continue
		}
		entries := b.byHost[host[i:]]
		for _, e := range entries {
			if e.Scope == "url" && e.Path != "" && !strings.HasPrefix(path, e.Path) {
				continue
			}
			return e, true
		}
	}
	return dfiCandidateEntry{}, false
}

func (b *dfiCandidateList) stats() (int, time.Time) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries), b.loaded
}

func (s *Server) initDFICandidate(path string) {
	if s == nil || s.cfg == nil || !s.cfg.DFIEnabled || path == "" {
		return
	}
	s.dfiCands = newDFICandidateList()
	s.generateDFICandidates(path)
	s.refreshDFICandidate(path)
	go func() {
		t := time.NewTicker(1 * time.Second)
		defer t.Stop()
		for range t.C {
			s.generateDFICandidates(path)
			s.refreshDFICandidate(path)
		}
	}()
}

// generateDFICandidates 从 DFI 的 latest.json 关联结果生成候选文件。
// 旧链路只读 candidates.json，但源码树里没有任何生产者，策略候选页永远
// 是空的。这里用关联组里的 candidate_host 作为影子候选，只写候选文件，
// 不直接影响阻断。
func (s *Server) generateDFICandidates(path string) {
	if path == "" || s == nil || s.cfg == nil || s.cfg.EngineInstance != 0 {
		return
	}
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < 20*time.Second {
		return
	}
	latest := filepath.Join(filepath.Dir(path), "latest.json")
	b, err := os.ReadFile(latest)
	if err != nil {
		return
	}
	var snap struct {
		GeneratedAt  time.Time `json:"generated_at"`
		Associations []struct {
			CandidateHost string    `json:"candidate_host"`
			Score         int       `json:"score"`
			Confidence    int       `json:"confidence"`
			Reasons       []string  `json:"reasons"`
			LastSeen      time.Time `json:"last_seen"`
		} `json:"associations"`
	}
	if json.Unmarshal(b, &snap) != nil {
		return
	}
	seen := map[string]bool{}
	entries := make([]dfiCandidateEntry, 0, len(snap.Associations))
	now := time.Now()
	// 重复出现计数：同一 host 在多少个不同生成周期里被关联到。
	s.dfiCandMu.Lock()
	if s.dfiCandRepeat == nil {
		s.dfiCandRepeat = map[string]*candRepeat{}
	}
	reps := s.dfiCandRepeat
	s.dfiCandMu.Unlock()
	for _, a := range snap.Associations {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a.CandidateHost), "."))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		s.dfiCandMu.Lock()
		r := reps[host]
		if r == nil || now.Sub(r.last) > dfiCandRepeatTTL {
			r = &candRepeat{}
			reps[host] = r
		}
		r.count++
		r.last = now
		count := r.count
		if len(reps) > 4096 {
			for k, v := range reps {
				if now.Sub(v.last) > dfiCandRepeatTTL {
					delete(reps, k)
				}
			}
		}
		s.dfiCandMu.Unlock()
		status := "verified"
		// 关联分和置信度都高、且在多个周期里重复出现，才标记 confirmed；
		// 单次关联只保留 verified 影子观察，不进入"已确认"候选池。
		if a.Score >= 70 && a.Confidence >= 70 && count >= dfiCandConfirmCycles {
			status = "confirmed"
		}
		entries = append(entries, dfiCandidateEntry{
			Host: host, Rule: "||" + host + "^", Scope: "host", Status: status,
			Score: a.Score, Probability: float64(a.Confidence) / 100,
			Flows:  uint64(count),
			Reason: "association:" + strings.Join(a.Reasons, ","),
		})
	}
	f := dfiCandidateFile{GeneratedAt: now, Mode: "association", Total: len(entries), Entries: entries}
	for _, e := range entries {
		if e.Status == "confirmed" {
			f.Confirmed++
		} else {
			f.Verified++
		}
	}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func (s *Server) refreshDFICandidate(path string) {
	if s == nil || s.dfiCands == nil || path == "" {
		return
	}
	if !s.dfiCands.needsReload(path) {
		return
	}
	st, statErr := os.Stat(path)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f dfiCandidateFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	if s.dfiCands != nil {
		s.dfiCands.replace(f)
		if statErr == nil {
			s.dfiCands.markSource(st.ModTime(), st.Size())
		}
	}
	if s.policy != nil {
		keep := make(map[string]bool, len(f.Entries))
		for _, e := range f.Entries {
			s.policy.Ingest("dfi", e.Scope, e.Host, e.Path, e.Rule, e.Status, e.Score, e.Probability, e.Reason)
			keep[enginepolicy.Key("dfi", e.Scope, e.Host, e.Path)] = true
		}
		s.policy.Prune("dfi", keep)
	}
}

func (s *Server) dfiCandidateHit(host, path string) (dfiCandidateEntry, bool) {
	if s == nil || s.dfiCands == nil {
		return dfiCandidateEntry{}, false
	}
	start := time.Now()
	e, ok := s.dfiCands.lookup(host, path)
	if s.orch != nil {
		s.orch.Record(orchestrator.EngineDFI, orchestrator.OutcomeOK, time.Since(start), "")
	}
	return e, ok
}

// dfiShadowLogAllowed 限制 DFI-SHADOW 日志频率：同一 host 10 分钟只打一行。
// 影子候选是"观察到的高置信候选"，不是拦截事实；如果按请求逐条打印，
// 论坛/门户类页面会在几分钟内刷出几千行，反而掩盖真正的拦截日志。
func (s *Server) dfiShadowLogAllowed(host string) bool {
	if s == nil {
		return false
	}
	now := time.Now()
	s.dfiCandMu.Lock()
	defer s.dfiCandMu.Unlock()
	if s.dfiShadowLog == nil {
		s.dfiShadowLog = map[string]time.Time{}
	}
	if last, ok := s.dfiShadowLog[host]; ok && now.Sub(last) < 10*time.Minute {
		return false
	}
	s.dfiShadowLog[host] = now
	if len(s.dfiShadowLog) > 2048 {
		for k, t := range s.dfiShadowLog {
			if now.Sub(t) > time.Hour {
				delete(s.dfiShadowLog, k)
			}
		}
	}
	return true
}

// noteDFICandidateHit 写影子命中回执，供 Rust DFI 把 candidate 从 verified
// 升级到 confirmed。同一 host 10 秒只写一次，避免媒体轮询把磁盘打满。
func (s *Server) noteDFICandidateHit(e dfiCandidateEntry, path string) {
	if s == nil || s.cfg == nil || s.cfg.DFIBlockPath == "" {
		return
	}
	if s.policy != nil {
		s.policy.Observe("dfi", e.Scope, e.Host, path, e.Rule, e.Status, e.Score, e.Probability, e.Reason)
	}
	if s.orch != nil {
		s.orch.Observe(orchestrator.Evidence{
			Engine: orchestrator.EngineDFI, Stage: "request", Scope: e.Scope,
			Action: "candidate-hit", Confidence: e.Probability, Reason: e.Reason,
		})
	}
	now := time.Now()
	s.dfiCandMu.Lock()
	if s.dfiCandSeen == nil {
		s.dfiCandSeen = map[string]time.Time{}
	}
	if last, ok := s.dfiCandSeen[e.Host]; ok && now.Sub(last) < 10*time.Second {
		s.dfiCandMu.Unlock()
		return
	}
	s.dfiCandSeen[e.Host] = now
	if len(s.dfiCandSeen) > 2048 {
		for k, t := range s.dfiCandSeen {
			if now.Sub(t) > time.Hour {
				delete(s.dfiCandSeen, k)
			}
		}
	}
	s.dfiCandMu.Unlock()
	dir := filepath.Dir(s.cfg.DFIBlockPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	type hit struct {
		Time   string `json:"time"`
		Host   string `json:"host"`
		Path   string `json:"path"`
		Rule   string `json:"rule,omitempty"`
		Status string `json:"status"`
	}
	b, err := json.Marshal(hit{Time: now.Format(time.RFC3339), Host: e.Host, Path: path, Rule: e.Rule, Status: e.Status})
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "candidate-hits.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// policyLoop 合并保存候选表：Observe 只改内存，后台每 5 秒落盘一次，
// 避免每个命中都同步写磁盘拖慢请求路径。
func (s *Server) policyLoop() {
	if s == nil || s.policy == nil {
		return
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for range t.C {
		// CLI/LuCI 直接改磁盘后，下一次 tick 先热加载再保存；否则本进程
		// 内存里的旧表可能在 5 秒后把人工 promote/reject/规则编辑覆盖掉。
		s.policy.ReloadIfChanged()
		if err := s.policy.Save(); err != nil {
			s.log.Printf("policy store save: %v", err)
		}
	}
}

// dfiStallSeconds 返回已持续多久处于“有判定但零下发”状态。
func (s *Server) dfiStallSeconds() int {
	if s == nil || !s.dfiStalled.Load() {
		return 0
	}
	since := s.dfiStallSince.Load()
	if since <= 0 {
		return 0
	}
	return int(time.Since(time.Unix(since, 0)).Seconds())
}

// checkDFIStall 读取侧车 status.json，判断是否“有判定但零下发”。
// 旧版侧车（r132 及以前）在 block 模式下会累积 would_block 却从不写
// block.json，页面上所有引擎都显示正常、实际一条都没拦。
func (s *Server) checkDFIStall() {
	if s == nil || s.cfg == nil || !s.cfg.DFIEnabled || s.cfg.DFIStatusPath == "" {
		return
	}
	b, err := os.ReadFile(s.cfg.DFIStatusPath)
	if err != nil {
		return
	}
	var st struct {
		Mode          string `json:"mode"`
		EffectiveMode string `json:"effective_mode"`
		WouldBlock    uint64 `json:"would_block"`
		BlocksEmitted uint64 `json:"blocks_emitted"`
		GateAll       uint64 `json:"gate_all"`
		UpdatedAt     string `json:"updated_at"`
	}
	if json.Unmarshal(b, &st) != nil {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(st.Mode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(st.EffectiveMode))
	}
	// generated_at 过期（进程已停）时不算卡死，交给进程存活检查。
	if st.UpdatedAt != "" {
		if ts, err := time.Parse(time.RFC3339, st.UpdatedAt); err == nil && time.Since(ts) > 2*time.Minute {
			s.dfiStalled.Store(false)
			s.dfiStallSince.Store(0)
			return
		}
	}
	// 只有“本轮新增了 would_block，而 block.json 仍然零下发”才算卡死。
	// 旧实现用累计 gate_all/would_block 配瞬时 blocks_emitted，历史上出现过
	// 一次门控命中后就会永久误报；当前没有候选时 blocks_emitted=0 是正常的。
	prevWould := s.dfiLastWouldBlock.Swap(st.WouldBlock)
	grew := st.WouldBlock > prevWould
	stalled := mode == "block" && st.WouldBlock > 0 && st.BlocksEmitted == 0 && grew
	if !stalled {
		s.dfiStalled.Store(false)
		s.dfiStallSince.Store(0)
		return
	}
	now := time.Now()
	if s.dfiStallSince.Load() == 0 {
		s.dfiStallSince.Store(now.Unix())
	}
	if now.Sub(time.Unix(s.dfiStallSince.Load(), 0)) < 3*time.Minute {
		return
	}
	s.dfiStalled.Store(true)
	if last := s.dfiStallLogAt.Load(); now.Sub(time.Unix(last, 0)) < 10*time.Minute {
		return
	}
	s.dfiStallLogAt.Store(now.Unix())
	log.Printf("DFI-STALL: mode=block gate_all=%d would_block=%d blocks_emitted=0 已持续 %s；"+
		"侧车可能版本落后或 block.json 写入路径不一致，请核对 /usr/bin/netsanitizer-dfi 与 %s",
		st.GateAll, st.WouldBlock, now.Sub(time.Unix(s.dfiStallSince.Load(), 0)).Truncate(time.Second), s.cfg.DFIBlockPath)
}

// observePolicy 把非 DFI 引擎的命中写进策略候选库，并按
// (engine|host|path) 做 60 秒节流：候选页需要看到“谁发现的”，
// 但热路径不能为每条请求抢一次全局锁。
func (s *Server) observePolicy(engine, scope, host, path, rule, state string, score int, prob float64, reason string) {
	if s == nil || s.policy == nil || host == "" {
		return
	}
	if scope == "" {
		scope = "host"
	}
	key := engine + "|" + enginepolicy.Key(engine, scope, host, path)
	now := time.Now()
	s.policyMu.Lock()
	if s.policySeen == nil {
		s.policySeen = map[string]time.Time{}
	}
	if last, ok := s.policySeen[key]; ok && now.Sub(last) < time.Minute {
		s.policyMu.Unlock()
		return
	}
	if len(s.policySeen) > 4096 {
		// 简单清理，避免长期运行后 map 无界增长。
		for k, t := range s.policySeen {
			if now.Sub(t) > 10*time.Minute {
				delete(s.policySeen, k)
			}
		}
	}
	s.policySeen[key] = now
	s.policyMu.Unlock()
	s.policy.Observe(engine, scope, host, path, rule, state, score, prob, reason)
}
