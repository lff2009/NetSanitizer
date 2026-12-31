package mitm

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/media"
)

// 采样优先级。production 侧只负责“值不值得采”，真正的并发/排队在
// netsanitizer-media-tap 里按 high/low 双队列消费。
const (
	tapPriorityAd       = 3 // URL 命中广告特征：最先采
	tapPriorityManifest = 2 // HLS/DASH 清单：前置预检很便宜
	tapPriorityVideo    = 1 // 普通整段视频
	tapPriorityLive     = 0 // 直播长流：只低频抽查
)

// mediaTapSpool 只负责把候选 URL 追加到本地 JSONL；真正的解码/采样在
// netsanitizer-media-tap 独立进程里完成。这里必须保持非阻塞、低开销。
type mediaTapSpool struct {
	path string
	mu   sync.Mutex
	seen map[string]time.Time
}

func newMediaTapSpool(path string) *mediaTapSpool {
	if path == "" {
		return nil
	}
	return &mediaTapSpool{path: path, seen: map[string]time.Time{}}
}

func (s *Server) noteMediaTap(rawURL, host, ctype, client, referer, cookie string) {
	if s.mediaTap == nil || rawURL == "" || host == "" {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(ctype))
	prio, why := mediaTapPriority(ct, rawURL)
	if prio < 0 {
		return
	}
	// 冷却键包含优先级：同一路流先被当作普通视频登记后，真正的广告 URL
	// 仍能按更短的高优先级冷却立即采样，不会被吞掉。
	key := media.NormalizeHost(host) + "|" + mediaTapStreamKey(rawURL) + "|" + strconv.Itoa(prio)
	s.mediaTap.mu.Lock()
	now := time.Now()
	if last, ok := s.mediaTap.seen[key]; ok && now.Sub(last) < mediaTapCooldown(prio) {
		s.mediaTap.mu.Unlock()
		return
	}
	s.mediaTap.seen[key] = now
	if len(s.mediaTap.seen) > 8192 {
		for k, v := range s.mediaTap.seen {
			if now.Sub(v) > 45*time.Minute {
				delete(s.mediaTap.seen, k)
			}
		}
	}
	s.mediaTap.mu.Unlock()

	c := media.Candidate{
		ID:             "mt-" + time.Now().Format("20060102T150405.000000000"),
		Host:           media.NormalizeHost(host),
		URL:            rawURL,
		ContentType:    ct,
		Client:         client,
		Referer:        referer,
		Cookie:         cookie,
		CapturedAt:     now,
		Priority:       prio,
		PriorityReason: why,
	}
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	s.mediaTap.mu.Lock()
	defer s.mediaTap.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.mediaTap.path), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(s.mediaTap.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// mediaTapPriority 决定候选的采样优先级；-1 表示不是候选。
func mediaTapPriority(ct, rawURL string) (int, string) {
	if !isMediaTapCandidate(ct, rawURL) {
		return -1, ""
	}
	if mediaTapAdHint(rawURL) {
		return tapPriorityAd, "ad-hint"
	}
	if isManifestType(ct, rawURL) {
		return tapPriorityManifest, "manifest"
	}
	if media.IsLiveMediaURL(rawURL) {
		return tapPriorityLive, "live"
	}
	return tapPriorityVideo, "video"
}

// mediaTapCooldown：优先级越高冷却越短；直播长流 45 分钟抽查一次。
func mediaTapCooldown(prio int) time.Duration {
	switch prio {
	case tapPriorityAd:
		return 2 * time.Minute
	case tapPriorityManifest:
		return 5 * time.Minute
	case tapPriorityVideo:
		return 10 * time.Minute
	default:
		return 45 * time.Minute
	}
}

// mediaTapAdHint 只认明确出现在 URL 路径/查询里的广告位特征。
func mediaTapAdHint(rawURL string) bool {
	low := strings.ToLower(rawURL)
	if i := strings.IndexByte(low, '?'); i >= 0 {
		low = low[:i]
	}
	for _, p := range []string{"/ad/", "/ads/", "/adv/", "/advert", "advertise", "/promotion/",
		"/preroll", "/midroll", "/postroll", "ad_break", "adbreak", "/sponsor/", "/vast/"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// isMediaTapCandidate 只选“整段视频/清单”，跳过 HLS/DASH 的每个分片，
// 否则 media-tap 会被成千上万个 .ts/.m4s 淹没。
func isMediaTapCandidate(ct, rawURL string) bool {
	path := strings.ToLower(rawURL)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	switch {
	case strings.Contains(ct, "mpegurl"), strings.Contains(ct, "dash+xml"):
		return true
	case strings.HasPrefix(ct, "video/"):
		if strings.Contains(ct, "mp2t") {
			return false
		}
		if strings.HasSuffix(path, ".ts") || strings.HasSuffix(path, ".m4s") {
			return false
		}
		return true
	case strings.HasPrefix(ct, "application/mp4"):
		return true
	case strings.HasSuffix(path, ".mp4") || strings.HasSuffix(path, ".m3u8") || strings.HasSuffix(path, ".mpd"):
		return true
	default:
		return false
	}
}

func isManifestType(ct, rawURL string) bool {
	path := strings.ToLower(stripURLQuery(rawURL))
	switch {
	case strings.Contains(ct, "mpegurl"), strings.Contains(ct, "m3u8"), strings.Contains(ct, "dash+xml"):
		return true
	case strings.HasSuffix(path, ".m3u8"), strings.HasSuffix(path, ".mpd"):
		return true
	}
	return false
}

// mediaTapStreamKey 用 host+path 作为去重键；查询里若带有稳定的流/视频 ID，
// 就把 ID 一并纳入，避免不同视频被同一个 path 冷却误吞。
func mediaTapStreamKey(rawURL string) string {
	base := stripURLQuery(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return base
	}
	q := u.Query()
	for _, k := range []string{"unique_id", "streamid", "stream_id", "fileid", "file_id",
		"videoid", "video_id", "itemid", "item_id", "sid", "vid"} {
		if v := q.Get(k); v != "" {
			if len(v) > 64 {
				v = v[:64]
			}
			return base + "|" + k + "=" + v
		}
	}
	return base
}

func stripURLQuery(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i]
	}
	return raw
}
