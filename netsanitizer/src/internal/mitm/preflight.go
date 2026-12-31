package mitm

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/cross"
	"github.com/netsanitizer/netsanitizer/internal/media"
	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
)

// inspectManifestEvidence 在清单转发前做一次协议级预检，产出的证据写入
// media.Store 消费的 verdicts.jsonl。它不改写清单；HLS 的实际分片删除仍由
// 规则路径完成，避免“预检直接删”造成正片误伤。
func (s *Server) inspectManifestEvidence(resp *http.Response, ctype string, body []byte) {
	if !s.cfg.MediaPreflight || len(body) == 0 {
		return
	}
	rawURL := ""
	if resp != nil && resp.Request != nil && resp.Request.URL != nil {
		rawURL = resp.Request.URL.String()
	}
	e := media.InspectManifest(rawURL, ctype, body)
	s.stats.MediaPreflightRuns.Add(1)
	switch e.Verdict {
	case "ad":
		s.stats.MediaPreflightAd.Add(1)
	case "suspect":
		s.stats.MediaPreflightSuspect.Add(1)
	}
	if e.Verdict == "ad" || e.Verdict == "suspect" {
		s.appendMediaEvidence(e)
	}
}

func (s *Server) appendMediaEvidence(e media.Evidence) {
	if e.Host == "" || s.cfg.MediaEvidencePath == "" {
		return
	}
	// 同一 host/kind/verdict 30 秒内只落一条，避免清单轮询把 verdicts 刷爆。
	key := e.Host + "|" + e.Kind + "|" + e.Verdict
	now := time.Now()
	s.mediaLastMu.Lock()
	if s.mediaLast == nil {
		s.mediaLast = map[string]time.Time{}
	}
	last, ok := s.mediaLast[key]
	if ok && now.Sub(last) < 30*time.Second {
		s.mediaLastMu.Unlock()
		return
	}
	s.mediaLast[key] = now
	if len(s.mediaLast) > 8192 {
		for k, t := range s.mediaLast {
			if now.Sub(t) > 10*time.Minute {
				delete(s.mediaLast, k)
			}
		}
	}
	s.mediaLastMu.Unlock()

	// 交叉账本只记媒体引擎的证据；30 秒去重窗口内的重复清单轮询不再重复记。
	verdict := "confirm"
	if e.Verdict == "suspect" {
		verdict = "defer"
	}
	s.cross.NoteExternal(cross.EngineMedia, e.Host, verdict, "preflight:"+e.Kind,
		strings.Join(e.Reasons, "; "), false)

	s.mediaEvidenceMu.Lock()
	mediaStart := time.Now()
	err := media.WriteAppend(s.cfg.MediaEvidencePath, e)
	if s.orch != nil {
		if err != nil {
			s.orch.Record(orchestrator.EngineMedia, orchestrator.OutcomeError, time.Since(mediaStart), err.Error())
		} else {
			s.orch.Record(orchestrator.EngineMedia, orchestrator.OutcomeOK, time.Since(mediaStart), "")
		}
	}
	s.mediaEvidenceMu.Unlock()
}

func (s *Server) mediaPreflightLimit() int {
	kb := s.cfg.MediaPreflightKB
	if kb <= 0 {
		kb = 64
	}
	if kb > 256 {
		kb = 256
	}
	return kb * 1024
}

// preflightVideoHeader 读取视频响应体的第一段，做 FLV/MP4 容器预检。
// 只有高置信容器广告标记才直接 403；其余把前缀接回，不破坏播放。
//
// 视频 CDN 绝大多数请求是 Range/206。只接受从 0 开始的首段：
// 从中间 Range 读到的前缀不是容器头，误判风险高，因此直接跳过并计数。
func (s *Server) preflightVideoHeader(w http.ResponseWriter, resp *http.Response, ctype, host string) bool {
	if !s.cfg.MediaPreflight || resp == nil || resp.Body == nil {
		return false
	}
	rawURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		rawURL = resp.Request.URL.String()
	}
	if !s.mediaPreflightCandidate(ctype, rawURL, host) {
		s.skipPreflight("type")
		return false
	}
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		s.skipPreflight("head")
		return false
	}

	length := resp.ContentLength
	switch resp.StatusCode {
	case http.StatusOK:
		// 服务端忽略 Range，返回完整 200；body 从 0 开始，可以预检。
	case http.StatusPartialContent:
		start, end, total, ok := contentRangeSpan(resp.Header.Get("Content-Range"))
		if !ok || start != 0 {
			s.skipPreflight("range")
			return false
		}
		// 206 的首段长度按本次 Range 计算，而不是整个文件。B站/红果这类
		// 长视频几乎都以 Range 拉取，旧逻辑用 total 判定“超过 16MB”会把
		// 所有首段全部跳掉，导致大文件里的短广告素材永远进不了预检。
		// 只有首段（start=0）才读，读到的仍是容器头，不影响后续流式转发。
		if end >= start {
			length = end - start + 1
		} else if total > 0 {
			length = total
		}
	default:
		s.skipPreflight("status")
		return false
	}

	// MP4 每个正常视频都读 64KB 会给高吞吐视频流增加无谓延迟；只预检短
	// 容器（广告通常短），长正片保持原样流式转发。FLV 则全部预检。
	ct := strings.ToLower(ctype)
	if isMP4Like(ct, rawURL) {
		maxMB := s.cfg.MediaPreflightVideoMB
		if maxMB <= 0 {
			maxMB = 16
		}
		if length <= 0 || length > int64(maxMB)*1024*1024 {
			s.skipPreflight("size")
			return false
		}
	}
	limit := s.mediaPreflightLimit()
	prefix, err := readPrefix(resp.Body, limit)
	if err != nil && len(prefix) == 0 {
		s.skipPreflight("read")
		return false
	}
	if len(prefix) == 0 {
		s.skipPreflight("empty")
		return false
	}
	e := media.InspectMediaHeader(rawURL, ctype, prefix)
	s.stats.MediaPreflightRuns.Add(1)
	if e.Verdict == "ad" || e.Verdict == "suspect" {
		s.appendMediaEvidence(e)
	}
	if e.Verdict == "ad" && e.Score >= 85 {
		s.stats.MediaHeaderBlocks.Add(1)
		s.cross.NoteExternal(cross.EngineMedia, host, "block", "preflight:"+e.Kind,
			strings.Join(e.Reasons, "; "), false)
		s.recordHit(Hit{
			Time:   time.Now().Format("15:04:05"),
			Host:   host,
			URL:    rawURL,
			Rule:   "preflight:" + e.Kind,
			Kind:   "media",
			Engine: "preflight",
		})
		_ = resp.Body.Close()
		http.Error(w, "netsanitizer: media header blocked", http.StatusForbidden)
		return true
	}
	resp.Body = &prefixReadCloser{Reader: io.MultiReader(bytes.NewReader(prefix), resp.Body), Closer: resp.Body}
	return false
}

// contentRangeStart 解析 "bytes 0-65535/123456"。
// total 允许为 "*"；无法解析时 ok=false。
func contentRangeStart(value string) (start, total int64, ok bool) {
	start, _, total, ok = contentRangeSpan(value)
	return start, total, ok
}

// contentRangeSpan 同时返回本次 Range 的起止字节，供按分片长度判定使用。
func contentRangeSpan(value string) (start, end, total int64, ok bool) {
	v := strings.TrimSpace(strings.ToLower(value))
	if !strings.HasPrefix(v, "bytes ") {
		return 0, 0, 0, false
	}
	v = strings.TrimSpace(v[len("bytes "):])
	dash := strings.IndexByte(v, '-')
	if dash <= 0 {
		return 0, 0, 0, false
	}
	start, err := strconv.ParseInt(strings.TrimSpace(v[:dash]), 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	rest := v[dash+1:]
	slash := strings.IndexByte(rest, '/')
	endText := rest
	if slash >= 0 {
		endText = rest[:slash]
	}
	end, err = strconv.ParseInt(strings.TrimSpace(endText), 10, 64)
	if err != nil || start < 0 || end < start {
		return 0, 0, 0, false
	}
	if slash >= 0 && slash+1 < len(rest) {
		t := strings.TrimSpace(rest[slash+1:])
		if t != "*" {
			total, err = strconv.ParseInt(t, 10, 64)
			if err != nil || total < 0 {
				return 0, 0, 0, false
			}
		}
	}
	return start, end, total, true
}

type prefixReadCloser struct {
	io.Reader
	io.Closer
}

func readPrefix(r io.Reader, n int) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	total := 0
	for total < n {
		m, err := r.Read(buf[total:])
		total += m
		if err != nil {
			if err == io.EOF {
				return buf[:total], nil
			}
			return buf[:total], err
		}
		if m == 0 {
			break
		}
	}
	return buf[:total], nil
}

func (s *Server) skipPreflight(reason string) {
	s.stats.MediaPreflightSkipped.Add(1)
	s.stats.countPreflightSkip(reason)
}

// mediaPreflightCandidate 决定某个响应是否值得做容器头部预检。
//
// 红果/番茄这类 CDN 的真实形态是：host 在 media_admit_hosts 里、URL 是
// /video/tos/... 这种无扩展名路径、Content-Type 为 application/octet-stream
// 甚至空。旧逻辑只认 flv/mp4 类型或 .mp4/.m4s 后缀，导致预检一次都没跑过
// （media_preflight_runs 恒为 0），媒体证据链整体空转。
func (s *Server) mediaPreflightCandidate(ct, rawURL, host string) bool {
	if isPreflightVideoType(ct, rawURL) {
		return true
	}
	if s.SmartMediaAdmit(host) {
		ct = strings.ToLower(strings.TrimSpace(ct))
		if ct != "" && !strings.Contains(ct, "octet-stream") && !strings.HasPrefix(ct, "binary/") {
			// 准入 host 上的 JSON/文本接口不预检，避免把 API 响应当视频头解析。
			return false
		}
		// 准入列表本身就是“这条 CDN 只服务视频”的强声明，读到前缀后由魔数校验
		// 决定是不是真容器，误判只浪费 64KB 读取，不会影响播放。
		return true
	}
	// 非准入 host：只有“二进制/未知类型 + 路径明确是视频”才试读前缀。
	// 生产实测 57 次预检全部停在 type 上，说明纯靠扩展名/类型漏掉了大量
	// 无扩展名的视频 CDN 地址（短剧、直播回源常见 /video/tos/、playurl）。
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct != "" && !strings.Contains(ct, "octet-stream") && !strings.HasPrefix(ct, "binary/") &&
		!strings.HasPrefix(ct, "video/") {
		return false
	}
	if videoPathHint(rawURL) {
		s.stats.MediaPreflightHint.Add(1)
		return true
	}
	return false
}

// videoPathHint 识别无扩展名但路径语义明确指向视频的 URL。
// 只做“值得读 64KB 看一眼”的判断，最终是否广告仍由容器魔数和标签决定。
func videoPathHint(rawURL string) bool {
	full := strings.ToLower(rawURL)
	// 查询串里的 mime_type/video_id 等参数本身就是“这是一条视频”的声明，
	// 必须在去掉 query 之前判断，否则这些条件永远不成立。
	for _, q := range []string{"mime_type=video", "video_id=", "format=mp4", "format=flv"} {
		if strings.Contains(full, q) {
			return true
		}
	}
	l := full
	if i := strings.IndexByte(l, '?'); i >= 0 {
		l = l[:i]
	}
	for _, p := range []string{
		"/video/", "/videos/", "/vod/", "/tos/", "/stream/", "/playurl", "/play/",
	} {
		if strings.Contains(l, p) {
			return true
		}
	}
	// 无扩展名路径但末段带 video/mp4/flv/m3u8 字样的也纳入。
	last := l
	if i := strings.LastIndexByte(l, '/'); i >= 0 {
		last = l[i+1:]
	}
	for _, t := range []string{"video", "mp4", "flv", "m3u8"} {
		if strings.Contains(last, t) {
			return true
		}
	}
	return false
}

func isPreflightVideoType(ct, rawURL string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	path := strings.ToLower(rawURL)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	ext := ""
	for _, e := range []string{".flv", ".mp4", ".m4s", ".ts"} {
		if strings.HasSuffix(path, e) {
			ext = e
			break
		}
	}
	if strings.Contains(ct, "flv") || strings.Contains(ct, "mp4") {
		return true
	}
	// CDN 常把 FLV/MP4 标成 application/octet-stream，甚至直接留空。
	// 有明确容器扩展名时仍做头部预检；读到的 magic 再由 InspectMediaHeader 校验。
	if ext == ".flv" || ext == ".mp4" || ext == ".m4s" {
		return true
	}
	return strings.HasPrefix(ct, "video/")
}

func isMP4Like(ct, rawURL string) bool {
	ct = strings.ToLower(ct)
	path := strings.ToLower(rawURL)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return strings.Contains(ct, "mp4") || strings.HasSuffix(path, ".mp4") || strings.HasSuffix(path, ".m4s")
}
