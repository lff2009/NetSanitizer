package media

import (
	"encoding/binary"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ManifestReport 是清单级前置预检的结论。它只根据协议/标签/分片 URI 做判断，
// 不依赖已下载的视频帧，因此可以在分片请求之前给出证据。
type ManifestReport struct {
	Kind       string
	Verdict    string
	Score      int
	Confidence int
	Action     string
	Reasons    []string
	Tags       []string
	Segments   int
	AdSegments int
	// AdDurationMS 是广告上下文内分片的累计时长，用于“短广告插播”判断。
	AdDurationMS int64
}

// InspectManifest 解析 HLS/DASH 清单。HLS 的 CUE-OUT/DATERANGE/ASSET/
// DISCONTINUITY 和广告 URI 只作为证据，不在这一层直接替换清单，避免误伤正片。
func InspectManifest(rawURL, ctype string, body []byte) Evidence {
	host := hostFromURL(rawURL)
	e := Evidence{
		ID:          "pf-" + time.Now().Format("20060102T150405.000000000"),
		Host:        host,
		URL:         redactURL(rawURL),
		ContentType: strings.ToLower(strings.TrimSpace(ctype)),
		Kind:        "manifest",
		Source:      "mitm-preflight",
		CapturedAt:  time.Now(),
		Engine:      "preflight",
		Mode:        ModeShadow,
	}
	ct := strings.ToLower(ctype)
	text := strings.TrimPrefix(string(body), "\ufeff")
	if strings.Contains(ct, "dash") || strings.HasSuffix(strings.ToLower(stripQuery(rawURL)), ".mpd") ||
		strings.HasPrefix(strings.TrimSpace(text), "<?xml") {
		r := inspectDASH(text)
		e.Kind = "dash"
		applyManifestReport(&e, r)
		return e
	}
	r := inspectHLS(text)
	applyManifestReport(&e, r)
	return e
}

func applyManifestReport(e *Evidence, r ManifestReport) {
	e.Kind = r.Kind
	e.Verdict = r.Verdict
	e.Score = r.Score
	e.Confidence = r.Confidence
	e.Action = r.Action
	e.Reasons = r.Reasons
	e.Tags = r.Tags
	e.Segments = r.Segments
	e.AdSegments = r.AdSegments
	if r.AdDurationMS > 0 {
		e.DurationMS = r.AdDurationMS
	}
}

func inspectHLS(text string) ManifestReport {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "#EXTM3U") {
		return ManifestReport{Kind: "hls", Verdict: "pass", Action: "pass"}
	}
	// 主清单只列子清单（EXT-X-STREAM-INF），本身不带分片和广告标记。
	// 旧逻辑会把子清单 URI 当成分片 URI 参与“广告路径”打分，导致同一
	// 个主清单被重复计数，这里先分流，避免误判。
	if strings.Contains(text, "#EXT-X-STREAM-INF") {
		return ManifestReport{Kind: "hls", Verdict: "pass", Action: "pass",
			Tags: []string{"MASTER"}, Reasons: []string{"hls:master-playlist"}}
	}
	r := ManifestReport{Kind: "hls", Verdict: "pass", Action: "pass"}
	score := 0
	adCtx := false
	nextAd := false
	scteSeen := false
	adPathSegs := 0
	adDur := 0.0
	shortSegs := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		up := strings.ToUpper(line)
		if strings.HasPrefix(up, "#") {
			switch {
			case strings.HasPrefix(up, "#EXT-X-CUE-OUT-CONT"):
				// CUE-OUT-CONT 是广告插播的延续标记，只加轻分并维持上下文。
				if adCtx || strings.Contains(up, "DURATION") {
					score += 8
					r.Reasons = append(r.Reasons, "hls:CUE-OUT-CONT")
				}
			case strings.HasPrefix(up, "#EXT-X-CUE-OUT"):
				score += 50
				adCtx, nextAd = true, true
				r.Reasons = append(r.Reasons, "hls:CUE-OUT")
				r.Tags = append(r.Tags, "CUE-OUT")
			case strings.HasPrefix(up, "#EXT-X-CUE-IN"):
				score += 10
				adCtx = false
				r.Reasons = append(r.Reasons, "hls:CUE-IN")
			case strings.HasPrefix(up, "#EXT-X-DATERANGE"):
				if strings.Contains(up, "CLASS=AD") || strings.Contains(up, "AD-BREAK") ||
					strings.Contains(up, "X-AD") || strings.Contains(up, `"AD"`) {
					score += 55
					adCtx, nextAd = true, true
					r.Reasons = append(r.Reasons, "hls:DATERANGE-AD")
					r.Tags = append(r.Tags, "DATERANGE-AD")
				}
			case strings.HasPrefix(up, "#EXT-X-ASSET"):
				if strings.Contains(up, "AD") || strings.Contains(up, "SPLICE") {
					score += 55
					adCtx, nextAd = true, true
					r.Reasons = append(r.Reasons, "hls:ASSET-AD")
					r.Tags = append(r.Tags, "ASSET-AD")
				}
			case strings.HasPrefix(up, "#EXT-OATCLS-SCTE35"), strings.HasPrefix(up, "#EXT-X-SCTE35"),
				strings.HasPrefix(up, "#EXT-X-CUE:"):
				// SCTE-35 载荷是“真的有插播指令”的强证据，但不同 CDN 的写法
				// 不完全一致，所以单独给分并打标签，交给阈值层决定。
				if !scteSeen {
					scteSeen = true
					score += 45
					r.Reasons = append(r.Reasons, "hls:scte35")
					r.Tags = append(r.Tags, "SCTE35")
				}
				if strings.Contains(up, "CUE-OUT") || strings.Contains(up, "CUE-IN") ||
					strings.Contains(up, "DURATION") {
					adCtx, nextAd = true, true
				}
			case strings.HasPrefix(up, "#EXT-X-PLACEMENT-OPPORTUNITY"):
				score += 30
				r.Reasons = append(r.Reasons, "hls:placement-opportunity")
				r.Tags = append(r.Tags, "PLACEMENT")
			case strings.HasPrefix(up, "#EXT-X-SPLICER"), strings.HasPrefix(up, "#EXT-X-AD"):
				score += 55
				adCtx, nextAd = true, true
				r.Reasons = append(r.Reasons, "hls:ad-tag")
				r.Tags = append(r.Tags, "AD-TAG")
			case strings.HasPrefix(up, "#EXT-X-DISCONTINUITY"):
				if adCtx {
					score += 10
					r.Reasons = append(r.Reasons, "hls:DISCONTINUITY-in-ad")
				}
			case strings.HasPrefix(up, "#EXTINF:"):
				d := parseEXTINF(up)
				if d > 0 && d < 2.0 && adCtx {
					shortSegs++
					adDur += d
					// 广告分片通常 1~1.5s，短分片只给轻分，避免正常直播的
					// 2s GOP 被当成广告。
					score += 4
					if shortSegs == 1 {
						r.Reasons = append(r.Reasons, "hls:short-ad-segment")
					}
				} else if adCtx && d > 0 {
					adDur += d
				}
				if shortSegs > 4 {
					shortSegs = 4
				}
			}
			continue
		}
		// URI 行：广告上下文或明确的广告路径都算一个广告分片。
		r.Segments++
		isAdPath := adPath(line)
		if adCtx || nextAd || isAdPath {
			r.AdSegments++
			if isAdPath {
				adPathSegs++
				// 第一条广告路径给 50（单条即 suspect），第二条补 25，
				// 之后不再加分：路径命中的边际信息量递减，避免长清单靠
				// 重复 URI 把分数堆到 100 造成误拦。
				add := 25
				if adPathSegs == 1 {
					add = 50
				} else if adPathSegs > 2 {
					add = 0
				}
				score += add
				if adPathSegs == 1 {
					r.Reasons = append(r.Reasons, "hls:ad-uri")
				}
			} else {
				score += 30
			}
			nextAd = false
		}
	}
	// 广告分片占比高（≥30% 且至少 2 条）说明这条清单本身更像广告清单，
	// 补一档结构性分数；正片清单的广告段占比远低于这个比例。
	if r.AdSegments >= 2 && r.Segments > 0 && float64(r.AdSegments)/float64(r.Segments) >= 0.3 {
		score += 10
		r.Reasons = append(r.Reasons, "hls:ad-segment-ratio")
	}
	if adDur > 0 && adDur < 30 {
		score += 5
		r.Reasons = append(r.Reasons, "hls:short-ad-break")
	}
	r.Score = clampScore(score)
	r.Confidence = r.Score
	r.AdDurationMS = int64(adDur * 1000)
	switch {
	case r.Score >= 75:
		r.Verdict, r.Action = "ad", "block"
	case r.Score >= 50:
		r.Verdict, r.Action = "suspect", "suspect"
	default:
		r.Verdict, r.Action = "pass", "pass"
	}
	if len(r.Reasons) == 0 {
		r.Reasons = append(r.Reasons, "hls:no-ad-marker")
	}
	return r
}

func inspectDASH(text string) ManifestReport {
	r := ManifestReport{Kind: "dash", Verdict: "pass", Action: "pass"}
	score := 0
	up := strings.ToUpper(text)
	if strings.Contains(up, "EVENTSTREAM") || strings.Contains(up, "SCHEMEIDURI") {
		if strings.Contains(up, "URN:SCTE") || strings.Contains(up, "AD-INSERT") ||
			strings.Contains(up, "ADBREAK") || strings.Contains(up, `ID="AD"`) {
			score += 60
			r.Reasons = append(r.Reasons, "dash:eventstream-ad")
			r.Tags = append(r.Tags, "EVENTSTREAM-AD")
		}
	}
	if strings.Contains(up, `<PERIOD`) && (strings.Contains(up, `ID="AD"`) ||
		strings.Contains(up, "AD-PERIOD") || strings.Contains(up, "ADBREAK")) {
		score += 50
		r.Reasons = append(r.Reasons, "dash:ad-period")
	}
	if strings.Contains(up, "/AD/") || strings.Contains(up, "/ADS/") ||
		strings.Contains(up, "/ADV/") || strings.Contains(up, "/PROMOTION/") {
		score += 35
		r.Reasons = append(r.Reasons, "dash:ad-uri")
	}
	r.Score = clampScore(score)
	r.Confidence = r.Score
	switch {
	case r.Score >= 75:
		r.Verdict, r.Action = "ad", "block"
	case r.Score >= 45:
		r.Verdict, r.Action = "suspect", "suspect"
	default:
		r.Verdict, r.Action = "pass", "pass"
	}
	if len(r.Reasons) == 0 {
		r.Reasons = append(r.Reasons, "dash:no-ad-marker")
	}
	return r
}

// InspectMediaHeader 只读第一段头部（FLV/MP4/MPEG-TS）。它不做视觉判断，
// 只提取容器级广告标记和时长异常，作为“前置预检”的第一层证据。
func InspectMediaHeader(rawURL, ctype string, body []byte) Evidence {
	host := hostFromURL(rawURL)
	e := Evidence{
		ID:          "ph-" + time.Now().Format("20060102T150405.000000000"),
		Host:        host,
		URL:         redactURL(rawURL),
		ContentType: strings.ToLower(strings.TrimSpace(ctype)),
		Kind:        "header",
		Source:      "mitm-preflight",
		CapturedAt:  time.Now(),
		Engine:      "preflight",
		Mode:        ModeShadow,
		Verdict:     "pass",
		Action:      "pass",
	}
	up := strings.ToLower(ctype)
	switch {
	case strings.Contains(up, "flv") || strings.HasPrefix(string(body), "FLV"):
		e.Kind = "flv-header"
		inspectFLV(&e, body)
	case strings.Contains(up, "mp4") || hasMP4Box(body):
		e.Kind = "mp4-header"
		inspectMP4(&e, body)
	default:
		e.Kind = "header"
	}
	if e.Codec == "bvc2" {
		// BVC2 是字节自有编码，N100 无法可靠解码；这里只把它当容器元数据证据。
		e.Kind = "bvc2-metadata"
		e.MetadataOnly = true
	} else if e.Codec == "encv" {
		e.Kind = "encrypted-metadata"
		e.MetadataOnly = true
	}
	if e.MetadataOnly {
		applyMetadataAdHints(&e, rawURL)
	}
	if e.Score >= 80 {
		e.Verdict, e.Action = "ad", "block"
	} else if e.Score >= 40 {
		e.Verdict, e.Action = "suspect", "suspect"
	}
	if e.MetadataOnly {
		// 元数据只能做弱证据，不允许单独触发阻断；即使 moov 里出现 ad 标记，
		// 也降级为 suspect，交给 DFI/交叉仲裁，而不是在这里直接 403。
		if e.Score > 79 {
			e.Score = 79
		}
		if e.Verdict == "ad" {
			e.Verdict, e.Action = "suspect", "suspect"
		}
	}
	return e
}

// applyMetadataAdHints 给无法解码的加密素材（BVC2/ByteVC1）补广告线索。
// 这类素材只能读到 moov 元数据，没有画面指纹；不补的话，红果/番茄的
// -ad 分片会因为“元数据齐全但解不了码”永远停在 pass，媒体证据链空转。
// 这里只加分不下发阻断，最终仍由 MetadataOnly 的 79 分上限压成 suspect。
func applyMetadataAdHints(e *Evidence, rawURL string) {
	low := strings.ToLower(rawURL)
	if i := strings.IndexByte(low, '?'); i >= 0 {
		low = low[:i]
	}
	adEndpoint := false
	for _, p := range []string{
		"-ad.", "reading-ad", "/ad/", "/ads/", "/adv/", "/advert",
		"/preroll", "/midroll", "/postroll", "adbreak", "/sponsor/",
	} {
		if strings.Contains(low, p) {
			adEndpoint = true
			break
		}
	}
	if adEndpoint {
		e.Score = clampScore(e.Score + 55)
		e.Reasons = append(e.Reasons, "url:ad-endpoint")
	}
	switch {
	case e.DurationMS > 0 && e.DurationMS <= 15000:
		e.Score = clampScore(e.Score + 15)
		e.Reasons = append(e.Reasons, "metadata:very-short")
	case e.DurationMS > 0 && e.DurationMS <= 30000:
		e.Score = clampScore(e.Score + 10)
		e.Reasons = append(e.Reasons, "metadata:short-clip")
	case e.DurationMS > 0 && e.DurationMS <= 45000:
		e.Score = clampScore(e.Score + 5)
		e.Reasons = append(e.Reasons, "metadata:brief")
	}
}

func inspectFLV(e *Evidence, body []byte) {
	if len(body) < 9 || !strings.HasPrefix(string(body), "FLV") {
		return
	}
	e.Width, e.Height = 0, 0
	s := body
	// onMetaData 的 AMF 字符串里可能出现 ad/advertisement/adtype 字段。
	for _, key := range []string{"advertisement", "ad-break", "adbreak", "adtype", "\"ad\""} {
		if strings.Contains(strings.ToLower(string(s)), key) {
			add := 50
			switch key {
			case "advertisement":
				add = 70
			case "ad-break", "adbreak":
				add = 65
			case "adtype":
				add = 55
			}
			e.Score = clampScore(e.Score + add)
			e.Reasons = append(e.Reasons, "flv:metadata-"+key)
		}
	}
	// FLV tag 0 的 Data 里如果只有一个很短的视频，作为低置信 suspect。
	if d := flvDuration(s); d > 0 && d < 8 {
		e.Score = clampScore(e.Score + 15)
		e.Reasons = append(e.Reasons, "flv:short-duration")
	}
}

type mp4Metadata struct {
	Codec          string
	OriginalFormat string
	Scheme         string
	Encrypted      bool
	Tracks         int
	Width          int
	Height         int
	Duration       float64
	Bitrate        int // kbps
}

func inspectMP4(e *Evidence, body []byte) {
	if len(body) < 12 {
		return
	}
	// 先按顶层 box 找 moov；部分 CDN 的 MP4 把 moov 放在文件尾部，
	// 只取头部时顶层找不到，需要再扫描 moov 标记。
	var moov []byte
	off := 0
	for off+8 <= len(body) {
		size, hdr, typ, ok := mp4BoxAt(body[off:])
		if !ok {
			break
		}
		box := body[off+hdr : off+size]
		if typ == "moov" {
			moov = box
			break
		}
		off += size
	}
	if moov == nil {
		moov = scanMP4Moov(body)
	}
	if moov != nil {
		if strings.Contains(strings.ToLower(string(moov)), "advertisement") ||
			strings.Contains(strings.ToLower(string(moov)), "adbreak") {
			e.Score = clampScore(e.Score + 45)
			e.Reasons = append(e.Reasons, "mp4:moov-ad-marker")
		}
		md := parseMP4Metadata(moov)
		applyMP4Metadata(e, md)
	}
	// body 可能只包含 moov 的一部分；只要出现 sample entry 的 bvc2/ByteVC1
	// 标记，也把它识别为 BVC2。encv 表示未解密的加密样本，同样不交给 ffmpeg。
	if e.Codec == "" {
		switch {
		case strings.Contains(string(body), "ByteVC1") || strings.Contains(string(body), "bvc2"):
			e.Codec = "bvc2"
			e.Encrypted = true
			e.MetadataOnly = true
			e.Tags = append(e.Tags, "BVC2", "ENCRYPTED")
			e.Reasons = append(e.Reasons, "mp4:codec-bvc2", "mp4:encrypted-sample-entry")
		case strings.Contains(string(body), "encv"):
			e.Codec = "encv"
			e.Encrypted = true
			e.MetadataOnly = true
			e.Tags = append(e.Tags, "ENCRYPTED")
			e.Reasons = append(e.Reasons, "mp4:encrypted-sample-entry")
		}
	}
}

// scanMP4Moov 在任意偏移扫描 moov box。用于 Range 只拿到尾部、
// 或前缀里顶层 box 被 mdat 大小截断的场景。
func scanMP4Moov(body []byte) []byte {
	for i := 4; i+4 <= len(body); i++ {
		if string(body[i:i+4]) != "moov" {
			continue
		}
		size := int(binary.BigEndian.Uint32(body[i-4 : i]))
		start := i - 4
		if size >= 8 && start+size <= len(body) {
			return body[i+4 : start+size]
		}
	}
	return nil
}

func applyMP4Metadata(e *Evidence, md mp4Metadata) {
	e.Container = "mp4"
	if md.Codec != "" {
		e.Codec = md.Codec
	}
	if md.Tracks > 0 {
		e.Tracks = md.Tracks
	}
	if md.Width > 0 {
		e.Width = md.Width
	}
	if md.Height > 0 {
		e.Height = md.Height
	}
	if md.Duration > 0 {
		e.DurationMS = int64(md.Duration * 1000)
	}
	if md.Bitrate > 0 {
		e.Bitrate = md.Bitrate
	}
	if md.Encrypted {
		e.Encrypted = true
		e.MetadataOnly = true
		e.Tags = append(e.Tags, "ENCRYPTED")
		e.Reasons = append(e.Reasons, "mp4:encrypted-sample-entry")
	}
	if md.OriginalFormat != "" {
		e.OriginalFormat = md.OriginalFormat
	}
	if md.Scheme != "" {
		e.Scheme = md.Scheme
	}
	if md.Codec == "bvc2" {
		e.MetadataOnly = true
		e.Tags = append(e.Tags, "BVC2")
		e.Reasons = append(e.Reasons, "mp4:codec-bvc2")
	}
	if md.Duration > 0 && md.Duration < 8 {
		e.Score = clampScore(e.Score + 15)
		e.Reasons = append(e.Reasons, "mp4:short-duration")
	}
	if md.Bitrate > 0 && md.Bitrate < 350 {
		e.Score = clampScore(e.Score + 10)
		e.Reasons = append(e.Reasons, "mp4:low-bitrate")
	}
}

func parseMP4Metadata(moov []byte) mp4Metadata {
	var md mp4Metadata
	// trak 是 moov 的直接子 box；只统计直接子级，避免把嵌套 box 算进去。
	off := 0
	for off+8 <= len(moov) {
		size, hdr, typ, ok := mp4BoxAt(moov[off:])
		if !ok {
			break
		}
		if typ == "trak" {
			md.Tracks++
		}
		off += size
		_ = hdr
	}
	if mvhd := findMP4Box(moov, "mvhd", 2); mvhd != nil {
		md.Duration = parseMP4Duration(mvhd)
	}
	if stsd := findMP4Box(moov, "stsd", 5); stsd != nil {
		parseMP4SampleEntries(&md, stsd)
	}
	if btrt := findMP4Box(moov, "btrt", 6); btrt != nil {
		if bps := parseBTRT(btrt); bps > 0 {
			md.Bitrate = int(bps / 1000)
		}
	}
	if md.Bitrate == 0 && md.Duration > 0 {
		if stsz := findMP4Box(moov, "stsz", 5); stsz != nil {
			if total := mp4SampleBytes(stsz); total > 0 {
				md.Bitrate = int(float64(total)*8/md.Duration/1000 + 0.5)
			}
		}
	}
	return md
}

func parseMP4Duration(box []byte) float64 {
	if len(box) < 20 {
		return 0
	}
	version := box[0]
	if version == 0 && len(box) >= 20 {
		ts := binary.BigEndian.Uint32(box[12:16])
		dur := binary.BigEndian.Uint32(box[16:20])
		if ts > 0 {
			return float64(dur) / float64(ts)
		}
	}
	if version == 1 && len(box) >= 32 {
		ts := binary.BigEndian.Uint32(box[20:24])
		dur := binary.BigEndian.Uint64(box[24:32])
		if ts > 0 {
			return float64(dur) / float64(ts)
		}
	}
	return 0
}

func parseMP4SampleEntries(md *mp4Metadata, stsd []byte) {
	if len(stsd) < 8 {
		return
	}
	off := 8 // version/flags + entry_count
	for off+8 <= len(stsd) {
		size, hdr, typ, ok := mp4BoxAt(stsd[off:])
		if !ok || size < hdr {
			break
		}
		entry := stsd[off : off+size]
		payload := entry[hdr:]
		if md.Codec == "" && isMP4VideoCodec(typ) {
			md.Codec = typ
			if typ == "encv" {
				// encrypted video sample entry：sinf/frma 给出原始编码，
				// ByteVC1 标记说明原片是字节 BVC2/ByteVC1。
				md.Encrypted = true
				if strings.Contains(string(payload), "ByteVC1") {
					md.Codec = "bvc2"
				}
				if len(payload) >= 28 {
					if frma := findMP4Box(payload[28:], "frma", 2); len(frma) >= 4 {
						md.OriginalFormat = string(frma[:4])
					}
					if schm := findMP4Box(payload[28:], "schm", 2); len(schm) >= 8 {
						md.Scheme = string(schm[4:8])
					}
				}
			}
			if len(payload) >= 28 {
				w := int(binary.BigEndian.Uint16(payload[24:26]))
				h := int(binary.BigEndian.Uint16(payload[26:28]))
				if w > 0 && h > 0 {
					md.Width, md.Height = w, h
				}
			}
			if btrt := findMP4Box(payload[28:], "btrt", 2); btrt != nil {
				if bps := parseBTRT(btrt); bps > 0 {
					md.Bitrate = int(bps / 1000)
				}
			} else if btrt := findMP4Box(payload, "btrt", 2); btrt != nil {
				if bps := parseBTRT(btrt); bps > 0 {
					md.Bitrate = int(bps / 1000)
				}
			}
		}
		off += size
	}
}

func parseBTRT(box []byte) uint32 {
	if len(box) < 12 {
		return 0
	}
	avg := binary.BigEndian.Uint32(box[8:12])
	if avg > 0 {
		return avg
	}
	return binary.BigEndian.Uint32(box[4:8])
}

func mp4SampleBytes(box []byte) int64 {
	if len(box) < 12 {
		return 0
	}
	sampleSize := int64(binary.BigEndian.Uint32(box[4:8]))
	count := int64(binary.BigEndian.Uint32(box[8:12]))
	if sampleSize > 0 {
		return sampleSize * count
	}
	var total int64
	off := 12
	for i := int64(0); i < count && off+4 <= len(box); i++ {
		total += int64(binary.BigEndian.Uint32(box[off : off+4]))
		off += 4
	}
	return total
}

func findMP4Box(data []byte, target string, depth int) []byte {
	off := 0
	for off+8 <= len(data) {
		size, hdr, typ, ok := mp4BoxAt(data[off:])
		if !ok {
			break
		}
		if typ == target {
			return data[off+hdr : off+size]
		}
		if depth > 0 && isMP4Container(typ) {
			if got := findMP4Box(data[off+hdr:off+size], target, depth-1); got != nil {
				return got
			}
		}
		off += size
	}
	return nil
}

func mp4BoxAt(data []byte) (size, hdr int, typ string, ok bool) {
	if len(data) < 8 {
		return 0, 0, "", false
	}
	size = int(binary.BigEndian.Uint32(data[:4]))
	typ = string(data[4:8])
	hdr = 8
	if size == 1 {
		if len(data) < 16 {
			return 0, 0, "", false
		}
		sz64 := binary.BigEndian.Uint64(data[8:16])
		if sz64 < 16 || sz64 > uint64(len(data)) {
			return 0, 0, "", false
		}
		size = int(sz64)
		hdr = 16
	} else if size == 0 {
		size = len(data)
	}
	if size < hdr || size > len(data) {
		return 0, 0, "", false
	}
	return size, hdr, typ, true
}

func isMP4VideoCodec(typ string) bool {
	switch strings.ToLower(typ) {
	case "bvc2", "hvc1", "hev1", "avc1", "avc3", "vp09", "av01", "mp4v", "encv":
		return true
	}
	return false
}

func isMP4Container(typ string) bool {
	switch typ {
	case "moov", "trak", "mdia", "minf", "stbl", "stsd", "udta", "meta", "ilst", "sinf", "schi":
		return true
	}
	return false
}

func flvDuration(body []byte) float64 {
	// 简化：在 onMetaData 后找 duration 的双精度值；找不到则不判。
	i := strings.Index(string(body), "duration")
	if i < 0 || i+10 >= len(body) {
		return 0
	}
	for j := i + 8; j+8 <= len(body); j++ {
		v := binary.BigEndian.Uint64(body[j : j+8])
		f := math.Float64frombits(v)
		if f > 0.1 && f < 3600 {
			return f
		}
	}
	return 0
}

func hasMP4Box(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	t := string(b[4:8])
	return t == "ftyp" || t == "moov" || t == "mdat" || t == "free"
}

func parseEXTINF(line string) float64 {
	v := strings.TrimSpace(strings.TrimPrefix(line, "#EXTINF:"))
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return f
}

func adPath(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{"/ad/", "/ads/", "/adv/", "/promotion/", "advert", "/advert", "_ad_", "/ad-", "ad_break"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return NormalizeHost(u.Host)
}

func stripQuery(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i]
	}
	return raw
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func redactURL(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i] + "?<redacted>"
	}
	return raw
}
