package media

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"time"
)

// StructureInfo 是容器结构证据：只解析容器/tag，不依赖解码。
// 用于 BVC2/加密 FLV 这类 ffmpeg 解不开的流，至少能说明轨数、关键帧间隔、
// 时长、是否直播，避免 media-tap 只留下一条“exit 183”错误。
type StructureInfo struct {
	Container    string   `json:"container,omitempty"`
	Tags         int      `json:"tags,omitempty"`
	AudioTags    int      `json:"audio_tags,omitempty"`
	VideoTags    int      `json:"video_tags,omitempty"`
	ScriptTags   int      `json:"script_tags,omitempty"`
	Keyframes    int      `json:"keyframes,omitempty"`
	KeyframeMS   int64    `json:"keyframe_ms,omitempty"`
	FirstVideoMS int64    `json:"first_video_ms,omitempty"`
	LastMS       int64    `json:"last_ms,omitempty"`
	CodecID      int      `json:"codec_id,omitempty"`
	AudioCodecID int      `json:"audio_codec_id,omitempty"`
	HasAudio     bool     `json:"has_audio,omitempty"`
	HasVideo     bool     `json:"has_video,omitempty"`
	Live         bool     `json:"live,omitempty"`
	Encrypted    bool     `json:"encrypted,omitempty"`
	Codec        string   `json:"codec,omitempty"`
	Duration     float64  `json:"duration,omitempty"`
	Width        int      `json:"width,omitempty"`
	Height       int      `json:"height,omitempty"`
	AdMarkers    []string `json:"ad_markers,omitempty"`
}

// InspectFLVStructure 解析 FLV 头部与 tag 序列（只看已拿到的前缀）。
// 返回 ok=false 表示不是 FLV 或头部不合法，调用方应回落到普通采样。
func InspectFLVStructure(rawURL, ctype string, body []byte) (Evidence, bool, *StructureInfo) {
	if len(body) < 13 || string(body[:3]) != "FLV" {
		return Evidence{}, false, nil
	}
	ct := strings.ToLower(strings.TrimSpace(ctype))
	st := parseFLVStructure(rawURL, body)
	if st.Tags == 0 && st.ScriptTags == 0 {
		// 只有头部没有 tag：可能是直播刚开始，也可能是截断的响应。
		// 仍然算结构证据，只是信息很少。
		st.Container = "flv"
	} else {
		st.Container = "flv"
	}
	e := Evidence{
		ID:          "flv-" + time.Now().Format("20060102T150405.000000000"),
		Host:        hostFromURL(rawURL),
		URL:         redactURL(rawURL),
		ContentType: ct,
		Kind:        "flv-structure",
		Source:      "media-tap-flv",
		CapturedAt:  time.Now(),
		Engine:      EngineName,
		Mode:        ModeShadow,
		Verdict:     "pass",
		Action:      "pass",
		Structure:   st,
	}
	if st.Container == "flv" {
		e.Tags = append(e.Tags, "FLV")
	}
	if st.Encrypted {
		e.Tags = append(e.Tags, "ENCRYPTED")
		if st.Codec == "bvc2" {
			e.Tags = append(e.Tags, "BVC2")
			e.Reasons = append(e.Reasons, "flv:codec-bvc2")
		} else {
			e.Reasons = append(e.Reasons, "flv:encrypted-codec")
		}
		e.Encrypted = true
		e.MetadataOnly = true
		// 加密流看不到像素，只能给“未知”，交给 DFI/交叉仲裁。
		e.Verdict, e.Action = "unknown", "suspect"
		e.Score = 25
	}
	if st.Live {
		e.Tags = append(e.Tags, "LIVE")
		e.Reasons = append(e.Reasons, "flv:live-stream")
	}
	if st.HasVideo && !st.HasAudio && st.VideoTags > 0 {
		e.Score = clampScore(e.Score + 10)
		e.Reasons = append(e.Reasons, "flv:video-only")
	}
	if st.Duration > 0 && st.Duration < 8 {
		e.Score = clampScore(e.Score + 15)
		e.Reasons = append(e.Reasons, "flv:short-duration")
	}
	if st.Keyframes >= 3 && st.KeyframeMS > 0 && st.KeyframeMS < 500 {
		e.Score = clampScore(e.Score + 5)
		e.Reasons = append(e.Reasons, "flv:dense-keyframes")
	}
	adMarker := false
	for _, m := range st.AdMarkers {
		// onMetaData 里的广告字段是服务端自述的插播声明，和 HLS 的 CUE-OUT/
		// DATERANGE 同级：可以作为清单级确定性证据，但必须走 host + 内容域
		// 保护，不能由 media-tap 自己直接 403。
		adMarker = true
		e.Score = clampScore(e.Score + 45)
		e.Reasons = append(e.Reasons, "flv:metadata-"+m)
	}
	if e.Score > 79 {
		e.Score = 79
	}
	if adMarker {
		// 显式广告字段升为清单级证据：Kind 改 flv-ad-manifest，DFI 的
		// mediaManifestKind 会把它计入 manifest_hits/arb，并按确定性证据
		// 处理（score 抬到 85 才越过视频守卫）。
		e.Kind = "flv-ad-manifest"
		e.Verdict, e.Action = "ad", "suspect"
		e.Confidence = 85
		e.Score = 85
		e.Reasons = append(e.Reasons, "flv:ad-manifest")
	}
	if e.Verdict != "unknown" && e.Verdict != "ad" {
		switch {
		case e.Score >= 40:
			e.Verdict, e.Action = "suspect", "suspect"
		case e.Score > 0:
			e.Verdict, e.Action = "unknown", "pass"
		}
	}
	e.DurationMS = int64(st.Duration * 1000)
	e.Width, e.Height = st.Width, st.Height
	if st.HasAudio {
		e.Tracks++
	}
	if st.HasVideo {
		e.Tracks++
	}
	return e, true, st
}

func parseFLVStructure(rawURL string, body []byte) *StructureInfo {
	st := &StructureInfo{}
	dataOffset := int(binary.BigEndian.Uint32(body[5:9]))
	if dataOffset < 9 || dataOffset+4 > len(body) {
		dataOffset = 9
	}
	st.HasAudio = body[4]&0x04 != 0
	st.HasVideo = body[4]&0x01 != 0
	off := dataOffset + 4 // 跳过 PreviousTagSize0
	var prevKeyMS int64
	for off+11 <= len(body) {
		tagType := body[off]
		size := int(body[off+1])<<16 | int(body[off+2])<<8 | int(body[off+3])
		ts := int64(body[off+4])<<16 | int64(body[off+5])<<8 | int64(body[off+6])
		ts |= int64(body[off+7]) << 24
		payload := body[off+11:]
		if size <= 0 || size > len(payload) {
			// 前缀被截断在 tag 中间：保留已解析的 tag。
			break
		}
		st.Tags++
		if st.LastMS < ts {
			st.LastMS = ts
		}
		switch tagType {
		case 9: // video
			st.VideoTags++
			st.HasVideo = true
			if st.FirstVideoMS == 0 && ts > 0 {
				st.FirstVideoMS = ts
			}
			if size >= 1 {
				d := payload[0]
				st.CodecID = int(d & 0x0f)
				if frameType := d >> 4; frameType == 1 {
					st.Keyframes++
					if prevKeyMS > 0 && ts-prevKeyMS > 0 {
						st.KeyframeMS = ts - prevKeyMS
					}
					if prevKeyMS == 0 {
						st.FirstVideoMS = ts
					}
					prevKeyMS = ts
				}
			}
		case 8: // audio
			st.AudioTags++
			st.HasAudio = true
			if size >= 1 {
				st.AudioCodecID = int(payload[0] >> 4)
			}
		case 18: // script / onMetaData
			st.ScriptTags++
			if st.ScriptTags == 1 {
				parseFLVMetadata(payload, st)
			}
		}
		off += 11 + size + 4
	}
	// 编码标记：字节 BVC2/ByteVC1 在 metadata 或序列头里出现；encv 为加密样本。
	low := bytes.ToLower(body)
	for _, marker := range []string{"bytevc1", "bvc2", "encv"} {
		if bytes.Contains(low, []byte(marker)) {
			st.Encrypted = true
			if marker != "encv" {
				st.Codec = "bvc2"
			}
			if st.Codec == "" {
				st.Codec = "encv"
			}
			break
		}
	}
	if st.Codec == "" {
		switch st.CodecID {
		case 7:
			st.Codec = "avc"
		case 12:
			st.Codec = "hevc"
		case 2:
			st.Codec = "sorenson"
		}
	}
	st.Live = IsLiveMediaURL(rawURL) || (st.Duration == 0 && st.ScriptTags == 0 && st.Tags > 5)
	return st
}

// IsLiveMediaURL 根据 URL 形态判断直播长流。只用于采样优先级和结构标签，
// 不参与任何拦截判断。
func IsLiveMediaURL(rawURL string) bool {
	low := strings.ToLower(rawURL)
	for _, p := range []string{"pull-flv", "thirdgame", "/live/", "/livestream", "live_stream",
		"/stream/", "rtmp://", "pull-hls", "/live-"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// parseFLVMetadata 从 AMF0 的 onMetaData 中取 duration/width/height 与广告字段。
func parseFLVMetadata(payload []byte, st *StructureInfo) {
	if len(payload) < 3 {
		return
	}
	st.Duration = amfNumber(payload, "duration")
	if st.Duration <= 0 {
		// 部分 FLV 把 duration 放在文件尾部；前缀拿不到就保持 0（视为未知/直播）。
	}
	if w := amfNumber(payload, "width"); w > 0 && w < 8192 {
		st.Width = int(w)
	}
	if h := amfNumber(payload, "height"); h > 0 && h < 8192 {
		st.Height = int(h)
	}
	low := strings.ToLower(string(payload))
	for _, k := range []string{"advertisement", "ad-break", "adbreak", "adtype"} {
		if strings.Contains(low, k) {
			st.AdMarkers = append(st.AdMarkers, k)
		}
	}
}

// amfNumber 在 AMF0 数据里找字符串键后紧跟的 double 值。
// AMF0 编码为：0x00 0x0N <key> 0x00 <8 bytes double>。
func amfNumber(data []byte, key string) float64 {
	off := 0
	for {
		i := bytes.Index(data[off:], []byte(key))
		if i < 0 {
			return 0
		}
		p := off + i + len(key)
		limit := p + 18
		if limit > len(data)-8 {
			limit = len(data) - 8
		}
		for j := p; j < limit; j++ {
			if data[j] != 0x00 {
				continue
			}
			v := math.Float64frombits(binary.BigEndian.Uint64(data[j+1 : j+9]))
			if v > 0 && v < 1e6 {
				return v
			}
		}
		off = p
		if off >= len(data) {
			return 0
		}
	}
}
