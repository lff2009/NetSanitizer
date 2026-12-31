package media

import (
	"fmt"
	"math"
	"strings"
)

// FrameFeatures 是从一帧 RGB24 提取的轻量视觉特征。只用标准库，便于在
// OpenWrt 上静态编译；不依赖 OpenCV/ONNX。
type FrameFeatures struct {
	Hash     string
	Luma     float64
	Contrast float64
	Scene    float64
}

// AnalyzeRGB24 对一帧做灰度化、dHash 和亮度/对比度统计。
// 宽高来自 ffmpeg，必须是已知的；调用方按 width*height*3 切帧。
func AnalyzeRGB24(rgb []byte, width, height int) (FrameFeatures, []byte) {
	if width <= 0 || height <= 0 || len(rgb) < width*height*3 {
		return FrameFeatures{}, nil
	}
	gray := make([]byte, width*height)
	var sum, sum2 float64
	for i, j := 0, 0; i < len(gray); i, j = i+1, j+3 {
		// BT.601 近似；整数权重足够做 pHash/亮度统计。
		y := (299*int(rgb[j]) + 587*int(rgb[j+1]) + 114*int(rgb[j+2])) / 1000
		gray[i] = byte(y)
		fy := float64(y)
		sum += fy
		sum2 += fy * fy
	}
	mean := sum / float64(len(gray))
	variance := sum2/float64(len(gray)) - mean*mean
	if variance < 0 {
		variance = 0
	}
	f := FrameFeatures{
		Hash:     dHash(gray, width, height),
		Luma:     round2(mean),
		Contrast: round2(math.Sqrt(variance)),
	}
	return f, gray
}

// dHash 把画面压成 9x8 的块平均灰度，再比较相邻块，得到 64 位差异哈希。
// 这是“像不像同一段素材”的粗指纹，不承担广告语义判断。
func dHash(gray []byte, width, height int) string {
	const gw, gh = 9, 8
	cells := make([]float64, gw*gh)
	for gy := 0; gy < gh; gy++ {
		y0 := gy * height / gh
		y1 := (gy + 1) * height / gh
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for gx := 0; gx < gw; gx++ {
			x0 := gx * width / gw
			x1 := (gx + 1) * width / gw
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var sum uint64
			var n uint64
			for y := y0; y < y1; y++ {
				row := y * width
				for x := x0; x < x1; x++ {
					sum += uint64(gray[row+x])
					n++
				}
			}
			if n > 0 {
				cells[gy*gw+gx] = float64(sum) / float64(n)
			}
		}
	}
	var hash uint64
	bit := uint(0)
	for gy := 0; gy < gh; gy++ {
		for gx := 0; gx < gw-1; gx++ {
			if cells[gy*gw+gx] > cells[gy*gw+gx+1] {
				hash |= 1 << bit
			}
			bit++
		}
	}
	return fmt.Sprintf("%016x", hash)
}

// SceneDiff 计算两帧灰度的平均绝对差。阈值由调用方决定。
func SceneDiff(a, b []byte) float64 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	var sum float64
	for i := 0; i < n; i++ {
		d := int(a[i]) - int(b[i])
		if d < 0 {
			d = -d
		}
		sum += float64(d)
	}
	return round2(sum / float64(n))
}

// ScoreEvidence 生成保守的旁路评分。只有指纹库命中才返回 ad；其余最多
// 返回 suspect/unknown，避免把正片或普通短视频误判成广告。
func ScoreEvidence(frames int, durationMS int64, sceneChanges int, blackRatio, motion float64, db *DB, hashes []string) (int, string, []string) {
	return ScoreEvidenceExt(frames, durationMS, sceneChanges, blackRatio, motion, db, hashes, nil, nil)
}

// ScoreEvidenceExt 在视觉评分基础上叠加音频与容器结构证据。
// 音频/结构都只是加分项，最终是否 ad 仍由指纹命中决定。
func ScoreEvidenceExt(frames int, durationMS int64, sceneChanges int, blackRatio, motion float64, db *DB, hashes []string, audio *AudioInfo, structure *StructureInfo) (int, string, []string) {
	reasons := make([]string, 0, 6)
	if hit, hits := db.MatchFrames(hashes); hits > 0 {
		// 单帧命中可能是直播首帧漂移或相近广告；只有多帧同时命中才给 ad。
		if hits >= 2 || (len(hit.Hashes) == 0 && len(hashes) == 1) {
			reasons = append(reasons, "known-fingerprint:"+hit.Source)
			return 90, "ad", reasons
		}
		reasons = append(reasons, "single-frame-fingerprint:"+hit.Source)
		return 70, "suspect", reasons
	}
	score := 0
	if frames >= 2 {
		score += 5
	}
	if durationMS > 0 && durationMS <= 8000 {
		score += 10
		reasons = append(reasons, "short-media")
	}
	if sceneChanges >= 4 {
		score += 15
		reasons = append(reasons, "high-scene-change")
	} else if sceneChanges >= 2 {
		score += 8
		reasons = append(reasons, "scene-change")
	}
	if blackRatio >= 0.20 {
		score += 12
		reasons = append(reasons, "black-frames")
	}
	if motion >= 18 {
		score += 8
		reasons = append(reasons, "high-motion")
	}
	if structure != nil {
		if structure.HasVideo && !structure.HasAudio && structure.VideoTags > 0 {
			score += 6
			reasons = append(reasons, "structure:video-only")
		}
		if structure.Keyframes >= 3 && structure.KeyframeMS > 0 && structure.KeyframeMS < 500 {
			score += 4
			reasons = append(reasons, "structure:dense-keyframes")
		}
		if structure.Live {
			reasons = append(reasons, "structure:live")
		}
	}
	if add, ar := ScoreAudio(audio); add > 0 {
		score += add
		reasons = append(reasons, ar...)
	}
	if score > 100 {
		score = 100
	}
	switch {
	case score >= 40:
		return score, "suspect", reasons
	case score <= 10:
		return score, "clean", reasons
	default:
		return score, "unknown", reasons
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ReasonString 用于把 []string 拼成 DFI 的短原因串。
func ReasonString(reasons []string) string {
	return strings.Join(reasons, "; ")
}
