package media

import (
	"encoding/binary"
	"fmt"
	"math"
)

// AudioInfo 是音频轨的轻量特征：只统计音量包络，不做 ASR/音乐识别。
// 贴片广告最稳定的信号是“音量突变”和“片头突然变响”，这些用 16k 单声道
// PCM 就能算出来，CPU 占用远低于视频解码。
type AudioInfo struct {
	DurationMS   int64    `json:"duration_ms,omitempty"`
	SampleRate   int      `json:"sample_rate,omitempty"`
	Windows      int      `json:"windows,omitempty"`
	SilenceRatio float64  `json:"silence_ratio,omitempty"`
	MeanDB       float64  `json:"mean_db,omitempty"`
	StartDB      float64  `json:"start_db,omitempty"`
	TailDB       float64  `json:"tail_db,omitempty"`
	StdDB        float64  `json:"std_db,omitempty"`
	Jumps        int      `json:"jumps,omitempty"`
	Print        string   `json:"print,omitempty"`
	Tags         []string `json:"tags,omitempty"`
}

// AnalyzePCM16Mono 统计 s16le 单声道 PCM 的音量包络。
func AnalyzePCM16Mono(pcm []byte, sampleRate int) AudioInfo {
	if sampleRate <= 0 {
		sampleRate = 8000
	}
	n := len(pcm) / 2
	if n <= 0 {
		return AudioInfo{}
	}
	win := sampleRate / 50 // 20ms
	if win < 16 {
		win = 16
	}
	windows := n / win
	if windows <= 0 {
		return AudioInfo{}
	}
	db := make([]float64, 0, windows)
	silence := 0
	sumDB, sumDB2 := 0.0, 0.0
	for w := 0; w < windows; w++ {
		var sum float64
		base := w * win * 2
		for i := 0; i < win; i++ {
			v := float64(int16(binary.LittleEndian.Uint16(pcm[base+i*2:])))
			sum += v * v
		}
		rms := math.Sqrt(sum / float64(win))
		level := 20 * math.Log10((rms+1)/32768.0)
		if level < -45 {
			level = -45
			silence++
		}
		db = append(db, level)
		sumDB += level
		sumDB2 += level * level
	}
	mean := sumDB / float64(len(db))
	variance := sumDB2/float64(len(db)) - mean*mean
	if variance < 0 {
		variance = 0
	}
	a := AudioInfo{
		DurationMS:   int64(float64(n) / float64(sampleRate) * 1000),
		SampleRate:   sampleRate,
		Windows:      len(db),
		SilenceRatio: round2(float64(silence) / float64(len(db))),
		MeanDB:       round2(mean),
		StdDB:        round2(math.Sqrt(variance)),
		Print:        audioHash(db),
	}
	// 片头 0.5 秒 vs 0.6~3 秒：贴片广告常在接入瞬间音量抬升。
	startN := int(0.5 / 0.02)
	if startN > len(db) {
		startN = len(db)
	}
	a.StartDB = avgDB(db[:startN])
	tailN := int(3.0 / 0.02)
	if tailN > len(db) {
		tailN = len(db)
	}
	mid := len(db) / 2
	if tailN <= mid {
		tailN = len(db)
	}
	a.TailDB = avgDB(db[mid:tailN])
	// 音量跳变：相邻窗口差 ≥12dB 且不在片头。
	for i := 30; i < len(db); i++ {
		if math.Abs(db[i]-db[i-1]) >= 12 {
			a.Jumps++
		}
	}
	if a.SilenceRatio >= 0.5 {
		a.Tags = append(a.Tags, "silence-heavy")
	}
	if a.StartDB-a.TailDB >= 8 {
		a.Tags = append(a.Tags, "loud-start")
	}
	if a.Jumps >= 3 {
		a.Tags = append(a.Tags, "level-jumps")
	}
	return a
}

func avgDB(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var s float64
	for _, x := range v {
		s += x
	}
	return round2(s / float64(len(v)))
}

// audioHash 把音量包络压成 64 位“音频 dHash”，与视频 dHash 同格式，
// 但由 AudioPrint 单独存放，避免和画面指纹互相污染。
func audioHash(db []float64) string {
	const buckets = 65
	cells := make([]float64, buckets)
	for i := 0; i < len(db); i++ {
		b := i * buckets / len(db)
		if b >= buckets {
			b = buckets - 1
		}
		cells[b] += db[i]
	}
	// 每桶取均值，避免长度不同的流不可比。
	counts := make([]int, buckets)
	for i := 0; i < len(db); i++ {
		b := i * buckets / len(db)
		if b >= buckets {
			b = buckets - 1
		}
		counts[b]++
	}
	for i := range cells {
		if counts[i] > 0 {
			cells[i] /= float64(counts[i])
		}
	}
	var hash uint64
	bit := uint(0)
	for i := 0; i < buckets-1 && bit < 64; i++ {
		if cells[i] > cells[i+1] {
			hash |= 1 << bit
		}
		bit++
	}
	return fmt.Sprintf("%016x", hash)
}

// ScoreAudio 只给保守加分（上限 25），不允许音频单独把结论抬到 ad。
func ScoreAudio(a *AudioInfo) (int, []string) {
	if a == nil {
		return 0, nil
	}
	score := 0
	var reasons []string
	// 注意：不按“采样时长”判断短媒体——8 秒采样窗口本身就会小于 8 秒，
	// 短媒体信号应由容器时长（Structure/DurationMS）给出，否则每条都会误加分。
	if a.StartDB-a.TailDB >= 8 {
		score += 8
		reasons = append(reasons, "audio:loud-start")
	}
	if a.SilenceRatio >= 0.5 {
		score += 6
		reasons = append(reasons, "audio:silence")
	}
	if a.Jumps >= 3 {
		score += 8
		reasons = append(reasons, "audio:level-jumps")
	}
	if a.StdDB >= 8 {
		score += 5
		reasons = append(reasons, "audio:dynamic")
	}
	if score > 25 {
		score = 25
	}
	return score, reasons
}
