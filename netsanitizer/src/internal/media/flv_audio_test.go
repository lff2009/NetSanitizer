package media

import (
	"encoding/binary"
	"math"
	"testing"
)

func flvHeader(videoOnly bool) []byte {
	h := []byte{'F', 'L', 'V', 1, 0x01, 0, 0, 0, 9}
	if !videoOnly {
		h[4] = 0x05
	}
	return append(h, 0, 0, 0, 0) // PreviousTagSize0
}

func flvTag(typ byte, ts int64, payload []byte) []byte {
	b := make([]byte, 11+len(payload)+4)
	b[0] = typ
	b[1] = byte(len(payload) >> 16)
	b[2] = byte(len(payload) >> 8)
	b[3] = byte(len(payload))
	b[4] = byte(ts >> 16)
	b[5] = byte(ts >> 8)
	b[6] = byte(ts)
	b[7] = byte(ts >> 24)
	copy(b[11:], payload)
	return b
}

func TestFLVExplicitAdMarkerBecomesManifestEvidence(t *testing.T) {
	body := flvHeader(true)
	// onMetaData 里带 advertisement 字段：服务端自述的广告插播。
	payload := append([]byte("onMetaData"), []byte("\x02advertisement\x00\x00\x00\x00")...)
	body = append(body, flvTag(18, 0, payload)...)
	e, ok, st := InspectFLVStructure("http://pull-flv-x.douyincdn.com/stage/a.flv", "video/x-flv", body)
	if !ok || st == nil {
		t.Fatal("flv should parse")
	}
	if e.Kind != "flv-ad-manifest" || e.Verdict != "ad" || e.Confidence < 85 {
		t.Fatalf("ad marker evidence = kind %s verdict %s conf %d", e.Kind, e.Verdict, e.Confidence)
	}
	if e.Score < 85 {
		t.Fatalf("score=%d want >=85", e.Score)
	}
}

func TestInspectFLVStructure(t *testing.T) {
	body := flvHeader(true)
	// 三个关键帧，间隔 3000ms。
	for i, ts := range []int64{0, 3000, 6000} {
		_ = i
		body = append(body, flvTag(9, ts, []byte{0x17, 1, 0, 0, 0})...)
	}
	e, ok, st := InspectFLVStructure("http://pull-flv-x.douyincdn.com/thirdgame/a.flv", "video/x-flv", body)
	if !ok {
		t.Fatal("flv header should parse")
	}
	if st.VideoTags != 3 || st.Keyframes != 3 {
		t.Fatalf("video=%d keyframes=%d", st.VideoTags, st.Keyframes)
	}
	if st.KeyframeMS != 3000 {
		t.Fatalf("keyframe interval=%d", st.KeyframeMS)
	}
	if !st.Live {
		t.Fatal("pull-flv thirdgame should be live")
	}
	if e.Kind != "flv-structure" {
		t.Fatalf("kind=%s", e.Kind)
	}
}

func TestInspectFLVEncryptedMarker(t *testing.T) {
	body := flvHeader(true)
	body = append(body, flvTag(18, 0, []byte("\x00\x02onMetaDataByteVC1"))...)
	e, ok, st := InspectFLVStructure("http://x.example.com/v.flv", "video/x-flv", body)
	if !ok || !st.Encrypted {
		t.Fatalf("encrypted=%v ok=%v", st.Encrypted, ok)
	}
	if e.Verdict != "unknown" || e.Score > 79 {
		t.Fatalf("verdict=%s score=%d", e.Verdict, e.Score)
	}
}

func TestAnalyzePCM16MonoLoudStart(t *testing.T) {
	const rate = 8000
	pcm := make([]byte, 0, rate*2*2)
	// 0~0.5s 静音，0.5~1.2s 响，1.2~2s 静音。
	for i := 0; i < rate*2; i++ {
		ms := float64(i) / rate
		var v int16
		if ms >= 0.5 && ms < 1.2 {
			v = int16(8000 * math.Sin(2*math.Pi*440*ms))
		}
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, uint16(v))
		pcm = append(pcm, b...)
	}
	a := AnalyzePCM16Mono(pcm, rate)
	if a.Windows == 0 || a.SilenceRatio <= 0.4 {
		t.Fatalf("windows=%d silence=%v", a.Windows, a.SilenceRatio)
	}
	if len(a.Print) != 16 {
		t.Fatalf("print=%q", a.Print)
	}
	score, reasons := ScoreAudio(&a)
	if score > 25 {
		t.Fatalf("audio score too high: %d", score)
	}
	_ = reasons
}

func TestAnalyzePCM16MonoEmpty(t *testing.T) {
	if a := AnalyzePCM16Mono(nil, 8000); a.Windows != 0 {
		t.Fatalf("empty pcm should have no windows: %+v", a)
	}
}
