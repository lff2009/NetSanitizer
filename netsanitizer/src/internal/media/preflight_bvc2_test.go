package media

import (
	"encoding/binary"
	"testing"
)

func box(typ string, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(b[:4], uint32(len(b)))
	copy(b[4:8], typ)
	copy(b[8:], payload)
	return b
}

func TestPreflightBVC2Metadata(t *testing.T) {
	// 构造最小 moov：mvhd(40s) + trak/mdia/minf/stbl/stsd(bvc2)。
	mvhd := make([]byte, 20)
	// version 0 + timescale 1000 + duration 40000
	binary.BigEndian.PutUint32(mvhd[12:16], 1000)
	binary.BigEndian.PutUint32(mvhd[16:20], 40000)

	sample := make([]byte, 28)
	// visual sample entry: width/height 在 payload[24:28]
	binary.BigEndian.PutUint16(sample[24:26], 1280)
	binary.BigEndian.PutUint16(sample[26:28], 720)
	btrt := make([]byte, 12)
	binary.BigEndian.PutUint32(btrt[8:12], 500000) // 500 kbps
	sample = append(sample, box("btrt", btrt)...)

	entry := box("bvc2", sample)
	stsdPayload := make([]byte, 8)
	binary.BigEndian.PutUint32(stsdPayload[4:8], 1)
	stsdPayload = append(stsdPayload, entry...)
	stsd := box("stsd", stsdPayload)
	stbl := box("stbl", stsd)
	minf := box("minf", stbl)
	mdia := box("mdia", minf)
	trak := box("trak", mdia)
	moov := box("moov", append(append(box("mvhd", mvhd), trak...), []byte{}...))
	ftyp := box("ftyp", []byte("isom\x00\x00\x00\x00"))

	e := InspectMediaHeader("https://v5-ex-reading-video-a.qznovelvod.com/a.mp4", "video/mp4", append(ftyp, moov...))
	if e.Codec != "bvc2" {
		t.Fatalf("codec=%q reasons=%v", e.Codec, e.Reasons)
	}
	if !e.MetadataOnly || e.Kind != "bvc2-metadata" {
		t.Fatalf("metadata_only=%v kind=%q", e.MetadataOnly, e.Kind)
	}
	if e.DurationMS != 40000 || e.Width != 1280 || e.Height != 720 {
		t.Fatalf("duration=%d %dx%d", e.DurationMS, e.Width, e.Height)
	}
	if e.Bitrate != 500 || e.Tracks != 1 {
		t.Fatalf("bitrate=%d tracks=%d", e.Bitrate, e.Tracks)
	}
	if e.Verdict != "pass" {
		t.Fatalf("metadata-only bvc2 should pass: verdict=%s score=%d", e.Verdict, e.Score)
	}
}

func TestPreflightEncryptedByteVC1(t *testing.T) {
	mvhd := make([]byte, 20)
	binary.BigEndian.PutUint32(mvhd[12:16], 1000)
	binary.BigEndian.PutUint32(mvhd[16:20], 30000)

	sample := make([]byte, 28)
	binary.BigEndian.PutUint16(sample[24:26], 720)
	binary.BigEndian.PutUint16(sample[26:28], 1280)
	sinf := box("sinf", append(box("frma", []byte("hvc1")), box("schm", []byte("\x00\x00\x00\x00cenc\x00\x01\x00\x00"))...))
	sample = append(sample, sinf...)
	sample = append(sample, []byte("ByteVC1-v1.9.4.4-ot")...)

	stsdPayload := make([]byte, 8)
	binary.BigEndian.PutUint32(stsdPayload[4:8], 1)
	stsdPayload = append(stsdPayload, box("encv", sample)...)
	trak := box("trak", box("mdia", box("minf", box("stbl", box("stsd", stsdPayload)))))
	moov := box("moov", append(box("mvhd", mvhd), trak...))
	ftyp := box("ftyp", []byte("isom\x00\x00\x00\x00"))

	e := InspectMediaHeader("https://v5-ex-reading-video-a.qznovelvod.com/a.mp4", "video/mp4", append(ftyp, moov...))
	if e.Codec != "bvc2" || !e.Encrypted || !e.MetadataOnly {
		t.Fatalf("codec=%q encrypted=%v metadata=%v reasons=%v", e.Codec, e.Encrypted, e.MetadataOnly, e.Reasons)
	}
	if e.OriginalFormat != "hvc1" || e.Scheme != "cenc" {
		t.Fatalf("original=%q scheme=%q", e.OriginalFormat, e.Scheme)
	}
	if e.DurationMS != 30000 || e.Width != 720 || e.Height != 1280 {
		t.Fatalf("duration=%d %dx%d", e.DurationMS, e.Width, e.Height)
	}
}

// bvc2Sample 构造一个只含 moov 元数据的_profile BVC2 MP4 前缀。
func bvc2Sample(durationMS int) []byte {
	mvhd := make([]byte, 20)
	binary.BigEndian.PutUint32(mvhd[12:16], 1000)
	binary.BigEndian.PutUint32(mvhd[16:20], uint32(durationMS))
	sample := make([]byte, 28)
	binary.BigEndian.PutUint16(sample[24:26], 720)
	binary.BigEndian.PutUint16(sample[26:28], 1280)
	stsdPayload := make([]byte, 8)
	binary.BigEndian.PutUint32(stsdPayload[4:8], 1)
	stsdPayload = append(stsdPayload, box("bvc2", sample)...)
	trak := box("trak", box("mdia", box("minf", box("stbl", box("stsd", stsdPayload)))))
	moov := box("moov", append(box("mvhd", mvhd), trak...))
	return append(box("ftyp", []byte("isom\x00\x00\x00\x00")), moov...)
}

func TestPreflightBVC2AdEndpoint(t *testing.T) {
	// 广告端点 + 15 秒：加密素材没有画面指纹，必须靠元数据进入 suspect。
	e := InspectMediaHeader("https://v5-reading-ad.qznovelvod.com/a.mp4", "video/mp4", bvc2Sample(15000))
	if !e.MetadataOnly || e.Verdict != "suspect" {
		t.Fatalf("metadata=%v verdict=%s score=%d reasons=%v", e.MetadataOnly, e.Verdict, e.Score, e.Reasons)
	}
	if e.Score < 60 || e.Score > 79 {
		t.Fatalf("score=%d want 60..79", e.Score)
	}
}

func TestPreflightBVC2NormalShortClip(t *testing.T) {
	// 正片端点的 15 秒短片段只算弱线索，不能因为“短”直接 suspect。
	e := InspectMediaHeader("https://v5-reading-video.qznovelvod.com/a.mp4", "video/mp4", bvc2Sample(15000))
	if e.Verdict != "pass" {
		t.Fatalf("normal clip should stay pass: verdict=%s score=%d reasons=%v", e.Verdict, e.Score, e.Reasons)
	}
}
