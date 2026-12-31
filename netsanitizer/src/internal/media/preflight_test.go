package media

import "testing"

func TestPreflightHLSAdTags(t *testing.T) {
	body := []byte("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:6\n" +
		"#EXT-X-CUE-OUT:30\n#EXTINF:6.0,\n/video/tos/seg-ad-1.ts\n" +
		"#EXTINF:6.0,\n/video/tos/seg-ad-2.ts\n#EXT-X-CUE-IN\n" +
		"#EXTINF:6.0,\n/video/tos/seg-normal.ts\n")
	e := InspectManifest("https://v95-reading-video.qznovelvod.com/promotion/ad.m3u8", "application/vnd.apple.mpegurl", body)
	if e.Verdict != "ad" {
		t.Fatalf("verdict=%s score=%d reasons=%v", e.Verdict, e.Score, e.Reasons)
	}
	if e.AdSegments < 2 || e.Segments != 3 {
		t.Fatalf("segments=%d ad=%d", e.Segments, e.AdSegments)
	}
	if e.Confidence < 85 {
		t.Fatalf("confidence=%d", e.Confidence)
	}
}

func TestPreflightHLSNormal(t *testing.T) {
	body := []byte("#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:6.0,\n/video/tos/seg-1.ts\n" +
		"#EXTINF:6.0,\n/video/tos/seg-2.ts\n")
	e := InspectManifest("https://v95-reading-video.qznovelvod.com/video/tos/index.m3u8", "application/vnd.apple.mpegurl", body)
	if e.Verdict != "pass" || e.Score != 0 {
		t.Fatalf("verdict=%s score=%d reasons=%v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestPreflightDASHEvent(t *testing.T) {
	body := []byte(`<?xml version="1.0"?><MPD><Period id="ad-period">` +
		`<EventStream schemeIdUri="urn:scte:scte35:2013:xml"><Event/></EventStream>` +
		`</Period></MPD>`)
	e := InspectManifest("https://cdn.example/app/manifest.mpd", "application/dash+xml", body)
	if e.Verdict != "ad" {
		t.Fatalf("verdict=%s score=%d reasons=%v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestPreflightMP4Marker(t *testing.T) {
	// ftyp + moov（moov 内含广告标记，不依赖真实可播放样本）
	body := []byte{0, 0, 0, 16, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm', 0, 0, 0, 0}
	moovBody := []byte("....advertisement....")
	size := 8 + len(moovBody)
	box := make([]byte, size)
	box[3] = byte(size)
	copy(box[4:8], "moov")
	copy(box[8:], moovBody)
	body = append(body, box...)
	e := InspectMediaHeader("https://cdn.example/ad.mp4", "video/mp4", body)
	if e.Verdict != "suspect" || e.Score < 40 {
		t.Fatalf("verdict=%s score=%d reasons=%v", e.Verdict, e.Score, e.Reasons)
	}
}
