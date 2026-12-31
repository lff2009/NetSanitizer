package media

import (
	"strings"
	"testing"
)

func inspect(t *testing.T, body string) Evidence {
	t.Helper()
	return InspectManifest("https://cdn.example.com/live/index.m3u8", "application/vnd.apple.mpegurl", []byte(body))
}

func TestHLSMasterPlaylistPass(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-STREAM-INF:BANDWEST=800000,RESOLUTION=640x360
low/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=2400000,RESOLUTION=1280x720
high/index.m3u8`
	e := inspect(t, body)
	if e.Verdict != "pass" {
		t.Fatalf("master playlist verdict = %s score %d reasons %v", e.Verdict, e.Score, e.Reasons)
	}
	if !strings.Contains(strings.Join(e.Reasons, ";"), "master-playlist") {
		t.Fatalf("master playlist should be labeled, got %v", e.Reasons)
	}
}

func TestHLSNormalPlaylistPass(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:6
#EXTINF:6.0,
https://cdn.example.com/main/seg1.ts
#EXTINF:6.0,
https://cdn.example.com/main/seg2.ts
#EXTINF:6.0,
https://cdn.example.com/main/seg3.ts`
	e := inspect(t, body)
	if e.Verdict != "pass" || e.Score != 0 {
		t.Fatalf("normal playlist verdict = %s score %d reasons %v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestHLSShortSegmentsWithoutAdContextPass(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXTINF:1.2,
seg1.ts
#EXTINF:1.2,
seg2.ts
#EXTINF:1.2,
seg3.ts
#EXTINF:1.2,
seg4.ts`
	e := inspect(t, body)
	if e.Verdict != "pass" {
		t.Fatalf("short segments without ad ctx should pass, got %s score %d %v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestHLSCueOutBlock(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:2
#EXT-X-CUE-OUT:30
#EXTINF:1.0,
https://cdn.example.com/ad/seg1.ts
#EXTINF:1.0,
https://cdn.example.com/ad/seg2.ts
#EXT-X-CUE-IN
#EXTINF:6.0,
https://cdn.example.com/main/seg3.ts`
	e := inspect(t, body)
	if e.Verdict != "ad" || e.Action != "block" {
		t.Fatalf("cue-out verdict = %s/%s score %d %v", e.Verdict, e.Action, e.Score, e.Reasons)
	}
	if e.AdSegments < 2 || e.Segments != 3 {
		t.Fatalf("ad segments %d total %d", e.AdSegments, e.Segments)
	}
}

func TestHLSScte35SuspectOrAd(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-OATCLS-SCTE35:/DA0AAAAAAAAAAAAA
#EXT-X-CUE-OUT:20
#EXTINF:1.5,
seg1.ts
#EXTINF:1.5,
seg2.ts`
	e := inspect(t, body)
	if e.Verdict == "pass" {
		t.Fatalf("scte35 marker should at least be suspect, got pass score %d", e.Score)
	}
	if !strings.Contains(strings.Join(e.Tags, ","), "SCTE35") {
		t.Fatalf("scte35 tag missing: %v", e.Tags)
	}
}

func TestHLSDaterangeAd(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-DATERANGE:ID="ad-1",CLASS="AD",DURATION=15
#EXTINF:1.5,
ad1.ts
#EXTINF:1.5,
ad2.ts
#EXTINF:6.0,
main1.ts`
	e := inspect(t, body)
	if e.Verdict != "ad" {
		t.Fatalf("daterange ad verdict = %s score %d %v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestHLSAdPathOnlySingleSegmentSuspect(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXTINF:10.0,
https://cdn.example.com/ads/promo10.mp4`
	e := inspect(t, body)
	if e.Verdict != "suspect" {
		t.Fatalf("single ad-path segment should be suspect, got %s score %d %v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestHLSAdPathManySegmentsAd(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXTINF:10.0,
https://cdn.example.com/ads/a.mp4
#EXTINF:10.0,
https://cdn.example.com/ads/b.mp4
#EXTINF:10.0,
https://cdn.example.com/ads/c.mp4`
	e := inspect(t, body)
	if e.Verdict != "ad" {
		t.Fatalf("three ad-path segments should be ad, got %s score %d %v", e.Verdict, e.Score, e.Reasons)
	}
}

func TestHLSPlacementOpportunitySuspect(t *testing.T) {
	body := `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-PLACEMENT-OPPORTUNITY
#EXTINF:6.0,
seg1.ts`
	e := inspect(t, body)
	if e.Verdict != "pass" && e.Verdict != "suspect" {
		t.Fatalf("placement opportunity verdict = %s score %d", e.Verdict, e.Score)
	}
	if e.Score == 0 {
		t.Fatalf("placement opportunity should add score")
	}
}
