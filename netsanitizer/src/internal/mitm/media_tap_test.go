package mitm

import (
	"testing"
	"time"
)

func TestMediaTapPriority(t *testing.T) {
	cases := []struct {
		ct, url string
		want    int
	}{
		{"video/x-flv", "http://pull-flv-t96.douyincdn.com/thirdgame/stream-x.flv?sign=1", tapPriorityLive},
		{"video/mp4", "https://cdn.example.com/media/preroll/intro.mp4", tapPriorityAd},
		{"application/vnd.apple.mpegurl", "https://cdn.example.com/live/index.m3u8", tapPriorityManifest},
		{"video/mp4", "https://cdn.example.com/v/oceans.mp4", tapPriorityVideo},
		{"application/octet-stream", "https://cdn.example.com/v/oceans.ts", -1},
		{"image/png", "https://cdn.example.com/a.png", -1},
	}
	for _, c := range cases {
		got, _ := mediaTapPriority(c.ct, c.url)
		if got != c.want {
			t.Fatalf("priority(%s,%s)=%d want %d", c.ct, c.url, got, c.want)
		}
	}
}

func TestMediaTapCooldown(t *testing.T) {
	if mediaTapCooldown(tapPriorityAd) >= mediaTapCooldown(tapPriorityVideo) {
		t.Fatalf("ad priority must cool down faster")
	}
	if mediaTapCooldown(tapPriorityLive) != 45*time.Minute {
		t.Fatalf("live cooldown=%v", mediaTapCooldown(tapPriorityLive))
	}
}

func TestMediaTapStreamKey(t *testing.T) {
	base := "http://pull-flv-t1.douyincdn.com/thirdgame/a.flv"
	u := base + "?unique_id=stream-1_827&sign=abc&expire=1"
	k := mediaTapStreamKey(u)
	if k != base+"|unique_id=stream-1_827" {
		t.Fatalf("stream key=%q", k)
	}
	if got := mediaTapStreamKey(base + "?sign=abc"); got != base {
		t.Fatalf("volatile query must be dropped: %q", got)
	}
}
