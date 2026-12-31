package rules

import "testing"

func TestMP4HostOnlyMediaGate(t *testing.T) {
	s := New()
	s.AddLine(`||ad.example.com^$mp4`)
	s.Finalize()

	res := s.MatchRequest("ad.example.com", "https://ad.example.com/api/config", "", "", "GET")
	if res.Redirect != "" {
		t.Fatalf("JSON API must not be redirected to blank mp4: %+v", res)
	}

	res = s.MatchRequest("ad.example.com", "https://ad.example.com/video/tos/abc?mime_type=video_mp4", "", "", "GET")
	if res.Redirect != "blank-mp4" {
		t.Fatalf("extensionless video path should redirect: %+v", res)
	}

	res = s.MatchRequest("ad.example.com", "https://ad.example.com/shard.m4s", "video", "", "GET")
	if res.Redirect != "blank-mp4" {
		t.Fatalf("Sec-Fetch-Dest=video should redirect: %+v", res)
	}
}
