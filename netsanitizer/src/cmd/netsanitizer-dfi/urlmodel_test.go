package main

import (
	"testing"

	"github.com/netsanitizer/netsanitizer/internal/dfi"
)

func TestAdURLSignalRejectsPlayerAPI(t *testing.T) {
	cases := []dfi.ContextEntry{
		{Host: "api.bilibili.com", Path: "/x/player/wbi/playurl", Query: "ad_extra=1", ContentType: "application/json"},
		{Host: "api.bilibili.com", Path: "/x/click-interface/web/heartbeat", Query: "click_id=1", ContentType: "application/json"},
		{Host: "api.bilibili.com", Path: "/x/web-interface/nav", ContentType: "application/json"},
		{Host: "api.bilibili.com", Path: "/x/v2/dm/wbi/web/seg.so", ContentType: "application/octet-stream"},
	}
	for _, e := range cases {
		if adURLSignal(e) {
			t.Fatalf("critical endpoint should not be ad candidate: %s%s", e.Host, e.Path)
		}
	}
}

func TestAdURLSignalAcceptsTracker(t *testing.T) {
	cases := []dfi.ContextEntry{
		{Host: "impression.biligame.com", Path: "/api/impression/bilibili_pc", Query: "campaign_id=1"},
		{Host: "cm.bilibili.com", Path: "/conv/api/conversion/ad/cb/v1", Query: "track_id=1"},
		{Host: "example.com", Path: "/ads/banner.json", Query: "ad_id=9"},
	}
	for _, e := range cases {
		if !adURLSignal(e) {
			t.Fatalf("tracker should be ad candidate: %s%s", e.Host, e.Path)
		}
	}
}
