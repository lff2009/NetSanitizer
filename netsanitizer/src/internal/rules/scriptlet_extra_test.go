package rules

import (
	"strings"
	"testing"
)

func TestScriptletExtraBodies(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"json-prune", "json-prune, ads adsUrl", "JSON.parse"},
		{"json-prune-star", "json-prune, *, ad_to_link", "STAR=true"},
		{"json-prune-fetch", "json-prune-fetch-response, tracking, , propsToMatch, /api/graphql", "window.fetch"},
		{"json-prune-xhr", "json-prune-xhr-response, tracking, feeds, propsToMatch, n-api/recommend/feeds", "XMLHttpRequest"},
		{"aost", "abort-on-stack-trace, document.createElement, adsBlocked", "Error().stack"},
		{"google-ima", "google-ima", "google.ima"},
		{"m3u", `m3u-prune, /https:\/\/prism-ads-cdn\.a2d\.tv\//, .m3u8`, "m3u8"},
		{"xml", `xml-prune, xpath(//*[name()="Period"][.//*[name()="BaseURL" and contains(text()\,"/ad/")]]), , .mpd`, "DOMParser"},
		{"set", "set, Object.prototype.adPlayerId, ''", "Object.defineProperty"},
		{"spoof-css", "spoof-css, .ad.a-bg, display, block", "style"},
		{"href", `href-sanitizer, a[href^="https://cc.cnet.com/v1/otc/"], ?url`, "URLSearchParams"},
		{"innerhtml", "prevent-innerHTML, script, popundersPerIP", "innerHTML"},
		{"nobab", "nobab", "BlockAdBlock"},
		{"nofab", "nofab", "FuckAdBlock"},
		{"refresh", "prevent-refresh", "reload"},
		{"close", "close-window, /watch/hd-movie", "window.close"},
		{"click", "trusted-click-element, span.hb-close-btn", "querySelector"},
		{"canvas", "prevent-canvas, 2d", "getContext"},
	}
	for _, c := range cases {
		js, ok := scriptletBody(c.raw)
		if !ok || js == "" {
			t.Fatalf("%s: scriptletBody returned empty", c.name)
		}
		if !strings.Contains(js, c.want) {
			t.Fatalf("%s: body missing %q: %s", c.name, c.want, js)
		}
	}
}

func TestScriptletExtraUnknownStillUnsupported(t *testing.T) {
	if js, ok := scriptletBody("evaldata-prune, evilad05"); ok || js != "" {
		t.Fatalf("evaldata-prune should stay unsupported, got %q", js)
	}
}
