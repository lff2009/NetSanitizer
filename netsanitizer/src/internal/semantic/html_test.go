package semantic

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	e := New([]string{"example.com"})
	sc, err := NewScorer(ScoreEnforce, 0.85, "", "", LevelStandard)
	if err != nil {
		t.Fatalf("scorer: %v", err)
	}
	e.SetScorer(sc)
	return e
}

func TestRewriteHTMLNextData(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<!doctype html><html><head></head><body><div id="app"></div>` +
		`<script id="__NEXT_DATA__" type="application/json">{"props":{"list":[{"id":1,"title":"正常"},{"id":2,"is_ad":true,"title":"广告"},{"id":3,"title":"正常2"}]}}</script>` +
		`</body></html>`)
	res := e.RewriteHTML("www.example.com", page)
	if !res.Changed || res.Dropped == 0 {
		t.Fatalf("expected change, got changed=%v dropped=%d scanned=%d", res.Changed, res.Dropped, res.Scanned)
	}
	if bytes.Contains(res.Body, []byte(`"is_ad":true`)) {
		t.Fatalf("ad item still present: %s", snippet(res.Body))
	}
	if !bytes.Contains(res.Body, []byte(`"id":1`)) || !bytes.Contains(res.Body, []byte(`"id":3`)) {
		t.Fatalf("normal items lost: %s", snippet(res.Body))
	}
	// 页面其它结构必须原样保留。
	if !bytes.Contains(res.Body, []byte(`<div id="app"></div>`)) || !bytes.Contains(res.Body, []byte(`__NEXT_DATA__`)) {
		t.Fatalf("page skeleton broken: %s", snippet(res.Body))
	}
}

func TestRewriteHTMLInitialState(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<html><body><script>window.__INITIAL_STATE__={"feed":{"items":[{"id":1},{"id":2,"ad_info":{"id":9}}]}};(function(){var a=1})()</script></body></html>`)
	res := e.RewriteHTML("m.example.com", page)
	if !res.Changed {
		t.Fatalf("expected change, got %+v", res)
	}
	if bytes.Contains(res.Body, []byte(`ad_info`)) {
		t.Fatalf("ad_info still present: %s", snippet(res.Body))
	}
	// 赋值语句后面的普通脚本不能被吃掉。
	if !bytes.Contains(res.Body, []byte(`(function(){var a=1})()`)) {
		t.Fatalf("trailing script lost: %s", snippet(res.Body))
	}
}

func TestRewriteHTMLSvelteKitAssign(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<html><body><script>__sveltekit_1a2b={"items":[{"id":1,"is_ad":true,"title":"广告"},{"id":2,"title":"正常"}]}</script></body></html>`)
	res := e.RewriteHTML("www.example.com", page)
	if !res.Changed || bytes.Contains(res.Body, []byte(`"is_ad":true`)) {
		t.Fatalf("sveltekit data not pruned: %s", snippet(res.Body))
	}
	if !bytes.Contains(res.Body, []byte(`"id":2`)) {
		t.Fatalf("normal item lost: %s", snippet(res.Body))
	}
}

func TestRewriteHTMLAtob(t *testing.T) {
	e := newTestEngine(t)
	raw := []byte(`{"items":[{"id":1,"is_ad":true},{"id":2,"title":"正常"}]}`)
	enc := base64.StdEncoding.EncodeToString(raw)
	page := []byte(`<html><body><script>var x=atob("` + enc + `")</script></body></html>`)
	res := e.RewriteHTML("www.example.com", page)
	if !res.Changed {
		t.Fatalf("atob data not changed: %s", snippet(res.Body))
	}
	start := bytes.Index(res.Body, []byte(`atob("`))
	if start < 0 {
		t.Fatalf("atob call lost: %s", snippet(res.Body))
	}
	rel := bytes.Index(res.Body[start:], []byte(`")`))
	if rel < 0 {
		t.Fatalf("atob call broken: %s", snippet(res.Body))
	}
	dec, err := base64.StdEncoding.DecodeString(string(res.Body[start+6 : start+rel]))
	if err != nil {
		t.Fatalf("base64 broken: %v", err)
	}
	if bytes.Contains(dec, []byte(`"is_ad":true`)) || !bytes.Contains(dec, []byte(`"id":2`)) {
		t.Fatalf("decoded payload wrong: %s", dec)
	}
}

func TestRewriteHTMLRemixStream(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<html><body><script>window.__remixContext.streamController.enqueue("data: {\"items\":[{\"id\":1,\"is_ad\":true},{\"id\":2}]}\n\n")</script></body></html>`)
	res := e.RewriteHTML("www.example.com", page)
	if !res.Changed || bytes.Contains(res.Body, []byte(`is_ad`)) {
		t.Fatalf("remix stream not pruned: %s", snippet(res.Body))
	}
	if !bytes.Contains(res.Body, []byte(`data: `)) || !bytes.Contains(res.Body, []byte(`id\":2`)) {
		t.Fatalf("remix prefix/item lost: %s", snippet(res.Body))
	}
}

func TestRewriteHTMLIgnoresPlainScript(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<html><body><script>var cfg = {"is_ad":true,"msg":"这不是数据块"}</script></body></html>`)
	res := e.RewriteHTML("www.example.com", page)
	if res.Changed {
		t.Fatalf("plain script must not be touched: %s", snippet(res.Body))
	}
}

func TestRewriteHTMLSkipsUnlistedHost(t *testing.T) {
	e := newTestEngine(t)
	page := []byte(`<script id="__NEXT_DATA__" type="application/json">{"is_ad":true}</script>`)
	if res := e.RewriteHTML("other.com", page); res.Changed {
		t.Fatalf("host not in whitelist must be skipped")
	}
}

func TestPlaceholderActionKeepsIndex(t *testing.T) {
	e := newTestEngine(t)
	e.SetPruneAction(ActionPlaceholder)
	body := []byte(`{"items":[{"id":1},{"id":2,"is_ad":true},{"id":3}]}`)
	res := e.Rewrite("www.example.com", body)
	if !res.Changed {
		t.Fatalf("expected change")
	}
	if got := bytes.Count(res.Body, []byte(`{}`)); got != 1 {
		t.Fatalf("expected one placeholder, got %d: %s", got, res.Body)
	}
	if !bytes.Contains(res.Body, []byte(`"id":3`)) {
		t.Fatalf("later item lost: %s", res.Body)
	}
}

func TestCollapseEmptyAdContainer(t *testing.T) {
	e := newTestEngine(t)
	body := []byte(`{"data":{"banner":{"ad_info":{"id":1}},"list":[{"id":1}]}}`)
	res := e.Rewrite("www.example.com", body)
	if !res.Changed {
		t.Fatalf("expected change")
	}
	if bytes.Contains(res.Body, []byte(`"banner"`)) {
		t.Fatalf("empty banner container should be collapsed: %s", res.Body)
	}
	if !bytes.Contains(res.Body, []byte(`"list"`)) {
		t.Fatalf("normal list lost: %s", res.Body)
	}
}

func TestCollapseOffKeepsEmptyContainer(t *testing.T) {
	e := newTestEngine(t)
	e.SetCollapse(false)
	body := []byte(`{"data":{"banner":{"ad_info":{"id":1}}}}`)
	res := e.Rewrite("www.example.com", body)
	if !res.Changed {
		t.Fatalf("expected change")
	}
	if !bytes.Contains(res.Body, []byte(`"banner"`)) {
		t.Fatalf("collapse off should keep banner: %s", res.Body)
	}
}

func TestScanJSONValueHandlesStrings(t *testing.T) {
	page := []byte(`window.__DATA__ = {"a":"}{[]\"","b":{"c":1}}; var x = 2;`)
	start := bytes.Index(page, []byte(`{`))
	end := scanJSONValue(page, start)
	if end < 0 {
		t.Fatalf("scan failed")
	}
	got := string(page[start:end])
	if !strings.HasSuffix(got, `"b":{"c":1}}`) {
		t.Fatalf("wrong boundary: %s", got)
	}
}

func snippet(b []byte) string {
	s := string(b)
	if len(s) > 300 {
		return s[:300]
	}
	return s
}
