package semantic

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBilibiliCardMarkers(t *testing.T) {
	e, err := NewConfigured([]string{"www.bilibili.com"}, ScoreEnforce, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"data":[
		{"id":1,"card_type":"cm_v2","card_goto":"cm_video","title":"ad"},
		{"id":2,"card_type":"small_cover_v2","card_goto":"av","title":"normal"},
		{"id":3,"cm_mark":1,"title":"feed ad"},
		{"id":4,"cm_mark":0,"title":"normal"}
	]}`)
	out, dropped, changed := e.RewriteJSON("www.bilibili.com", body)
	if !changed || dropped != 2 {
		t.Fatalf("dropped=%d changed=%v body=%s", dropped, changed, out)
	}
	var doc struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Data) != 2 || doc.Data[0]["id"].(float64) != 2 || doc.Data[1]["id"].(float64) != 4 {
		t.Fatalf("kept=%v", doc.Data)
	}
}

func TestSetRuleOnlyChangesExistingField(t *testing.T) {
	e, err := NewConfigured([]string{"fqnovel.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	rules, err := ParseRules([]byte(`[{"site":"fqnovel.com","set":{"disable_insert_ad":true}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.LoadCustom(rules); err != nil {
		t.Fatal(err)
	}
	out, n, ok := e.ApplySets("fqnovel.com", []byte(`{"data":{"disable_insert_ad":false,"title":"x"}}`))
	if !ok || n != 1 || !strings.Contains(string(out), `"disable_insert_ad":true`) {
		t.Fatalf("n=%d ok=%v out=%s", n, ok, out)
	}
	// 字段不存在时不注入新键
	out2, n2, ok2 := e.ApplySets("fqnovel.com", []byte(`{"data":{"title":"x"}}`))
	if ok2 || n2 != 0 || string(out2) != `{"data":{"title":"x"}}` {
		t.Fatalf("n=%d ok=%v out=%s", n2, ok2, out2)
	}
}

func TestRewriteHTMLBiliCardMarkers(t *testing.T) {
	e, err := NewConfigured([]string{"www.bilibili.com"}, ScoreEnforce, 0.85, "", "")
	if err != nil {
		t.Fatal(err)
	}
	page := []byte(`<html><head><script>window.__INITIAL_STATE__={"adData":{"2625":[{"id":1,"card_type":"cm_v2","card_goto":"cm_video"},{"id":2,"card_type":"small_cover_v2","card_goto":"av"}]}};</script></head><body>ok</body></html>`)
	res := e.RewriteHTML("www.bilibili.com", page)
	if !res.Changed || res.Dropped != 1 {
		t.Fatalf("changed=%v dropped=%d body=%s", res.Changed, res.Dropped, res.Body)
	}
	if strings.Contains(string(res.Body), "cm_video") || !strings.Contains(string(res.Body), "small_cover_v2") {
		t.Fatalf("unexpected body=%s", res.Body)
	}
}

func TestNormalizeJSONJSONPAndUndefined(t *testing.T) {
	in := []byte("\xef\xbb\xbfcb({\"a\":undefined,\"b\":[1,2],\"s\":\"undefined\"});")
	out := normalizeJSON(in)
	var doc map[string]interface{}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("normalize failed: %v body=%s", err, out)
	}
	if doc["a"] != nil {
		t.Fatalf("undefined not converted: %v", doc["a"])
	}
	if doc["s"] != "undefined" {
		t.Fatalf("string corrupted: %v", doc["s"])
	}
}
