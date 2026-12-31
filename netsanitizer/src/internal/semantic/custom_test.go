package semantic

import (
	"encoding/json"
	"strings"
	"testing"
)

func newCustomEngine(t *testing.T, hosts []string, rules string) *Engine {
	t.Helper()
	e := New(hosts)
	cr, err := ParseRules([]byte(rules))
	if err != nil {
		t.Fatalf("parse rules: %v", err)
	}
	if err := e.LoadCustom(cr); err != nil {
		t.Fatalf("load rules: %v", err)
	}
	return e
}

func TestCustomDropItem(t *testing.T) {
	e := newCustomEngine(t, []string{"example.com"}, `[
		{"site":"example.com","match":{"promo_type":"feed_ad"},"drop":true}
	]`)
	body := `{"data":{"items":[{"id":1,"title":"normal"},{"id":2,"promo_type":"feed_ad"}]}}`
	out, count, changed := e.RewriteJSON("www.example.com", []byte(body))
	if !changed || count != 1 {
		t.Fatalf("changed=%v count=%d", changed, count)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	items := doc["data"].(map[string]interface{})["items"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("want 1 item, got %d", len(items))
	}
}

func TestCustomRemoveFieldWithRegexAndPath(t *testing.T) {
	e := newCustomEngine(t, []string{"example.com"}, `[
		{"site":"example.com","match":{"meta.source":"/^ad_/"},"remove":["meta"]},
		{"site":"example.com","match":{"extra.flag":"true"},"remove":["extra"]}
	]`)
	body := `{"items":[{"meta":{"source":"ad_network"}},{"extra":{"flag":"true"}},{"meta":{"source":"organic"}}]}`
	out, count, changed := e.RewriteJSON("example.com", []byte(body))
	if !changed || count != 2 {
		t.Fatalf("changed=%v count=%d", changed, count)
	}
	if strings.Contains(string(out), "ad_network") || strings.Contains(string(out), `"extra"`) {
		t.Fatalf("fields not removed: %s", out)
	}
	if !strings.Contains(string(out), "organic") {
		t.Fatalf("non-matching object removed: %s", out)
	}
}

func TestCustomSiteEnablesFiltering(t *testing.T) {
	e := newCustomEngine(t, nil, `[
		{"site":"example.com","match":{"is_ad":"true"},"drop":true}
	]`)
	if !e.Enabled("api.example.com") {
		t.Fatal("custom rule site should enable filtering")
	}
	if e.Enabled("other.com") {
		t.Fatal("unrelated site should stay disabled")
	}
}

func TestParseRulesRejectsNoAction(t *testing.T) {
	if _, err := ParseRules([]byte(`[{"site":"a.com","match":{"x":1}}]`)); err == nil {
		t.Fatal("expected error for rule without action")
	}
}

func TestCustomSetField(t *testing.T) {
	e := newCustomEngine(t, []string{"fqnovel.com"}, `[
		{"site":"fqnovel.com","match":{"disable_insert_ad":false},"set":{"disable_insert_ad":true}}
	]`)
	body := `{"data":{"video_data":{"disable_insert_ad":false,"insert_ad_rit_type":1}}}`
	host := "api5-normal-lf.fqnovel.com"
	if !e.HasSets(host) {
		t.Fatal("HasSets should be true for fqnovel.com")
	}
	out, n, ok := e.ApplySets(host, []byte(body))
	if !ok || n != 1 {
		t.Fatalf("ok=%v n=%d", ok, n)
	}
	if !strings.Contains(string(out), `"disable_insert_ad":true`) {
		t.Fatalf("field not switched: %s", out)
	}
	if !strings.Contains(string(out), `"insert_ad_rit_type":1`) {
		t.Fatalf("unrelated field lost: %s", out)
	}
	// 幂等：已经是 true 时不再改写，避免每次响应都重新序列化。
	if _, n2, ok2 := e.ApplySets(host, out); ok2 || n2 != 0 {
		t.Fatalf("second pass should be no-op, ok=%v n=%d", ok2, n2)
	}
	// 站点隔离：规则不命中其它域名。
	if _, _, ok3 := e.ApplySets("other.com", []byte(body)); ok3 {
		t.Fatal("set rule must not apply to unrelated hosts")
	}
}

func TestParseRulesAcceptsSetOnly(t *testing.T) {
	rules, err := ParseRules([]byte(`[{"site":"a.com","set":{"x":true}}]`))
	if err != nil {
		t.Fatalf("set-only rule should be valid: %v", err)
	}
	if len(rules) != 1 || len(rules[0].Set) != 1 {
		t.Fatalf("unexpected parse result: %+v", rules)
	}
}
