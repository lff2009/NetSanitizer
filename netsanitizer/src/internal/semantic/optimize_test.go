package semantic

import (
	"fmt"
	"strings"
	"testing"
)

func TestRewriteInPlaceArrayKeepsNestedNormalItems(t *testing.T) {
	e := New([]string{"example.com"})
	body := []byte(`{"items":[{"id":1,"children":[{"id":11},{"id":12,"is_ad":true}]},{"id":2,"is_ad":true},{"id":3,"children":[{"id":31}]}]}`)
	res := e.Rewrite("example.com", body)
	if !res.Changed || res.Dropped != 2 {
		t.Fatalf("changed=%v dropped=%d body=%s", res.Changed, res.Dropped, res.Body)
	}
	for _, id := range []string{`"id":1`, `"id":11`, `"id":3`, `"id":31`} {
		if !strings.Contains(string(res.Body), id) {
			t.Fatalf("normal item %s missing: %s", id, res.Body)
		}
	}
	for _, id := range []string{`"id":12`, `"id":2`} {
		if strings.Contains(string(res.Body), id) {
			t.Fatalf("ad item %s remains: %s", id, res.Body)
		}
	}
}

func BenchmarkRewriteJSONPrecomputedHostView(b *testing.B) {
	e, err := NewConfigured([]string{"example.com"}, ScoreEnforce, 0.85, "", "")
	if err != nil {
		b.Fatal(err)
	}
	if err := e.LoadCustom([]CustomRule{{Site: "example.com", Match: map[string]interface{}{"kind": "ad"}, Drop: true}}); err != nil {
		b.Fatal(err)
	}
	items := make([]string, 0, 64)
	for i := 0; i < 64; i++ {
		if i%16 == 15 {
			items = append(items, fmt.Sprintf(`{"id":%d,"kind":"ad","title":"广告"}`, i))
		} else {
			items = append(items, fmt.Sprintf(`{"id":%d,"title":"normal video","click_url":"https://example.com/watch?id=%d","is_stock":true}`, i, i))
		}
	}
	body := []byte(`{"data":{"items":[` + strings.Join(items, ",") + `]}}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := e.Rewrite("api.example.com", body)
		if res.Dropped != 4 {
			b.Fatalf("dropped=%d want 4", res.Dropped)
		}
	}
}
