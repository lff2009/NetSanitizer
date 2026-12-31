package rules

import (
	"strconv"
	"testing"
)

func TestHostLRUCapacityBound(t *testing.T) {
	c := newHostLRU[int](64)
	for i := 0; i < 1000; i++ {
		c.Put("h"+strconv.Itoa(i), i)
	}
	if n := c.Len(); n != 64 {
		t.Fatalf("Len=%d want 64: 容量必须恒定，不能随站点数增长", n)
	}
}

func TestHostLRUEvictsOldestOnly(t *testing.T) {
	c := newHostLRU[int](4)
	for _, h := range []string{"a", "b", "c", "d"} {
		c.Put(h, 1)
	}
	// 命中不刷新顺序（FIFO），a 仍是最旧
	if _, ok := c.Get("a"); !ok {
		t.Fatal("a 应命中")
	}
	c.Put("e", 1) // 只淘汰 a
	if _, ok := c.Get("a"); ok {
		t.Fatal("a 应被淘汰")
	}
	for _, h := range []string{"b", "c", "d", "e"} {
		if _, ok := c.Get(h); !ok {
			t.Fatalf("%s 不应被淘汰：一次插入只能淘汰一条", h)
		}
	}
}

func TestHostLRUOverwriteDoesNotGrow(t *testing.T) {
	c := newHostLRU[int](2)
	c.Put("a", 1)
	c.Put("a", 2)
	c.Put("a", 3)
	if n := c.Len(); n != 1 {
		t.Fatalf("Len=%d want 1", n)
	}
	if v, _ := c.Get("a"); v != 3 {
		t.Fatalf("v=%d want 3", v)
	}
}

func TestHostLRUZeroValueWorks(t *testing.T) {
	// &Set{} 这类手工构造会留下零值缓存，Put 不能 panic
	var c hostLRU[string]
	c.Put("x", "y")
	if v, ok := c.Get("x"); !ok || v != "y" {
		t.Fatalf("零值缓存不可用: v=%q ok=%v", v, ok)
	}
	if n := c.Len(); n != 1 {
		t.Fatalf("Len=%d want 1", n)
	}
}

func TestHostLRUReset(t *testing.T) {
	c := newHostLRU[int](4)
	c.Put("a", 1)
	c.Reset()
	if n := c.Len(); n != 0 {
		t.Fatalf("Reset 后 Len=%d want 0", n)
	}
	c.Put("b", 2)
	if _, ok := c.Get("b"); !ok {
		t.Fatal("Reset 后仍应可写入")
	}
}

// 缓存淘汰不能影响净化结果：跨过容量边界后同一站点重新计算，输出必须一致。
func TestContainerSelectorsSurviveEviction(t *testing.T) {
	s := New()
	s.addHTMLFilter(`example.org##div.card:has(div.ad-badge)`, len(`example.org`), "##", false)
	first := s.containerSelectorsFor("example.org")
	if first == nil {
		t.Fatal("首个站点应产出容器选择器")
	}
	want := len(first)
	if want == 0 {
		t.Fatal("容器选择器为空，用例前提不成立")
	}
	for i := 0; i < 1100; i++ { // 超过 1024 上限，强制淘汰
		s.containerSelectorsFor("h" + strconv.Itoa(i) + ".evict.test")
	}
	again := s.containerSelectorsFor("example.org")
	if len(again) != want {
		t.Fatalf("淘汰后重算结果不一致: %d want %d", len(again), want)
	}
}
