package rules

import (
	"strings"
	"testing"
)

func addHTMLRule(t *testing.T, s *Set, line string) {
	t.Helper()
	i := strings.Index(line, "##")
	if i < 0 {
		t.Fatalf("bad rule %q", line)
	}
	if !s.addHTMLFilter(line, i, "##", false) {
		t.Fatalf("addHTMLFilter 拒绝了 %q", line)
	}
}

func buildPage(divs int, class string) string {
	var b strings.Builder
	b.WriteString(`<html><head><title>t</title></head><body><div id="wrap">`)
	for i := 0; i < divs; i++ {
		b.WriteString(`<div class="` + class + `">x</div>`)
	}
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// 一个过宽选择器删了 300 个节点、另一个正常选择器删 20 个：
// 旧逻辑会整页放弃（删除 0），新逻辑只回滚过宽的那一个，保留 20 个删除。
func TestOverwideRollsBackWorstSelectorOnly(t *testing.T) {
	s := New()
	addHTMLRule(t, s, "example.org##div.ad-slot")
	addHTMLRule(t, s, "example.org##div.ad-banner")

	body := buildPage(300, "ad-slot")
	body = strings.Replace(body, `</div></body>`,
		strings.Repeat(`<div class="ad-banner">y</div>`, 20)+`</div></body>`, 1)

	out, selN, domN, ok, reason := s.HTMLCleanEx("example.org", body, false, false)
	if !ok {
		t.Fatalf("应保留部分删除，实际整页放弃: reason=%q", reason)
	}
	if selN+domN != 20 {
		t.Fatalf("selN+domN=%d want 20（只删 ad-banner）", selN+domN)
	}
	if strings.Contains(out, "ad-banner") {
		t.Fatal("ad-banner 应被删除")
	}
	if n := strings.Count(out, "ad-slot"); n != 300 {
		t.Fatalf("ad-slot 剩余 %d 个 want 300（过宽选择器必须回滚）", n)
	}
	if n, _ := s.OverwideRollbacks(); n == 0 {
		t.Fatal("应记录一次过宽回滚")
	}
}

// 只有一个过宽选择器：回滚后没有任何删除，返回原文（不能整页清空）。
func TestOverwideSingleSelectorReturnsBody(t *testing.T) {
	s := New()
	addHTMLRule(t, s, "example.org##div.ad-slot")
	body := buildPage(300, "ad-slot")
	out, selN, domN, ok, _ := s.HTMLCleanEx("example.org", body, false, false)
	if ok || selN != 0 || domN != 0 {
		t.Fatalf("ok=%v selN=%d domN=%d want 全 0", ok, selN, domN)
	}
	if out != body {
		t.Fatal("回滚后应原样返回页面")
	}
}

// 正常量级的删除不受影响（不触发回滚，结果与旧逻辑一致）。
func TestOverwideNotTriggeredForSmallDeletes(t *testing.T) {
	s := New()
	addHTMLRule(t, s, "example.org##div.ad-slot")
	body := buildPage(5, "ad-slot")
	out, selN, _, ok, reason := s.HTMLCleanEx("example.org", body, false, false)
	if !ok || selN != 5 {
		t.Fatalf("ok=%v selN=%d want true/5 (reason=%q)", ok, selN, reason)
	}
	if strings.Contains(out, "ad-slot") {
		t.Fatal("ad-slot 应全部删除")
	}
}

func TestHTMLCleanOverwideThreshold(t *testing.T) {
	cases := []struct {
		total, before int
		want          bool
	}{
		{256, 100000, false},
		{257, 100000, true},
		{10, 10, true}, // 删掉全部
		{4, 10, false}, // 40%
		{6, 10, true},  // 60%
		{0, 10, false}, // 没删
		{5, 0, false},  // beforeN 未知不判定比例
		{300, 0, true}, // 绝对量兜底
	}
	for _, c := range cases {
		got := htmlCleanOverwide(htmlCleanPassResult{selectorN: c.total, beforeN: c.before})
		if got != c.want {
			t.Fatalf("total=%d before=%d got=%v want=%v", c.total, c.before, got, c.want)
		}
	}
}
