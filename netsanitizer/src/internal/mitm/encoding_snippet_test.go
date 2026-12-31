package mitm

import (
	"bytes"
	"strings"
	"testing"
)

// GBK/Shift-JIS 页面上的注入必须降级成纯 ASCII：既保住原编码字节，
// 又不会像以前那样被整段丢掉（助手脚本不出现）。
func TestInjectOnNonUTF8PageEscapesToASCII(t *testing.T) {
	gbk := []byte{0xd6, 0xd0, 0xce, 0xc4} // “中文”的 GBK 编码
	page := append([]byte("<html><head></head><body>"), gbk...)
	page = append(page, []byte("</body></html>")...)

	out := injectCSS(page, `.x{content:"中"}`)
	if !bytes.Contains(out, gbk) {
		t.Fatalf("gbk bytes must survive")
	}
	if !bytes.Contains(out, []byte(`\4e2d `)) {
		t.Fatalf("css should be escaped, got %q", string(out))
	}

	out = injectScript(page, `var a="中";`)
	if !bytes.Contains(out, gbk) {
		t.Fatalf("gbk bytes must survive")
	}
	if !bytes.Contains(out, []byte(`\u4e2d`)) {
		t.Fatalf("js should be escaped, got %q", string(out))
	}
}

func TestEscapeSnippets(t *testing.T) {
	if got := escapeJSSnippet("plain"); got != "plain" {
		t.Fatalf("ascii must pass through, got %q", got)
	}
	if got := escapeJSSnippet("中"); got != `\u4e2d` {
		t.Fatalf("bmp escape, got %q", got)
	}
	if got := escapeJSSnippet("😀"); got != `\ud83d\ude00` {
		t.Fatalf("surrogate pair, got %q", got)
	}
	if got := escapeCSSSnippet("预览"); got != `\9884 \89c8 ` {
		t.Fatalf("css escape, got %q", got)
	}
	if strings.IndexFunc(escapeJSSnippet("范围 1/3"), func(r rune) bool { return r > 0x7f }) >= 0 {
		t.Fatalf("escaped output must be ascii")
	}
}
