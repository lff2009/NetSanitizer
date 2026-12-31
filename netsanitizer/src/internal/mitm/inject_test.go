package mitm

import (
	"bytes"
	"strings"
	"testing"
)

func TestInjectSkipsScriptPseudoHead(t *testing.T) {
	body := []byte(`<html><head><script>var s="</head>";</script><title>x</title></head><body>hi</body></html>`)
	out := injectCSS(body, ".ad{display:none}")
	if !bytes.Contains(out, []byte("netsanitizer-inject")) {
		t.Fatalf("no injection: %s", out)
	}
	iStyle := bytes.Index(out, []byte("<style id=\"netsanitizer-inject\">"))
	iScriptEnd := bytes.Index(out, []byte("</script>"))
	if iStyle < iScriptEnd {
		t.Errorf("style injected inside script: %s", out)
	}
	if bytes.Count(out, []byte("<style id=\"netsanitizer-inject\">")) != 1 {
		t.Errorf("duplicated injection")
	}
}

func TestInjectSkipsUppercaseScriptPseudoHead(t *testing.T) {
	body := []byte(`<HTML><HEAD><SCRIPT>var s="</head><body>";</SCRIPT></HEAD><body>hi</body></HTML>`)
	out := injectCSS(body, ".ad{display:none}")
	iStyle := bytes.Index(out, []byte("netsanitizer-inject"))
	iScriptEnd := bytes.Index(out, []byte("</SCRIPT>"))
	if iStyle < 0 {
		t.Fatalf("no injection: %s", out)
	}
	if iStyle < iScriptEnd {
		t.Fatalf("style injected inside uppercase script: %s", out)
	}
}

func TestInjectGBKPageKeepsAttribute(t *testing.T) {
	// GBK 页面：属性值里是 GBK 字节，早先用 bytes.ToLower 预处理会重编码、偏移错位
	gbk := string([]byte{0xc7, 0xd0, 0xbb, 0xbb, 0xb5, 0xbd, 0xbf, 0xed}) // 切换到宽
	body := []byte("<html><head><meta charset=\"gbk\"></head><body id=\"nv\" class=\"pg\"><a title=\"" + gbk + "\">x</a></body></html>")
	idx := injectPos(body)
	mark := bytes.Index(body, []byte("</head"))
	if idx != mark {
		t.Fatalf("注入点应在 </head> 之前 (%d)，实际 %d", mark, idx)
	}
	out := injectCSS(body, ".ad{display:none}")
	if !bytes.Contains(out, []byte("<a title=\""+gbk+"\">")) {
		t.Errorf("属性被破坏: %s", out)
	}
}

func TestInjectAfterBodySurvivesAttrGt(t *testing.T) {
	body := []byte(`<html><head><title>t</title></head><body onload="if(a>b){go()}"><a onclick="f('x');return false;">t</a></body></html>`)
	out := injectCSS(body, ".ad{display:none}")
	if bytes.Count(out, []byte("netsanitizer-inject")) != 1 {
		t.Fatalf("injection count wrong: %s", out)
	}
	if !bytes.Contains(out, []byte(`onclick="f('x');return false;"`)) {
		t.Errorf("属性被破坏: %s", out)
	}
	iBody := bytes.Index(out, []byte("<body"))
	iStyle := bytes.Index(out, []byte("netsanitizer-inject"))
	if iStyle > iBody {
		t.Errorf("样式应插在 body 之前（head 内）")
	}
}

func TestInjectFallsBackToBody(t *testing.T) {
	body := []byte(`<html><body class="x">hi</body></html>`)
	out := injectCSS(body, ".ad{display:none}")
	if !bytes.Contains(out, []byte("netsanitizer-inject")) {
		t.Fatalf("no injection: %s", out)
	}
	if strings.Index(string(out), "netsanitizer-inject") > strings.Index(string(out), "<body") {
		t.Errorf("style should be before <body>: %s", out)
	}
}

// “删不掉就隐藏”：侧车回传的容器选择器要变成一条 display:none 规则。
func TestInjectHideCSS(t *testing.T) {
	body := []byte(`<html><head><title>t</title></head><body><div class="ad-wrap">x</div></body></html>`)
	out, ok := injectHideCSS(body, []string{"div.ad-wrap", ".ad-card"})
	if !ok {
		t.Fatalf("expected injection")
	}
	s := string(out)
	if !strings.Contains(s, `<style id="netsanitizer-hide">`) {
		t.Fatalf("no hide style: %s", s)
	}
	if !strings.Contains(s, "div.ad-wrap{display:none!important}") ||
		!strings.Contains(s, ".ad-card{display:none!important}") {
		t.Fatalf("rules missing: %s", s)
	}
	if strings.Index(s, "netsanitizer-hide") > strings.Index(s, "<body") {
		t.Fatalf("hide style should sit in head: %s", s)
	}
	// 重复注入必须被拦住，否则每个页面都会叠一份同样的样式。
	if _, dup := injectHideCSS(out, []string{".ad-card"}); dup {
		t.Fatalf("duplicate injection must be skipped")
	}
	// 空选择器不产生空样式块。
	if _, empty := injectHideCSS(body, nil); empty {
		t.Fatalf("no selectors must not inject")
	}
}
