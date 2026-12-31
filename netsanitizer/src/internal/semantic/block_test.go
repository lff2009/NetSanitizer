package semantic

import (
	"strings"
	"testing"
)

func TestScoreBlocksShadow(t *testing.T) {
	e, err := NewConfigured([]string{"*"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	page := []byte(`<html><body>
<div class="layout">
  <div class="post-content"><p>这是一篇正常的文章正文，讲述产品评测与使用体验，内容足够长以便参与打分。</p></div>
  <div class="ad-slot" data-ad="1"><a href="https://ads.example.com/x">点击购买 广告 推广</a></div>
  <div class="side"><span>推荐</span></div>
</div>
</body></html>`)
	rep := e.ScoreBlocks("example.com", page, 3)
	if rep.Scanned < 2 {
		t.Fatalf("scanned too few blocks: %d", rep.Scanned)
	}
	if len(rep.Top) == 0 {
		t.Fatalf("no block scored")
	}
	for i := 1; i < len(rep.Top); i++ {
		if rep.Top[i-1].Score < rep.Top[i].Score {
			t.Fatalf("top not sorted: %v", rep.Top)
		}
	}
	if rep.Top[0].Path == "" {
		t.Fatalf("path missing")
	}
	// 广告块必须出现在 Top 里，且分数不低于纯正文块（模型口径可能给 0，故只比相对关系）。
	var adScore, contentScore float64 = -1, -1
	for _, b := range rep.Top {
		if strings.Contains(b.Path, "ad-slot") {
			adScore = b.Score
		}
		if strings.Contains(b.Path, "post-content") {
			contentScore = b.Score
		}
	}
	if adScore < 0 {
		t.Fatalf("ad block not in top: %+v", rep.Top)
	}
	if contentScore >= 0 && adScore < contentScore {
		t.Fatalf("ad block scored lower than content: ad=%v content=%v", adScore, contentScore)
	}
}

func TestScoreBlocksSkipsUntargetedHost(t *testing.T) {
	e, err := NewConfigured([]string{"news.example.com"}, ScoreShadow, 0.85, "", "")
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	rep := e.ScoreBlocks("other.example.com", []byte(`<div class="ad-slot">广告</div>`), 3)
	if rep.Scanned != 0 || rep.Max != 0 {
		t.Fatalf("host not enabled must be skipped: %+v", rep)
	}
}
