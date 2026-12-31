package rules

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 本地基准：用路由器上的真实规则集（/etc/netsanitizer/rules.d，已拉到 tools/rules_bench）测匹配开销。
// 跑法：go test ./internal/rules -bench BenchmarkMatchRealSet -benchtime 2s -run '^$'
var (
	benchOnce  sync.Once
	benchSet   *Set
	benchURLs  []string
	benchLoad  time.Duration
	benchLines int
)

func benchPrepare(tb testing.TB) {
	benchOnce.Do(func() {
		dir := os.Getenv("NETSANITIZER_RULES_DIR")
		if dir == "" {
			dir = `J:\ad\tools\rules_bench`
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
		sort.Strings(files)
		s := New()
		start := time.Now()
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 1024*1024), 1024*1024)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
					continue
				}
				s.AddLine(line)
				benchLines++
			}
			fh.Close()
		}
		s.Finalize()
		benchLoad = time.Since(start)
		benchSet = s
		for _, u := range []string{
			"https://www.bilibili.com/video/BV1jD1UzaEXD",
			"https://i0.hdslb.com/bfs/archive/abc.jpg",
			"https://api.bilibili.com/x/web-interface/wbi/index/top/feed/rcmd?ps=30",
			"https://bbs.kafan.cn/forum-25-1.html",
			"https://s1.hdslb.com/bfs/static/shanks/index.js",
			"https://cm.bilibili.com/events/px?x=1",
			"https://www.taobao.com/",
			"https://www.zhihu.com/question/123456",
			"https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js",
			"https://www.youtube.com/watch?v=abc",
		} {
			benchURLs = append(benchURLs, u)
		}
	})
}

func BenchmarkMatchCold(b *testing.B) {
	benchPrepare(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u := benchURLs[i%len(benchURLs)] + "?n=" + strconv.Itoa(i)
		benchSet.MatchEx("", u, "document", "https://www.bilibili.com/", "GET")
	}
}

func BenchmarkMatchRealSet(b *testing.B) {
	benchPrepare(b)
	b.Logf("规则行=%d 加载耗时=%s 规则数=%d netGen=%d netHost=%d fallback=%d regexAlways=%d", benchLines, benchLoad, benchSet.Count(), len(benchSet.netGen), len(benchSet.netHost), len(benchSet.netGenFallback), len(benchSet.regexAlways))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		u := benchURLs[i%len(benchURLs)]
		benchSet.MatchEx("", u, "document", "https://www.bilibili.com/", "GET")
	}
}
