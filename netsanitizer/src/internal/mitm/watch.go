package mitm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// watchRule 是一条“只观察、不阻断”的 URL 规则。
//
// 它独立于 rules.d：不进入 Go/Rust 规则集，也不参与任何拦截决策。
// 设计目的：对红果这类“广告素材与正片共用 CDN host/path”的流量，先按
// 高置信特征记录命中，确认没有误伤后再人工晋级成正式规则。
type watchRule struct {
	Name         string
	HostPattern  string
	PathContains string
	Query        map[string]string
	hostRe       *regexp.Regexp
}

type watchSet struct {
	mu      sync.RWMutex
	dir     string
	rules   []watchRule
	errs    int
	loaded  time.Time
	loadCnt uint64
}

func newWatchSet(dir string) *watchSet { return &watchSet{dir: dir} }

// reload 读取 watch.d 下的 *.txt。格式：
//
//	名称<TAB>host正则<TAB>路径包含<TAB>查询条件
//
// 查询条件为 k=v;k=v；留空或 "-" 表示不限制。
// 规则文件很小，每 30 秒整目录重读一次即可，不进入请求热路径。
func (w *watchSet) reload() (int, int) {
	if w == nil || w.dir == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		w.mu.Lock()
		w.rules = nil
		w.errs = 0
		w.loaded = time.Now()
		w.mu.Unlock()
		return 0, 0
	}
	var rules []watchRule
	errs := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".txt") {
			continue
		}
		f, err := os.Open(filepath.Join(w.dir, entry.Name()))
		if err != nil {
			errs++
			continue
		}
		sc := bufio.NewScanner(f)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) < 3 {
				errs++
				continue
			}
			name := strings.TrimSpace(parts[0])
			hostPat := strings.TrimSpace(parts[1])
			pathPart := strings.TrimSpace(parts[2])
			if name == "" || hostPat == "" || !strings.HasPrefix(pathPart, "/") {
				errs++
				continue
			}
			re, err := regexp.Compile("(?i)" + hostPat)
			if err != nil {
				errs++
				continue
			}
			q := map[string]string{}
			if len(parts) >= 4 {
				for _, kv := range strings.FieldsFunc(parts[3], func(r rune) bool {
					return r == ';' || r == '&' || r == ' ' || r == '\t'
				}) {
					if kv == "" || kv == "-" {
						continue
					}
					i := strings.IndexByte(kv, '=')
					if i <= 0 {
						errs++
						continue
					}
					q[strings.TrimSpace(kv[:i])] = strings.TrimSpace(kv[i+1:])
				}
			}
			if name == "" {
				name = fmt.Sprintf("%s:%d", entry.Name(), lineNo)
			}
			rules = append(rules, watchRule{
				Name: name, HostPattern: hostPat, PathContains: pathPart, Query: q, hostRe: re,
			})
		}
		_ = f.Close()
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	w.mu.Lock()
	w.rules = rules
	w.errs = errs
	w.loaded = time.Now()
	w.loadCnt++
	w.mu.Unlock()
	return len(rules), errs
}

func (w *watchSet) match(host string, u *url.URL) (watchRule, bool) {
	if w == nil || u == nil {
		return watchRule{}, false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	path := u.Path
	q := u.Query()
	w.mu.RLock()
	defer w.mu.RUnlock()
	// 同一 URL 可能同时命中“桶级观察”和“强特征”两条规则；选条件最具体的一条，
	// 避免宽规则遮住强规则，也避免同一请求写两条重复回执。
	var best watchRule
	found := false
	for _, r := range w.rules {
		if !strings.Contains(path, r.PathContains) || !r.hostRe.MatchString(host) {
			continue
		}
		ok := true
		for k, want := range r.Query {
			got := q.Get(k)
			if got == "" || got != want {
				ok = false
				break
			}
		}
		if ok && (!found || len(r.Query) > len(best.Query)) {
			best = r
			found = true
		}
	}
	return best, found
}

func (w *watchSet) stats() (int, int, time.Time) {
	if w == nil {
		return 0, 0, time.Time{}
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return len(w.rules), w.errs, w.loaded
}

// WatchHit 是观察规则的命中回执，写入 watch.jsonl 并出现在 status 中。
type WatchHit struct {
	Time   string `json:"time"`
	Host   string `json:"host"`
	URL    string `json:"url"`
	Rule   string `json:"rule"`
	Client string `json:"client,omitempty"`
}

func (s *Server) initWatch(dir string) {
	if s == nil || dir == "" {
		return
	}
	s.watch = newWatchSet(dir)
	rules, errs := s.watch.reload()
	if rules > 0 {
		s.log.Printf("watch rules loaded: %d from %s", rules, dir)
	}
	if errs > 0 {
		s.log.Printf("watch rules skipped: %d invalid lines in %s", errs, dir)
	}
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			s.watch.reload()
		}
	}()
}

// noteWatch 在“请求已放行”之后运行。写盘失败只影响观察日志，不影响请求。
func (s *Server) noteWatch(r *http.Request, host, fullURL, client string) {
	if s == nil || s.watch == nil || r == nil {
		return
	}
	u, err := url.Parse(fullURL)
	if err != nil {
		return
	}
	rule, ok := s.watch.match(host, u)
	if !ok {
		return
	}
	now := time.Now()
	key := rule.Name + "|" + strings.ToLower(host)
	s.watchMu.Lock()
	if s.watchSeen == nil {
		s.watchSeen = map[string]time.Time{}
	}
	if last, ok := s.watchSeen[key]; ok && now.Sub(last) < 10*time.Second {
		s.watchMu.Unlock()
		return
	}
	s.watchSeen[key] = now
	if len(s.watchSeen) > 2048 {
		for k, t := range s.watchSeen {
			if now.Sub(t) > time.Hour {
				delete(s.watchSeen, k)
			}
		}
	}
	h := WatchHit{Time: now.Format(time.RFC3339), Host: host, URL: fullURL, Rule: rule.Name, Client: client}
	s.watchRecent = append(s.watchRecent, h)
	if len(s.watchRecent) > 30 {
		s.watchRecent = s.watchRecent[len(s.watchRecent)-30:]
	}
	s.watchMu.Unlock()
	s.watchHits.Add(1)
	s.watchLast.Store(h.Time + "|" + h.Rule + "|" + h.Host)
	s.log.Printf("WATCH %s rule=%s client=%s url=%s", host, rule.Name, client, fullURL)

	path := "/tmp/netsanitizer-watch/watch.jsonl"
	if s.cfg != nil && s.cfg.DFIBlockPath != "" {
		path = filepath.Join(filepath.Dir(s.cfg.DFIBlockPath), "watch.jsonl")
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(h); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(buf.Bytes())
}

func (s *Server) watchSnapshot() (int, int, []WatchHit, string) {
	if s == nil || s.watch == nil {
		return 0, 0, nil, ""
	}
	rules, errs, _ := s.watch.stats()
	s.watchMu.Lock()
	recent := append([]WatchHit(nil), s.watchRecent...)
	s.watchMu.Unlock()
	last, _ := s.watchLast.Load().(string)
	return rules, errs, recent, last
}
