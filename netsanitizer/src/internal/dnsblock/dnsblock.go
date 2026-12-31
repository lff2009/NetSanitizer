// Package dnsblock 管理"只在 DNS 层生效"的域名拦截表。
//
// 背景：spyware/反追踪类订阅动辄五十多万条域名，它们绝大多数是第三方
// 遥测与追踪端点，在 DNS 层拦掉就够了；把它们同时塞进 HTTP 规则集会让
// Go 域名表和 Rust 引擎的规则结构各多背几十万条，是常驻内存的最大头。
// 这里把这类源单独放一个目录，只有 DNS 前置阻断（含 DNS 层的 0.0.0.0
// 应答）会查它，HTTP/SNI 层完全不看，从而在不降低拦截效果的前提下省内存。
package dnsblock

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// Set 是一份不可变快照：domain -> 来源文件名。
type Set struct {
	block map[string]string
	allow map[string]bool
	count int
	// sig/files 参与指纹计算，用于热重载判断。
	sig   string
	files []string
	total int64
}

// New 返回空集合。
func New() *Set {
	return &Set{block: map[string]string{}, allow: map[string]bool{}}
}

// Match 按后缀逐级回退匹配，命中父域也算命中（与 HTTP 侧域名表口径一致）。
// allow 优先于 block，且 allow 只在精确 host 生效，避免一条 @@ 放开整个域。
func (s *Set) Match(host string) (string, bool) {
	if s == nil {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	if s.allow[host] {
		return "", false
	}
	cur := host
	for {
		if rule, ok := s.block[cur]; ok {
			return rule, true
		}
		i := strings.IndexByte(cur, '.')
		if i < 0 || i+1 >= len(cur) {
			return "", false
		}
		cur = cur[i+1:]
	}
}

// Count 返回阻断域名条数。
func (s *Set) Count() int {
	if s == nil {
		return 0
	}
	return s.count
}

// Manager 持有活动集合，支持按目录指纹热重载。
type Manager struct {
	dir string
	cur atomic.Pointer[Set]
}

// NewManager 加载目录下的 *.txt / *.list；目录不存在时返回空集合而非错误，
// 这样未启用该功能的设备也能正常启动。
func NewManager(dir string) *Manager {
	m := &Manager{dir: dir}
	set, _ := LoadDir(dir)
	m.cur.Store(set)
	return m
}

// Match 查询域名。
func (m *Manager) Match(host string) (string, bool) {
	if m == nil {
		return "", false
	}
	s := m.cur.Load()
	if s == nil {
		return "", false
	}
	return s.Match(host)
}

// Count 返回当前集合的条目数。
func (m *Manager) Count() int {
	if m == nil {
		return 0
	}
	if s := m.cur.Load(); s != nil {
		return s.Count()
	}
	return 0
}

// ReloadIfChanged 在目录指纹变化时重建集合；返回是否发生了重载。
// 指纹 = 文件名 + 大小 + 修改时间（纳秒）。只按文件名+大小判断会漏掉
// “内容改了、总字节数恰好没变”的情况，热载就永远不刷新。
func (m *Manager) ReloadIfChanged() bool {
	if m == nil {
		return false
	}
	cur := m.cur.Load()
	sig, files, total := dirSignature(m.dir)
	if cur != nil && cur.total == total && cur.sig == sig && sameFiles(cur.files, files) {
		return false
	}
	set, err := LoadDir(m.dir)
	if err != nil {
		return false
	}
	m.cur.Store(set)
	return true
}

func sameFiles(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dirSignature 返回目录指纹、参与加载的文件名以及汇总大小。
func dirSignature(dir string) (sig string, names []string, total int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, 0
	}
	var sb strings.Builder
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".list" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		names = append(names, e.Name())
		total += info.Size()
		// 修改时间必须进指纹：订阅内容改写但字节数不变时，只比大小会漏刷。
		sb.WriteString(e.Name())
		sb.WriteByte('|')
		sb.WriteString(strconv.FormatInt(info.Size(), 10))
		sb.WriteByte('|')
		sb.WriteString(strconv.FormatInt(info.ModTime().UnixNano(), 10))
		sb.WriteByte('\n')
	}
	sort.Strings(names)
	return sb.String(), names, total
}

// LoadDir 解析目录下所有列表文件。
func LoadDir(dir string) (*Set, error) {
	set := New()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return set, nil
		}
		return set, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".txt" && ext != ".list" {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(dir, name)
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		parseInto(set, f, name)
		f.Close()
	}
	set.files = names
	// total/sig 统一由 dirSignature 计算：它在 ReloadIfChanged 里也用于比对，
	// 两处必须是同一口径，否则「加载完立刻又判为变化」会无限热载。
	// 逐文件累加 size 是死代码（会被这里整体覆盖），不要加回来。
	set.sig, _, set.total = dirSignature(dir)
	return set, nil
}

func parseInto(set *Set, r interface{ Read([]byte) (int, error) }, src string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
			continue
		}
		// 元素隐藏 / 脚本注入 / 带路径的网络规则在 DNS 层没有意义，直接跳过。
		if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#") {
			continue
		}
		allow := strings.HasPrefix(line, "@@")
		if allow {
			line = strings.TrimSpace(strings.TrimPrefix(line, "@@"))
		}
		host, ok := domainOf(line)
		if !ok {
			continue
		}
		if allow {
			set.allow[host] = true
			continue
		}
		if _, exists := set.block[host]; !exists {
			set.count++
			set.block[host] = src
		}
	}
	if err := sc.Err(); err != nil {
		return
	}
}

// domainOf 从 hosts 行或 ABP 域名锚定行中取出纯域名，其它形态一律丢弃。
func domainOf(line string) (string, bool) {
	// hosts 格式：0.0.0.0 domain / 127.0.0.1 domain / :: domain
	if fields := strings.Fields(line); len(fields) >= 2 {
		switch fields[0] {
		case "0.0.0.0", "127.0.0.1", "::":
			line = fields[1]
		}
	}
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "||")
	line = strings.TrimSuffix(line, "^")
	if line == "" || strings.ContainsAny(line, "*/$?= \\") {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(line, "."))
	if host == "" || !strings.Contains(host, ".") || strings.Contains(host, ":") {
		return "", false
	}
	for _, c := range host {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' {
			continue
		}
		return "", false
	}
	return host, true
}
