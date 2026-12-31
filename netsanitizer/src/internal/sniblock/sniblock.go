// Package sniblock holds an exact-host block list evaluated before TLS
// interception. It exists for apps that use HTTPDNS or certificate pinning:
// DNS filtering never sees the host, and MITM cannot complete, so URL rules
// only run after the connection has already been passed through.
package sniblock

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Set is an immutable snapshot. Both block and allow use exact host matches;
// no wildcard or path syntax is accepted. This is intentional: a typo in a
// pre-TLS list cannot silently block an entire content CDN.
type Set struct {
	block map[string]string
	allow map[string]bool
	count int
}

// New returns an empty set.
func New() *Set {
	return &Set{block: map[string]string{}, allow: map[string]bool{}}
}

// Load parses an exact-host list. Missing file is treated as an empty set so a
// fresh install can start before the first rule download.
func Load(path string) (*Set, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			// 注释承诺“缺失视为空集合”；返回 error 会让首次启动/未下发列表
			// 被当成引擎故障。这里保持空集合且不报错。
			return New(), nil
		}
		return New(), err
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads lines in one of these forms:
//
//	host.example.com
//	||host.example.com^
//	@@host.example.com          (allow / exception)
//	@@||host.example.com^       (allow / exception)
//
// Comments (# or !) and blank lines are ignored. Anything containing '*',
// '/', '$', '?', '=' or whitespace after trimming is rejected.
func Parse(r interface{ Read([]byte) (int, error) }) (*Set, error) {
	set := New()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		allow := strings.HasPrefix(line, "@@")
		if allow {
			line = strings.TrimSpace(strings.TrimPrefix(line, "@@"))
		}
		host, ok := exactHost(line)
		if !ok {
			return nil, fmt.Errorf("%s:%d: invalid exact host rule %q", pathOf(r), lineNo, line)
		}
		if allow {
			set.allow[host] = true
			continue
		}
		// 同一 host 的多条规则只保留首次出现的原文：count 只算一次，
		// 后出现的不会把日志里展示的规则文本改写成另一条（阻断行为不变，
		// 但诊断页会显示成没生效的那条，排查时容易误判）。
		if _, exists := set.block[host]; exists {
			continue
		}
		set.count++
		set.block[host] = line
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set, nil
}

func pathOf(r interface{ Read([]byte) (int, error) }) string {
	if f, ok := r.(*os.File); ok {
		return f.Name()
	}
	return "sni_block"
}

// exactHost normalizes ABP-style host anchors and rejects anything that is not
// a single exact hostname.
func exactHost(line string) (string, bool) {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "||")
	line = strings.TrimSuffix(line, "^")
	line = strings.TrimSuffix(line, "|")
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, "*/$?= \\") {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(line, "."))
	if host == "" || strings.Contains(host, ":") {
		return "", false
	}
	// At least one dot and only hostname characters.
	if !strings.Contains(host, ".") {
		return "", false
	}
	for _, c := range host {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			continue
		}
		return "", false
	}
	return host, true
}

// Match returns the original rule text if host is blocked and not explicitly
// allowed. Exact matching keeps a block on one ad shard from affecting a
// sibling content shard such as p3-sign.byteimg.com.
func (s *Set) Match(host string) (string, bool) {
	if s == nil {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || s.allow[host] {
		return "", false
	}
	rule, ok := s.block[host]
	return rule, ok
}

// Allowed reports whether the exact host has an @@ exception. It is evaluated
// before auto-SNI fallback so a manual allow can override a broader DNS-level
// block without touching the subscription rule set.
func (s *Set) Allowed(host string) bool {
	if s == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	return s.allow[host]
}

func (s *Set) Count() int {
	if s == nil {
		return 0
	}
	return s.count
}

// Manager keeps a live Set and supports SIGHUP reload without rebuilding the
// policy engine. Match is safe for concurrent use.
type Manager struct {
	path string
	cur  atomic.Pointer[Set]
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path}
	set, err := Load(path)
	m.cur.Store(set)
	return m, err
}

func (m *Manager) Match(host string) (string, bool) {
	if m == nil {
		return "", false
	}
	return m.cur.Load().Match(host)
}

// Allowed reports whether the live exact-host list contains an @@ exception.
func (m *Manager) Allowed(host string) bool {
	if m == nil {
		return false
	}
	return m.cur.Load().Allowed(host)
}

func (m *Manager) Reload() error {
	if m == nil {
		return nil
	}
	set, err := Load(m.path)
	if err != nil {
		return err
	}
	m.cur.Store(set)
	return nil
}

func (m *Manager) Count() int {
	if m == nil {
		return 0
	}
	return m.cur.Load().Count()
}
