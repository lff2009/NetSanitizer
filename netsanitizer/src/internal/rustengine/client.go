// Package rustengine 是 netsanitizer-engine sidecar 的 JSONL 客户端。
//
// 协议是一行一个 JSON：请求带 id，响应原样回传 id。客户端只负责进程生命周期、
// 请求复用和超时；匹配语义仍由 Rust 引擎决定，Go 侧只做 shadow 对比或后续切换。
package rustengine

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/rustipc"
)

// Config 是启动 sidecar 所需的最小配置。
type Config struct {
	Bin          string
	RulesDir     string
	RulesetMeta  string
	Socket       string
	Sites        string
	Custom       string
	Mode         string
	Level        string
	Threshold    float64
	SiteSpec     string
	SiteModes    string
	Model        string
	Timeout      time.Duration
	StartTimeout time.Duration
	Logger       *log.Logger
}

type response struct {
	ID     int64           `json:"id"`
	OK     bool            `json:"ok"`
	Error  string          `json:"error"`
	Result json.RawMessage `json:"result"`
}

type callResult struct {
	err error
}

// pendingCall 把调用方的输出指针一起挂到请求上。readLoop 收到响应后直接
// 解码到 out，省掉 RawMessage 的一次拷贝和调用方的第二次 Unmarshal。
type pendingCall struct {
	ch  chan callResult
	out any
}

// matchRequest 是热路径专用的定长请求结构。相比 map[string]any，少一次
// map 分配和接口装箱，字段顺序固定也让编码更稳定。
type matchRequest struct {
	Cmd     string   `json:"cmd"`
	ID      int64    `json:"id"`
	Host    string   `json:"host"`
	URL     string   `json:"url"`
	Dest    string   `json:"dest"`
	Referer string   `json:"referer"`
	Method  string   `json:"method"`
	CNames  []string `json:"cnames,omitempty"`
}

// Client 是一个常驻 netsanitizer-engine serve 进程。
type Client struct {
	cmd       *exec.Cmd
	conn      net.Conn
	stdin     io.WriteCloser
	pending   map[int64]*pendingCall
	mu        sync.Mutex
	writeMu   sync.Mutex
	nextID    int64
	ipcID     atomic.Int64
	binary    atomic.Bool
	closed    atomic.Bool
	done      chan struct{}
	doneOnce  sync.Once
	log       *log.Logger
	timeout   time.Duration
	started   time.Time
	pid       int
	rules     int
	css       int
	shared    bool
	ownsProc  bool
	rulesetID string
	socket    string
	connected atomic.Bool
}

var (
	errEngineClosed       = errors.New("rust engine is closed")
	errEngineDisconnected = errors.New("rust engine disconnected")
)

// Status 是 sidecar 的运行快照，供概览页展示。
type Status struct {
	Ready             bool   `json:"ready"`
	Shared            bool   `json:"shared"`
	PID               int    `json:"pid"`
	RSSKB             int    `json:"rss_kb"`
	Rules             int    `json:"rules"`
	CSS               int    `json:"css"`
	RulesetID         string `json:"ruleset_id"`
	Uptime            string `json:"uptime"`
	CacheHits         uint64 `json:"cache_hits"`
	CacheMisses       uint64 `json:"cache_misses"`
	CacheEntries      uint64 `json:"cache_entries"`
	FallbackCand      uint64 `json:"fallback_candidates"`
	RegexCompiled     uint64 `json:"regex_compiled"`
	QueueDepth        uint64 `json:"queue_depth"`
	CacheBaseHits     uint64 `json:"cache_base_hits"`
	CacheEvictions    uint64 `json:"cache_evictions"`
	CacheHitAvgNS     uint64 `json:"cache_hit_avg_ns"`
	MatchOps          uint64 `json:"match_ops"`
	MatchAvgNS        uint64 `json:"match_avg_ns"`
	MatchP50NS        uint64 `json:"match_p50_ns"`
	MatchP95NS        uint64 `json:"match_p95_ns"`
	MatchP99NS        uint64 `json:"match_p99_ns"`
	CandidatesTotal   uint64 `json:"candidates_total"`
	RulesEvaluated    uint64 `json:"rules_evaluated"`
	FallbackUnindexed uint64 `json:"fallback_unindexed"`
}

// Start 启动 sidecar 并等待 ping 成功。启动失败时返回错误，不留下子进程。
func Start(cfg Config) (*Client, error) {
	if cfg.Bin == "" {
		return nil, errors.New("rust engine binary is empty")
	}
	if cfg.RulesDir == "" {
		return nil, errors.New("rust engine rules dir is empty")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = 15 * time.Second
	}
	if cfg.Mode == "" {
		cfg.Mode = "shadow"
	}
	if cfg.Level == "" {
		cfg.Level = "standard"
	}
	if cfg.Threshold <= 0 {
		cfg.Threshold = 0.85
	}
	if cfg.Socket != "" {
		c, err := startSocket(cfg)
		if err == nil {
			return c, nil
		}
		logger := cfg.Logger
		if logger == nil {
			logger = log.Default()
		}
		logger.Printf("shared rust engine unavailable: %v; falling back to private sidecar", err)
		cfg.Socket = ""
	}

	args := []string{"serve", "--rules", cfg.RulesDir, "--mode", cfg.Mode}
	if cfg.RulesetMeta != "" {
		args = append(args, "--ruleset-meta", cfg.RulesetMeta)
	}
	if cfg.Sites != "" {
		args = append(args, "--sites", cfg.Sites)
	}
	if cfg.Custom != "" {
		args = append(args, "--custom", cfg.Custom)
	}
	if cfg.Level != "" {
		args = append(args, "--level", cfg.Level)
	}
	if cfg.SiteSpec != "" {
		args = append(args, "--site-spec", cfg.SiteSpec)
	}
	if cfg.SiteModes != "" {
		args = append(args, "--site-modes", cfg.SiteModes)
	}
	if cfg.Model != "" {
		args = append(args, "--model", cfg.Model)
	}
	args = append(args, "--threshold", fmt.Sprintf("%.4f", cfg.Threshold))

	cmd := exec.Command(cfg.Bin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	cmd.Stderr = &lineWriter{log: logger, prefix: "[rust-engine] "}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	c := &Client{
		cmd:      cmd,
		stdin:    stdin,
		pending:  make(map[int64]*pendingCall),
		done:     make(chan struct{}),
		log:      logger,
		timeout:  cfg.Timeout,
		started:  time.Now(),
		pid:      cmd.Process.Pid,
		ownsProc: true,
	}
	go c.readLoop(stdout)
	go func() {
		err := cmd.Wait()
		if err != nil && !c.closed.Load() {
			c.log.Printf("rust engine exited: %v", err)
		}
		c.finish()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), cfg.StartTimeout)
	defer cancel()
	// 可选二进制 IPC：老引擎会返回 unknown cmd，继续走 JSONL 即可。
	var ipc struct {
		Binary bool `json:"binary"`
	}
	if err := c.call(ctx, map[string]any{"cmd": "ipc", "binary": true}, cfg.StartTimeout, &ipc); err == nil && ipc.Binary {
		logger.Printf("rust engine ipc: binary")
	}
	var pong struct {
		Pong      bool   `json:"pong"`
		Rules     int    `json:"rules"`
		CSS       int    `json:"css"`
		RulesetID string `json:"ruleset_id"`
	}
	if err := c.call(ctx, map[string]any{"cmd": "ping"}, cfg.StartTimeout, &pong); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("ping rust engine: %w", err)
	}
	c.rules = pong.Rules
	c.css = pong.CSS
	c.rulesetID = pong.RulesetID
	logger.Printf("rust engine ready: rules=%d css=%d ruleset=%s", pong.Rules, pong.CSS, pong.RulesetID)

	// 预热：Rust 的正则/语义索引是惰性构建的，首个线上请求很容易超过主引擎预算而回退 Go。
	// 在启动阶段用较长预算跑一轮 match/css/rewrite，把冷启动成本留在 Start 里。
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 3*time.Second)
	warmStart := time.Now()
	for _, u := range []string{
		"https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
		"https://www.bilibili.com/",
		"https://example.com/",
	} {
		_ = c.call(warmCtx, map[string]any{
			"cmd": "match", "host": hostOf(u), "url": u, "dest": "script",
			"referer": "https://example.com/", "method": "GET",
		}, 3*time.Second, nil)
	}
	_ = c.call(warmCtx, map[string]any{"cmd": "css", "host": "www.bilibili.com", "max_bytes": 262144}, 3*time.Second, nil)
	_ = c.call(warmCtx, map[string]any{"cmd": "rewrite", "host": "www.bilibili.com", "body": `{"code":0,"data":{"list":[{"id":1,"is_ad":true,"title":"ad"}]}}`}, 3*time.Second, nil)
	warmCancel()
	logger.Printf("rust engine warmed in %s", time.Since(warmStart).Round(time.Millisecond))
	return c, nil
}

// startSocket 连接共享 sidecar。init 在 Go 实例之前启动一个 netsanitizer-engine，
// 所有实例通过 /tmp/netsanitizer-engine.sock 复用它；连接失败时由调用方回退到
// 每实例自带 sidecar，保证单实例安装也能工作。
func startSocket(cfg Config) (*Client, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	// init 先起共享 sidecar，再由 netsanitizerd 连接；但引擎要用 mmap 加载二十多万条
	// 规则，socket 出现在规则装载完成之后。原来的 3 秒上限会让 netsanitizerd 抢跑失败，
	// 转而去 exec 一份私有 sidecar（各自占 500MB+ 内存，规则也解析两遍）。
	// 这里改成“等共享 socket 出现”：文件还不存在就给 12 秒，已存在但连不上给 6 秒。
	wait := 6 * time.Second
	if _, statErr := os.Stat(cfg.Socket); statErr != nil {
		wait = 12 * time.Second
	}
	if cfg.StartTimeout > wait {
		wait = cfg.StartTimeout
	}
	deadline := time.Now().Add(wait)
	var conn net.Conn
	var err error
	for {
		conn, err = net.DialTimeout("unix", cfg.Socket, 300*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("connect shared rust engine %s: %w", cfg.Socket, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	c := &Client{
		conn:    conn,
		stdin:   conn,
		pending: make(map[int64]*pendingCall),
		done:    make(chan struct{}),
		log:     logger,
		timeout: cfg.Timeout,
		started: time.Now(),
		shared:  true,
		socket:  cfg.Socket,
	}
	c.connected.Store(true)
	go c.readLoop(conn)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.StartTimeout)
	defer cancel()
	var ipc struct {
		Binary bool `json:"binary"`
	}
	if err := c.call(ctx, map[string]any{"cmd": "ipc", "binary": true}, cfg.StartTimeout, &ipc); err == nil && ipc.Binary {
		logger.Printf("rust engine ipc: binary (shared)")
	}
	var pong struct {
		Pong      bool   `json:"pong"`
		Rules     int    `json:"rules"`
		CSS       int    `json:"css"`
		PID       int    `json:"pid"`
		RulesetID string `json:"ruleset_id"`
	}
	if err := c.call(ctx, map[string]any{"cmd": "ping"}, cfg.StartTimeout, &pong); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("ping shared rust engine: %w", err)
	}
	c.rules = pong.Rules
	c.css = pong.CSS
	c.pid = pong.PID
	c.rulesetID = pong.RulesetID
	logger.Printf("rust engine ready: shared socket=%s pid=%d rules=%d css=%d ruleset=%s", cfg.Socket, pong.PID, pong.Rules, pong.CSS, pong.RulesetID)

	warmCtx, warmCancel := context.WithTimeout(context.Background(), 3*time.Second)
	warmStart := time.Now()
	for _, u := range []string{
		"https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
		"https://www.bilibili.com/",
		"https://example.com/",
	} {
		_ = c.call(warmCtx, map[string]any{
			"cmd": "match", "host": hostOf(u), "url": u, "dest": "script",
			"referer": "https://example.com/", "method": "GET",
		}, 3*time.Second, nil)
	}
	_ = c.call(warmCtx, map[string]any{"cmd": "css", "host": "www.bilibili.com", "max_bytes": 262144}, 3*time.Second, nil)
	_ = c.call(warmCtx, map[string]any{"cmd": "rewrite", "host": "www.bilibili.com", "body": `{"code":0,"data":{"list":[{"id":1,"is_ad":true,"title":"ad"}]}}`}, 3*time.Second, nil)
	warmCancel()
	logger.Printf("rust engine warmed in %s", time.Since(warmStart).Round(time.Millisecond))
	return c, nil
}

func hostOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexByte(raw, '/'); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

// Ready 返回 sidecar 是否仍在运行；不读 /proc，适合每请求快速判断。
func (c *Client) Ready() bool {
	return c != nil && !c.closed.Load() && (!c.shared || c.connected.Load())
}

// Status 返回 sidecar 的进程与规则概况；不发起 ping，避免概览轮询干扰请求。
func (c *Client) Status() Status {
	if c == nil {
		return Status{}
	}
	c.mu.Lock()
	pid := c.pid
	st := Status{
		Ready:     c.Ready(),
		Shared:    c.shared,
		PID:       pid,
		Rules:     c.rules,
		CSS:       c.css,
		RulesetID: c.rulesetID,
	}
	if !c.started.IsZero() {
		st.Uptime = time.Since(c.started).Round(time.Second).String()
	}
	c.mu.Unlock()
	if pid == 0 {
		return Status{}
	}
	st.RSSKB = procRSSKB(pid)
	// 概览轮询才取一次运行计数；100ms 预算，引擎繁忙时宁可不显示也不拖慢接口。
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var live struct {
		CacheHits         uint64 `json:"cache_hits"`
		CacheMisses       uint64 `json:"cache_misses"`
		CacheEntries      uint64 `json:"cache_entries"`
		FallbackCand      uint64 `json:"fallback_candidates"`
		RegexCompiled     uint64 `json:"regex_compiled"`
		QueueDepth        uint64 `json:"queue_depth"`
		CacheBaseHits     uint64 `json:"cache_base_hits"`
		CacheEvictions    uint64 `json:"cache_evictions"`
		CacheHitAvgNS     uint64 `json:"cache_hit_avg_ns"`
		MatchOps          uint64 `json:"match_ops"`
		MatchAvgNS        uint64 `json:"match_avg_ns"`
		MatchP50NS        uint64 `json:"match_p50_ns"`
		MatchP95NS        uint64 `json:"match_p95_ns"`
		MatchP99NS        uint64 `json:"match_p99_ns"`
		CandidatesTotal   uint64 `json:"candidates_total"`
		RulesEvaluated    uint64 `json:"rules_evaluated"`
		FallbackUnindexed uint64 `json:"fallback_unindexed"`
	}
	if err := c.call(ctx, map[string]any{"cmd": "stats"}, 100*time.Millisecond, &live); err == nil {
		st.CacheHits = live.CacheHits
		st.CacheMisses = live.CacheMisses
		st.CacheEntries = live.CacheEntries
		st.FallbackCand = live.FallbackCand
		st.RegexCompiled = live.RegexCompiled
		st.QueueDepth = live.QueueDepth
		st.CacheBaseHits = live.CacheBaseHits
		st.CacheEvictions = live.CacheEvictions
		st.CacheHitAvgNS = live.CacheHitAvgNS
		st.MatchOps = live.MatchOps
		st.MatchAvgNS = live.MatchAvgNS
		st.MatchP50NS = live.MatchP50NS
		st.MatchP95NS = live.MatchP95NS
		st.MatchP99NS = live.MatchP99NS
		st.CandidatesTotal = live.CandidatesTotal
		st.RulesEvaluated = live.RulesEvaluated
		st.FallbackUnindexed = live.FallbackUnindexed
	}
	return st
}

func procRSSKB(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, _ := strconv.Atoi(f[1])
				return n
			}
		}
	}
	return 0
}

func (c *Client) readLoop(out io.Reader) {
	defer c.finish()
	r := bufio.NewReaderSize(out, 64*1024)
	for {
		var line []byte
		var err error
		if c.binary.Load() {
			line, err = rustipc.ReadFrame(r, rustipc.MaxFrame)
		} else {
			line, err = rustipc.ReadLine(r, rustipc.MaxLine)
		}
		if len(line) > 0 {
			var resp response
			if jerr := json.Unmarshal(line, &resp); jerr != nil {
				c.log.Printf("rust engine bad response: %v", jerr)
			} else {
				if resp.ID == c.ipcID.Load() && resp.OK {
					// 先切换协议，再唤醒等待 ipc 结果的调用方。
					c.binary.Store(true)
				}
				if ch, ok := c.take(resp.ID); ok {
					perr := responseError(resp)
					if perr == nil && ch.out != nil && len(resp.Result) > 0 {
						if uerr := json.Unmarshal(resp.Result, ch.out); uerr != nil {
							perr = uerr
						}
					}
					ch.ch <- callResult{err: perr}
				}
			}
		}
		if err != nil {
			// 共享 socket 断开后继续重连；否则下一个请求会永久落到 Go 内置规则。
			if c.shared && !c.closed.Load() {
				nr, rerr := c.reconnect()
				if rerr == nil {
					r = nr
					continue
				}
				c.log.Printf("rust engine reconnect stopped: %v", rerr)
			}
			return
		}
	}
}

type handshakeInfo struct {
	pid       int
	rules     int
	css       int
	rulesetID string
	binary    bool
}

func readResponseForID(r *bufio.Reader, id int64) (response, error) {
	for i := 0; i < 8; i++ {
		line, err := rustipc.ReadLine(r, rustipc.MaxLine)
		if err != nil {
			return response{}, err
		}
		var resp response
		if err := json.Unmarshal(line, &resp); err != nil {
			continue
		}
		if resp.ID == id {
			return resp, nil
		}
	}
	return response{}, fmt.Errorf("rust engine handshake response id %d not found", id)
}

func (c *Client) handshake(conn net.Conn, r *bufio.Reader) (handshakeInfo, error) {
	var info handshakeInfo
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return info, err
	}
	defer conn.SetDeadline(time.Time{})

	pingID := atomic.AddInt64(&c.nextID, 1)
	body, err := json.Marshal(map[string]any{"cmd": "ping", "id": pingID})
	if err != nil {
		return info, err
	}
	if _, err := conn.Write(append(body, '\n')); err != nil {
		return info, err
	}
	resp, err := readResponseForID(r, pingID)
	if err != nil {
		return info, err
	}
	if err := responseError(resp); err != nil {
		return info, err
	}
	var pong struct {
		Pong      bool   `json:"pong"`
		Rules     int    `json:"rules"`
		CSS       int    `json:"css"`
		PID       int    `json:"pid"`
		RulesetID string `json:"ruleset_id"`
	}
	if err := json.Unmarshal(resp.Result, &pong); err != nil {
		return info, err
	}
	info.pid = pong.PID
	info.rules = pong.Rules
	info.css = pong.CSS
	info.rulesetID = pong.RulesetID

	ipcID := atomic.AddInt64(&c.nextID, 1)
	body, err = json.Marshal(map[string]any{"cmd": "ipc", "binary": true, "id": ipcID})
	if err != nil {
		return info, err
	}
	if _, err := conn.Write(append(body, '\n')); err != nil {
		return info, err
	}
	resp, err = readResponseForID(r, ipcID)
	if err != nil {
		return info, err
	}
	if resp.OK {
		var ipc struct {
			Binary bool `json:"binary"`
		}
		if err := json.Unmarshal(resp.Result, &ipc); err == nil {
			info.binary = ipc.Binary
		}
	}
	return info, nil
}

func (c *Client) reconnect() (*bufio.Reader, error) {
	c.connected.Store(false)
	c.failPending(errEngineDisconnected)

	c.writeMu.Lock()
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.binary.Store(false)
	c.writeMu.Unlock()
	c.ipcID.Store(0)
	c.log.Printf("rust engine disconnected; reconnecting socket=%s", c.socket)

	backoff := 100 * time.Millisecond
	lastLog := time.Time{}
	for !c.closed.Load() {
		conn, err := net.DialTimeout("unix", c.socket, 300*time.Millisecond)
		if err == nil {
			r := bufio.NewReaderSize(conn, 64*1024)
			info, herr := c.handshake(conn, r)
			if herr == nil {
				c.writeMu.Lock()
				if c.closed.Load() {
					c.writeMu.Unlock()
					_ = conn.Close()
					return nil, errEngineClosed
				}
				c.mu.Lock()
				c.pid = info.pid
				c.rules = info.rules
				c.css = info.css
				c.rulesetID = info.rulesetID
				c.started = time.Now()
				c.mu.Unlock()
				c.conn = conn
				c.stdin = conn
				c.binary.Store(info.binary)
				c.connected.Store(true)
				c.writeMu.Unlock()
				c.log.Printf("rust engine reconnected: socket=%s pid=%d rules=%d css=%d ruleset=%s",
					c.socket, info.pid, info.rules, info.css, info.rulesetID)
				return r, nil
			}
			_ = conn.Close()
			err = herr
		}
		if time.Since(lastLog) >= 5*time.Second {
			c.log.Printf("rust engine reconnect waiting: %v", err)
			lastLog = time.Now()
		}
		time.Sleep(backoff)
		if backoff < 2*time.Second {
			backoff *= 2
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
		}
	}
	return nil, errEngineClosed
}

func responseError(r response) error {
	if r.OK {
		return nil
	}
	if r.Error == "" {
		return errors.New("rust engine returned not-ok")
	}
	return errors.New(r.Error)
}

func (c *Client) take(id int64) (*pendingCall, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pc, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	return pc, ok
}

// failPending 在共享连接断开时唤醒所有等待者，让当前请求立即走 Go 兜底；
// 不清空 done，避免 readLoop 的重连循环被误判为永久退出。
func (c *Client) failPending(err error) {
	c.mu.Lock()
	old := c.pending
	c.pending = make(map[int64]*pendingCall)
	c.mu.Unlock()
	for _, pc := range old {
		select {
		case pc.ch <- callResult{err: err}:
		default:
		}
	}
}

func (c *Client) call(ctx context.Context, req map[string]any, timeout time.Duration, out any) error {
	id := atomic.AddInt64(&c.nextID, 1)
	req["id"] = id
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	// readLoop 看到这个 id 的响应后先切二进制，再把结果交给调用方，
	// 避免调用方发出下一条请求时读循环还卡在 ReadBytes('\n')。
	return c.dispatch(ctx, id, body, timeout, out, req["cmd"] == "ipc")
}

// callMatch 走定长结构体编码，避免热路径上为每个请求分配 map。
func (c *Client) callMatch(ctx context.Context, req matchRequest, timeout time.Duration, out any) error {
	id := atomic.AddInt64(&c.nextID, 1)
	req.ID = id
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return c.dispatch(ctx, id, body, timeout, out, false)
}

// writeWithTimeout 保证 Rust 侧停止读取时不会把 Go 边缘永久卡在 Write 上。
// socket 用 SetWriteDeadline；子进程 pipe 不支持 deadline，退化成带超时的
// 异步写，超时关闭 pipe 让读循环触发重连。
func writeWithTimeout(w io.WriteCloser, p []byte, timeout time.Duration) error {
	if w == nil {
		return errEngineDisconnected
	}
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(timeout))
		_, err := w.Write(p)
		_ = d.SetWriteDeadline(time.Time{})
		return err
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.Write(p)
		done <- err
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		_ = w.Close()
		return fmt.Errorf("rust engine write timeout after %s", timeout)
	}
}

func (c *Client) dispatch(ctx context.Context, id int64, body []byte, timeout time.Duration, out any, ipc bool) error {
	if c.closed.Load() {
		return errEngineClosed
	}
	if c.shared && !c.connected.Load() {
		return errEngineDisconnected
	}
	if timeout <= 0 {
		timeout = c.timeout
	}
	pc := &pendingCall{ch: make(chan callResult, 1), out: out}
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return errEngineClosed
	}
	c.pending[id] = pc
	c.mu.Unlock()
	if ipc {
		c.ipcID.Store(id)
	}

	c.writeMu.Lock()
	if c.shared && !c.connected.Load() {
		c.writeMu.Unlock()
		c.take(id)
		return errEngineDisconnected
	}
	if c.stdin == nil {
		c.writeMu.Unlock()
		c.take(id)
		return errEngineDisconnected
	}
	var werr error
	if c.binary.Load() {
		// 一次 write 发出「4 字节长度 + body」，避免头部和正文各一次系统调用；
		// 共享 socket 上每请求少一次唤醒，吞吐敏感场景更稳。
		frame := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
		copy(frame[4:], body)
		werr = writeWithTimeout(c.stdin, frame, timeout)
	} else {
		werr = writeWithTimeout(c.stdin, append(body, '\n'), timeout)
	}
	c.writeMu.Unlock()
	if werr != nil {
		c.take(id)
		// socket 写失败说明共享连接已经不可用。只 take(id) 而不重置状态，
		// 会让 connected 永远保持 true，后续请求继续往坏 socket 写。
		// 关闭连接后由读循环触发 reconnect，期间请求会快速失败而不是挂死。
		c.connected.Store(false)
		c.ipcID.Store(0)
		c.failPending(errEngineDisconnected)
		c.writeMu.Lock()
		if c.stdin != nil {
			_ = c.stdin.Close()
			c.stdin = nil
		}
		if c.conn != nil {
			_ = c.conn.Close()
			c.conn = nil
		}
		c.writeMu.Unlock()
		return werr
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-pc.ch:
		return r.err
	case <-timer.C:
		c.take(id)
		return fmt.Errorf("rust engine timeout after %s", timeout)
	case <-c.done:
		c.take(id)
		return errors.New("rust engine exited")
	case <-ctx.Done():
		c.take(id)
		return ctx.Err()
	}
}

// ReplaceResult 是 Rust 侧 $replace / $urltransform 的正则与替换串。
type ReplaceResult struct {
	Src  string `json:"src"`
	Repl string `json:"repl"`
}

// MatchResult 是 Rust 侧 match 的返回结构。
type MatchResult struct {
	Block              bool           `json:"block"`
	Rule               string         `json:"rule"`
	Exception          bool           `json:"exception"`
	Cached             bool           `json:"cached"`
	Redirect           string         `json:"redirect"`
	Replace            *ReplaceResult `json:"replace,omitempty"`
	URLTransform       *ReplaceResult `json:"url_transform,omitempty"`
	RemoveParams       []string       `json:"remove_params"`
	RemoveCookies      []string       `json:"remove_cookies"`
	RemoveHeaders      []string       `json:"remove_headers"`
	RemoveReqHeaders   []string       `json:"remove_req_headers"`
	SetResponseHeaders []string       `json:"set_response_headers"`
	JSONPrune          []string       `json:"json_prune"`
	HLS                []string       `json:"hls"`
	CSP                string         `json:"csp"`
	Permissions        string         `json:"permissions"`
	InlineScript       bool           `json:"inline_script"`
	InlineFont         bool           `json:"inline_font"`
	StripSetCookie     bool           `json:"strip_cookie"`
	SetCookieNames     []string       `json:"set_cookie_names"`
	WebRTC             bool           `json:"webrtc"`
}

func (c *Client) Match(ctx context.Context, host, url, dest, referer, method string) (MatchResult, error) {
	return c.MatchWithAliases(ctx, host, url, dest, referer, method, nil)
}

// MatchWithAliases 把 DNS 观察到的 CNAME 链一起交给 Rust，用于匹配 host 锚点规则。
func (c *Client) MatchWithAliases(ctx context.Context, host, url, dest, referer, method string, aliases []string) (MatchResult, error) {
	return c.matchWithAliases(ctx, host, url, dest, referer, method, aliases, c.timeout)
}

// MatchWithAliasesTimeout 不创建每请求 context 计时器，直接复用客户端 timeout；
// 匹配路径 250ms 足够，能省掉高并发下 context.WithTimeout 的分配和定时器堆操作。
func (c *Client) MatchWithAliasesTimeout(host, url, dest, referer, method string, aliases []string, timeout time.Duration) (MatchResult, error) {
	return c.matchWithAliases(context.Background(), host, url, dest, referer, method, aliases, timeout)
}

func (c *Client) matchWithAliases(ctx context.Context, host, url, dest, referer, method string, aliases []string, timeout time.Duration) (MatchResult, error) {
	var r MatchResult
	req := matchRequest{
		Cmd: "match", Host: host, URL: url, Dest: dest,
		Referer: referer, Method: method, CNames: aliases,
	}
	err := c.callMatch(ctx, req, timeout, &r)
	return r, err
}

type CSSResult struct {
	Count int    `json:"count"`
	CSS   string `json:"css"`
}

func (c *Client) CSS(ctx context.Context, host string, maxBytes int) (CSSResult, error) {
	var r CSSResult
	err := c.call(ctx, map[string]any{
		"cmd": "css", "host": host, "max_bytes": maxBytes,
	}, c.timeout*3, &r)
	return r, err
}

type ExtendedResult struct {
	Count int    `json:"count"`
	JS    string `json:"js"`
}

func (c *Client) Extended(ctx context.Context, host string, maxBytes int) (ExtendedResult, error) {
	var r ExtendedResult
	err := c.call(ctx, map[string]any{
		"cmd": "extended", "host": host, "max_bytes": maxBytes,
	}, c.timeout*3, &r)
	return r, err
}

type RewriteCandidate struct {
	Path    string   `json:"path"`
	Score   float64  `json:"score"`
	Reasons []string `json:"reasons"`
	Action  string   `json:"action"`
}

type RewriteResult struct {
	Dropped    int                `json:"dropped"`
	Changed    bool               `json:"changed"`
	Body       string             `json:"body"`
	Candidates []RewriteCandidate `json:"candidates"`
	// Rust 语义主路径的扫描观测口径；缺失时保持零值，Go 侧会按 Go 引擎结果补齐。
	Scanned    int      `json:"scanned"`
	MaxScore   float64  `json:"max_score"`
	TopPath    string   `json:"top_path"`
	TopReasons []string `json:"top_reasons"`
	Threshold  float64  `json:"threshold"`
	// Skip 是 Rust 提前返回的原因（prescreen/disabled/empty/oversize/decode），
	// 空表示真正进入了评分。状态页用它区分“没扫”和“扫了没命中”。
	Skip string `json:"skip"`
}

func (c *Client) Rewrite(ctx context.Context, host string, body string) (RewriteResult, error) {
	var r RewriteResult
	err := c.call(ctx, map[string]any{
		"cmd": "rewrite", "host": host, "body": body,
	}, c.timeout*4, &r)
	return r, err
}

// DashResult 是 MPD 过滤结果。Changed 为 false 时 Body 为空，调用方保留原文。
type DashResult struct {
	Removed int    `json:"removed"`
	Changed bool   `json:"changed"`
	Body    string `json:"body"`
}

// Dash 调用 Rust 的 MPD 解析器。rules 复用 $hls 的原始 spec。
func (c *Client) Dash(ctx context.Context, body string, rules []string) (DashResult, error) {
	var r DashResult
	err := c.call(ctx, map[string]any{
		"cmd": "dash", "body": body, "rules": rules,
	}, c.timeout*12, &r)
	return r, err
}

func (c *Client) Reload(ctx context.Context) error {
	return c.call(ctx, map[string]any{"cmd": "reload"}, 10*time.Second, nil)
}

// finish 只关闭 done 一次；进程 Wait 和 socket EOF 两条路径都会到这里。
func (c *Client) finish() {
	c.closed.Store(true)
	c.connected.Store(false)
	c.doneOnce.Do(func() { close(c.done) })
}

// Close 关闭连接或自有 sidecar；共享 socket 不会杀掉别的实例正在用的进程。
func (c *Client) Close() error {
	c.finish()
	c.writeMu.Lock()
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.writeMu.Unlock()
	if c.ownsProc && c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	return nil
}

type lineWriter struct {
	log    *log.Logger
	prefix string
}

func (w *lineWriter) Write(p []byte) (int, error) {
	for _, line := range splitLines(string(p)) {
		if line != "" {
			w.log.Printf("%s%s", w.prefix, line)
		}
	}
	return len(p), nil
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
