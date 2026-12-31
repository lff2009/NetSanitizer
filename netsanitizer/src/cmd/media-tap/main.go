// netsanitizer-media-tap 是 N100 核显媒体旁路采样器（shadow）。
//
// 它只消费候选 URL/文件，用 ffmpeg 的 VAAPI 硬解做低帧率采样，输出
// “像不像广告素材”的弱结论到 JSONL；netsanitizer-dfi 只读结论作为旁路证据，
// 不把 media-tap 的分数单独用于 block。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/media"
)

var version = "0.5.0-scheduler"

type options struct {
	input      string
	host       string
	flowID     string
	spool      string
	out        string
	status     string
	db         string
	chroot     string
	ffmpeg     string
	device     string
	fps        float64
	seconds    float64
	width      int
	height     int
	maxFrames  int
	jobs       int
	gpuJobs    int
	timeout    time.Duration
	fromStart  bool
	daemon     bool
	hw         bool
	fallback   bool
	quiet      bool
	metadata   bool
	metadataKB int
	flv        bool
	audio      bool
	audioSecs  float64
	segments   bool
	dbWrite    bool
	dbMax      int
	learn      bool
}

type status struct {
	StartedAt    time.Time         `json:"started_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	Mode         string            `json:"mode"`
	Engine       string            `json:"engine"`
	Version      string            `json:"version"`
	Spool        string            `json:"spool,omitempty"`
	Output       string            `json:"output,omitempty"`
	Chroot       string            `json:"chroot,omitempty"`
	FFmpeg       string            `json:"ffmpeg,omitempty"`
	Device       string            `json:"device,omitempty"`
	Hardware     bool              `json:"hardware"`
	Fingerprints int               `json:"fingerprints"`
	Jobs         uint64            `json:"jobs"`
	OK           uint64            `json:"ok"`
	Failed       uint64            `json:"failed"`
	HWOK         uint64            `json:"hw_ok"`
	CPUOK        uint64            `json:"cpu_ok"`
	CPUFallback  uint64            `json:"cpu_fallback"`
	HWSkipped    uint64            `json:"hw_skipped"`
	HWFail       map[string]uint64 `json:"hw_fail,omitempty"`
	Metadata     uint64            `json:"metadata"`
	Unsupported  uint64            `json:"unsupported"`
	HighJobs     uint64            `json:"high_jobs"`
	LowJobs      uint64            `json:"low_jobs"`
	Dropped      uint64            `json:"dropped,omitempty"`
	QueueHigh    int               `json:"queue_high"`
	QueueLow     int               `json:"queue_low"`
	GPUJobs      int               `json:"gpu_jobs"`
	GPUBusy      int               `json:"gpu_busy"`
	GPUWaitMS    uint64            `json:"gpu_wait_ms,omitempty"`
	Deduped      uint64            `json:"deduped"`
	FLVStructure uint64            `json:"flv_structure"`
	AudioOK      uint64            `json:"audio_ok"`
	Learned      uint64            `json:"learned"`
	LearnDrop    uint64            `json:"learn_dropped,omitempty"`
	LastPriority int               `json:"last_priority,omitempty"`
	LastHost     string            `json:"last_host,omitempty"`
	LastVerdict  string            `json:"last_verdict,omitempty"`
	LastCodec    string            `json:"last_codec,omitempty"`
	LastScore    int               `json:"last_score"`
	LastError    string            `json:"last_error,omitempty"`
}

type tap struct {
	cfg           options
	log           *log.Logger
	db            *media.DB
	mu            sync.Mutex
	statusWriteMu sync.Mutex
	st            status
	recordMu      sync.Mutex
	seenMu        sync.Mutex
	seen          map[string]time.Time

	hwGate  hardwareGate
	hwSlots chan struct{}
	highQ   chan media.Candidate
	lowQ    chan media.Candidate

	// 探测与时长结果缓存：同一路流会被不同优先级的候选重复登记，
	// 缓存能省掉重复的 Range 探测和 ffprobe/chroot 启动。
	cacheMu sync.Mutex
	cache   map[string]cachedMedia
	client  *http.Client
}

// cachedMedia 记录一路流的探测结论。
type cachedMedia struct {
	durMS   int64
	ranged  bool
	checked time.Time
}

const cacheTTL = 15 * time.Minute
const cacheMax = 800

func main() {
	var o options
	flag.StringVar(&o.input, "input", "", "single media file/URL")
	flag.StringVar(&o.host, "host", "", "host for single input")
	flag.StringVar(&o.flowID, "flow-id", "", "flow id for single input")
	flag.StringVar(&o.spool, "spool", "/tmp/netsanitizer-media/candidates.jsonl", "candidate JSONL spool")
	flag.StringVar(&o.out, "out", "/tmp/netsanitizer-media/verdicts.jsonl", "evidence JSONL")
	flag.StringVar(&o.status, "status", "/tmp/netsanitizer-media/status.json", "status JSON")
	flag.StringVar(&o.db, "db", "/etc/netsanitizer/media-fingerprints.jsonl", "known fingerprint DB (JSONL)")
	flag.StringVar(&o.chroot, "chroot", "/opt/alpine", "Alpine chroot for ffmpeg (empty=host)")
	flag.StringVar(&o.ffmpeg, "ffmpeg", "/usr/bin/ffmpeg", "ffmpeg path inside chroot")
	flag.StringVar(&o.device, "device", "/dev/dri/renderD128", "VA-API render node")
	flag.Float64Var(&o.fps, "fps", 2, "sample frames per second")
	flag.Float64Var(&o.seconds, "seconds", 4, "max seconds to sample")
	flag.IntVar(&o.width, "width", 160, "sample width")
	flag.IntVar(&o.height, "height", 90, "sample height")
	flag.IntVar(&o.maxFrames, "max-frames", 12, "max frames per job")
	flag.IntVar(&o.jobs, "jobs", 2, "max concurrent media jobs")
	flag.IntVar(&o.gpuJobs, "gpu-jobs", 1, "max concurrent VA-API decoders (independent of CPU jobs)")
	flag.DurationVar(&o.timeout, "timeout", 25*time.Second, "per job timeout")
	flag.BoolVar(&o.fromStart, "from-start", false, "read existing spool from beginning")
	flag.BoolVar(&o.daemon, "daemon", false, "tail spool continuously")
	flag.BoolVar(&o.hw, "hw", true, "try VA-API hardware decode")
	flag.BoolVar(&o.fallback, "fallback", true, "fallback to software decode")
	flag.BoolVar(&o.quiet, "quiet", false, "suppress stderr logs")
	flag.BoolVar(&o.metadata, "metadata-probe", true, "read MP4 container metadata before ffmpeg")
	flag.IntVar(&o.metadataKB, "metadata-kb", 256, "metadata probe prefix size (KiB)")
	flag.BoolVar(&o.flv, "flv-structure", true, "parse FLV tag structure before ffmpeg")
	flag.BoolVar(&o.audio, "audio", true, "analyze audio envelope")
	flag.Float64Var(&o.audioSecs, "audio-seconds", 8, "max seconds of audio to analyze")
	flag.BoolVar(&o.segments, "segments", true, "sample start/mid/end of long media")
	flag.BoolVar(&o.dbWrite, "db-write", true, "sediment confirmed ad fingerprints into -db")
	flag.IntVar(&o.dbMax, "db-max", media.DefaultDBMaxEntries, "max fingerprint entries before refusing to learn")
	flag.BoolVar(&o.learn, "learn", false, "treat every sampled candidate as confirmed ad (manual seeding only)")
	flag.Parse()
	if o.fps <= 0 || o.fps > 10 {
		o.fps = 2
	}
	if o.seconds <= 0 || o.seconds > 30 {
		o.seconds = 4
	}
	if o.width < 32 || o.width > 640 {
		o.width = 160
	}
	if o.height < 18 || o.height > 360 {
		o.height = 90
	}
	if o.jobs < 1 || o.jobs > 4 {
		o.jobs = 2
	}
	if o.gpuJobs < 1 || o.gpuJobs > 2 {
		o.gpuJobs = 1
	}
	if o.gpuJobs > o.jobs {
		o.gpuJobs = o.jobs
	}
	if o.timeout < 5*time.Second || o.timeout > 60*time.Second {
		o.timeout = 25 * time.Second
	}
	if o.metadataKB < 32 || o.metadataKB > 2048 {
		o.metadataKB = 256
	}
	if o.audioSecs < 1 || o.audioSecs > 20 {
		o.audioSecs = 8
	}
	if o.flowID == "" && o.host != "" {
		o.flowID = ""
	}
	logger := log.New(os.Stderr, "[media-tap] ", log.LstdFlags)
	if o.quiet {
		logger.SetOutput(io.Discard)
	}
	t := &tap{
		cfg: o, log: logger,
		db:      media.NewDB(o.db),
		seen:    map[string]time.Time{},
		cache:   map[string]cachedMedia{},
		hwSlots: make(chan struct{}, o.gpuJobs),
		client: &http.Client{
			Timeout: o.timeout,
			Transport: &http.Transport{
				// 探测/尾段探测复用同一条 TLS 连接，省掉一次握手。
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		st: status{
			StartedAt: time.Now(), Engine: media.EngineName, Version: version,
			Mode: media.ModeShadow, Spool: o.spool, Output: o.out, Chroot: o.chroot, FFmpeg: o.ffmpeg, Device: o.device, Hardware: o.hw,
			Fingerprints: 0, GPUJobs: o.gpuJobs,
		},
	}
	t.st.Fingerprints = t.db.Count()
	if o.dbWrite {
		t.db.SetMax(o.dbMax)
	}
	if o.daemon {
		t.st.Mode = "shadow-daemon"
		if err := t.runDaemon(); err != nil {
			logger.Fatalf("daemon: %v", err)
		}
		return
	}
	if o.input == "" {
		logger.Fatal("-input or -daemon required")
	}
	c := media.Candidate{ID: shortID(), FlowID: o.flowID, Host: o.host, URL: o.input}
	e, err := t.process(c)
	if err != nil {
		logger.Fatalf("media: %v", err)
	}
	if b, err := json.MarshalIndent(e, "", "  "); err == nil {
		fmt.Println(string(b))
	}
	if o.out != "" {
		_ = media.WriteAppend(o.out, e)
	}
}

func (t *tap) runDaemon() error {
	if err := os.MkdirAll(filepath.Dir(t.cfg.out), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(t.cfg.status), 0o755); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// 双队列：清单/广告特征走 high，普通视频与直播走 low。worker 先取 high，
	// 避免直播长流把高价值候选堵在后面。
	high := make(chan media.Candidate, t.cfg.jobs*2)
	low := make(chan media.Candidate, t.cfg.jobs*4)
	t.highQ, t.lowQ = high, low
	var wg sync.WaitGroup
	for i := 0; i < t.cfg.jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				var c media.Candidate
				var ok bool
				select {
				case c, ok = <-high:
				default:
					select {
					case c, ok = <-high:
					case c, ok = <-low:
					}
				}
				if !ok {
					return
				}
				if _, err := t.process(c); err != nil {
					t.log.Printf("job %s: %v", c.Host, err)
					t.updateStatus(func(st *status) { st.Failed++ })
				}
				t.writeStatus()
			}
		}()
	}
	t.writeStatus()
	if err := t.tail(ctx, high, low); err != nil && !errors.Is(err, context.Canceled) {
		close(high)
		close(low)
		wg.Wait()
		return err
	}
	close(high)
	close(low)
	wg.Wait()
	t.writeStatus()
	return nil
}

func (t *tap) tail(ctx context.Context, high, low chan<- media.Candidate) error {
	var f *os.File
	open := func() error {
		var nf *os.File
		var err error
		nf, err = os.Open(t.cfg.spool)
		if err != nil {
			return err
		}
		f = nf
		return nil
	}
	if err := open(); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		// 先等生产者创建 spool，不因为启动顺序而退出。
		for f == nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
			_ = open()
		}
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	// 记录已读位置。EOF 后直接对 *os.File 再 Read，不再经过 bufio：
	// bufio 在 EOF 之后继续返回缓冲状态，长时间空闲后新追加的行会读不到
	// （线上表现为 spool 一直在涨、jobs 却停住）。
	var pos int64
	if !t.cfg.fromStart {
		if st, err := f.Stat(); err == nil {
			pos = st.Size()
			_, _ = f.Seek(pos, io.SeekStart)
		}
	}
	var pending []byte
	chunk := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, rerr := f.Read(chunk)
		if n > 0 {
			pos += int64(n)
			pending = append(pending, chunk[:n]...)
			for {
				i := bytes.IndexByte(pending, '\n')
				if i < 0 {
					break
				}
				line := pending[:i]
				pending = pending[i+1:]
				if err := t.dispatchLine(ctx, line, high, low); err != nil {
					return err
				}
			}
			// 防御超长/半截行把内存撑大。
			if len(pending) > 4<<20 {
				pending = pending[:0]
			}
			continue
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}
		// 支持 logrotate/替换：inode 变了或文件变小，就从头重读。
		rotate := false
		if st, err := os.Stat(t.cfg.spool); err != nil {
			rotate = true
		} else if fst, err := f.Stat(); err == nil {
			if !os.SameFile(fst, st) || st.Size() < pos {
				rotate = true
			}
		}
		if rotate {
			_ = f.Close()
			f = nil
			pending = pending[:0]
			if err := open(); err != nil {
				time.Sleep(time.Second)
				continue
			}
			pos = 0
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// dispatchLine 把一行候选 JSON 送去 high/low 队列，并按优先级做去重冷却。
func (t *tap) dispatchLine(ctx context.Context, raw []byte, high, low chan<- media.Candidate) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	var c media.Candidate
	if json.Unmarshal(raw, &c) != nil || c.URL == "" {
		return nil
	}
	if !t.claim(candidateKey(c), c.Priority, time.Now()) {
		t.updateStatus(func(st *status) { st.Deduped++ })
		return nil
	}
	queued, isHigh := enqueueMediaCandidate(ctx, c, high, low)
	t.updateStatus(func(st *status) {
		if isHigh {
			st.HighJobs++
		} else {
			st.LowJobs++
		}
		if queued {
			st.Jobs++
		} else if ctx.Err() == nil {
			st.Dropped++
		}
	})
	return nil
}

func (t *tap) claim(key string, prio int, now time.Time) bool {
	if key == "" {
		return true
	}
	key = key + "|" + strconv.Itoa(prio)
	cd := tapCooldown(prio)
	t.seenMu.Lock()
	defer t.seenMu.Unlock()
	if last, ok := t.seen[key]; ok && now.Sub(last) < cd {
		return false
	}
	t.seen[key] = now
	if len(t.seen) > 8192 {
		for k, v := range t.seen {
			if now.Sub(v) > 45*time.Minute {
				delete(t.seen, k)
			}
		}
	}
	return true
}

// tapCooldown 与 mitm 侧保持一致：高优先级冷却短，直播长流 45 分钟。
func tapCooldown(prio int) time.Duration {
	switch prio {
	case 3:
		return 2 * time.Minute
	case 2:
		return 5 * time.Minute
	case 1:
		return 10 * time.Minute
	default:
		return 45 * time.Minute
	}
}

// probeMetadata 只拉取 MP4 前缀，不下载正片。Range 请求加上专用头，
// MITM 会忽略该请求，避免媒体旁路自己触发新的候选形成回环。
// 返回的 ranged 表示服务端真的支持 Range（206）：只有支持 Range 才能按时间轴
// seek 采样中段/尾段，否则 -ss 会从头顺序读取，等于白下整段。
func (t *tap) probeMetadata(ctx context.Context, c media.Candidate, rangeSpec string) ([]byte, string, int64, bool, error) {
	limit := t.cfg.metadataKB * 1024
	client := t.client
	if client == nil {
		client = &http.Client{Timeout: t.cfg.timeout}
	}
	uas := []string{
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"", // 有些 CDN 只放行不带 UA 的请求
	}
	var lastStatus int
	for _, ua := range uas {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
		if err != nil {
			return nil, "", 0, false, err
		}
		req.Header.Set("Range", rangeSpec)
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("X-NS-Media-Probe", "1")
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		} else {
			req.Header.Set("User-Agent", "")
		}
		if c.Referer != "" {
			req.Header.Set("Referer", c.Referer)
		}
		if c.Cookie != "" {
			req.Header.Set("Cookie", c.Cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", 0, false, err
		}
		lastStatus = resp.StatusCode
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			resp.Body.Close()
			continue
		}
		ranged := resp.StatusCode == http.StatusPartialContent
		body, berr := io.ReadAll(io.LimitReader(resp.Body, int64(limit)))
		resp.Body.Close()
		if berr != nil {
			return nil, "", 0, false, berr
		}
		total := resp.ContentLength
		if cr := resp.Header.Get("Content-Range"); cr != "" {
			if i := strings.LastIndexByte(cr, '/'); i >= 0 && cr[i+1:] != "*" {
				if n, parseErr := strconv.ParseInt(cr[i+1:], 10, 64); parseErr == nil {
					total = n
					ranged = true
				}
			}
		}
		ct := resp.Header.Get("Content-Type")
		if ct == "" {
			ct = c.ContentType
		}
		return body, ct, total, ranged, nil
	}
	return nil, "", 0, false, fmt.Errorf("metadata probe status %d", lastStatus)
}

func (t *tap) metadataEvidence(c media.Candidate, host string, now time.Time, body []byte, ct string, total int64) (media.Evidence, bool) {
	if len(body) < 12 {
		return media.Evidence{}, false
	}
	if ct == "" {
		ct = c.ContentType
	}
	limit := t.cfg.metadataKB * 1024
	me := media.InspectMediaHeader(c.URL, ct, body)
	if me.Codec == "" {
		t.log.Printf("metadata probe %s: no codec len=%d total=%d ct=%s", host, len(body), total, ct)
	}
	if me.Codec != "bvc2" && !me.MetadataOnly && total > int64(limit) {
		// moov 在文件尾（非 faststart）时，头部拿不到 stsd；补拉最后一段。
		ctx, cancel := context.WithTimeout(context.Background(), t.cfg.timeout)
		defer cancel()
		tail, _, _, _, tailErr := t.probeMetadata(ctx, c, fmt.Sprintf("bytes=%d-%d", total-int64(limit), total-1))
		if tailErr == nil && len(tail) >= 12 {
			if te := media.InspectMediaHeader(c.URL, ct, tail); te.Codec == "bvc2" || te.MetadataOnly {
				me = te
			}
		}
	}
	if me.Codec != "bvc2" && !me.MetadataOnly {
		return media.Evidence{}, false
	}
	me.ID = c.ID
	me.FlowID = c.FlowID
	me.Host = host
	me.ContentType = ct
	me.Source = "media-tap-metadata"
	me.Engine = media.EngineName
	me.Mode = media.ModeShadow
	me.CapturedAt = now
	me.Frames = 0
	me.Hardware = false
	me.Error = ""
	me.Reasons = append(me.Reasons, "media-tap:metadata-preflight")
	// 元数据只是弱证据；即使容器内有 ad 标记，也不能让 media-tap 单独阻断。
	if me.Score > 79 {
		me.Score = 79
	}
	if media.IsAdSlotHost(host) {
		// 精确广告位端点（*-ad.qznovelvod.com / *-ad-sign.byteimg.com）：
		// 加密素材解码不出画面，但 host 命名本身就是“这是广告位”的服务端声明。
		// 这里给 ad 结论，不直接拦截（Mode 仍是 shadow），交给 DFI 的窄广告
		// host 路径或内容域保护做最终仲裁。
		me.Verdict, me.Action = "ad", "suspect"
		me.Confidence = 85
		me.Reasons = append(me.Reasons, "media-tap:ad-slot-host")
	} else if me.Verdict == "ad" {
		me.Verdict, me.Action = "suspect", "suspect"
	}
	return me, true
}

func (t *tap) process(c media.Candidate) (media.Evidence, error) {
	now := time.Now()
	host := media.NormalizeHost(c.Host)
	if host == "" {
		if u, err := url.Parse(c.URL); err == nil {
			host = media.NormalizeHost(u.Host)
		}
	}
	if c.ID == "" {
		c.ID = shortID()
	}
	t.updateStatus(func(st *status) {
		st.LastHost = host
		st.LastPriority = c.Priority
	})
	e := media.Evidence{
		ID: c.ID, FlowID: c.FlowID, Host: host,
		URL: redactURL(c.URL), ContentType: c.ContentType,
		CapturedAt: now, Engine: media.EngineName, Mode: media.ModeShadow,
		Width: t.cfg.width, Height: t.cfg.height, DurationMS: int64(t.cfg.seconds * 1000),
	}
	// 前缀只拉一次：MP4 元数据和 FLV tag 结构共用，避免同一 URL 拉两次。
	var prefix []byte
	var prefixCT string
	var prefixTotal int64
	var prefixRanged bool
	if t.cfg.metadata || t.cfg.flv {
		ctx, cancel := context.WithTimeout(context.Background(), t.cfg.timeout)
		limit := t.cfg.metadataKB * 1024
		var perr error
		prefix, prefixCT, prefixTotal, prefixRanged, perr = t.probeMetadata(ctx, c, fmt.Sprintf("bytes=0-%d", limit-1))
		cancel()
		if perr != nil {
			t.log.Printf("media probe %s: err=%v", host, perr)
		}
	}
	if t.cfg.metadata {
		if me, ok := t.metadataEvidence(c, host, now, prefix, prefixCT, prefixTotal); ok {
			t.updateStatus(func(st *status) {
				st.Metadata++
				st.Unsupported++
			})
			if a, aok := t.audioProbe(c); aok {
				me.Audio = &a
				t.updateStatus(func(st *status) { st.AudioOK++ })
				if add, ar := media.ScoreAudio(&a); add > 0 {
					me.Score += add
					me.Reasons = append(me.Reasons, ar...)
					if me.Score > 79 {
						me.Score = 79
					}
				}
			}
			t.updateStatus(func(st *status) {
				if me.Encrypted {
					st.LastVerdict = "encrypted-metadata"
				} else {
					st.LastVerdict = "bvc2-metadata"
				}
				st.LastCodec = me.Codec
				st.LastScore = me.Score
				st.LastError = ""
			})
			t.log.Printf("metadata ok %s: codec=%s encrypted=%v duration=%dms hint=%s",
				host, me.Codec, me.Encrypted, me.DurationMS, me.Kind)
			t.record(me)
			return me, nil
		}
	}
	// FLV 结构证据：不依赖解码。BVC2/加密流在这里改判为 unknown+结构，
	// 不再交给 ffmpeg 去撞 "No start code is found"。
	var st *media.StructureInfo
	if t.cfg.flv && len(prefix) >= 13 {
		if fe, ok, s := media.InspectFLVStructure(c.URL, prefixCT, prefix); ok {
			st = s
			t.updateStatus(func(st *status) { st.FLVStructure++ })
			if s.Encrypted || len(s.AdMarkers) > 0 {
				fe.ID, fe.FlowID = c.ID, c.FlowID
				fe.Host = host
				if a, aok := t.audioProbe(c); aok {
					fe.Audio = &a
					t.updateStatus(func(st *status) { st.AudioOK++ })
					if add, ar := media.ScoreAudio(&a); add > 0 {
						fe.Score += add
						fe.Reasons = append(fe.Reasons, ar...)
						if fe.Score > 79 {
							fe.Score = 79
						}
						if fe.Score >= 40 && fe.Verdict == "unknown" {
							fe.Verdict, fe.Action = "suspect", "suspect"
						}
					}
				}
				t.updateStatus(func(st *status) {
					st.LastVerdict = "flv-structure"
					st.LastCodec = fe.Codec
					st.LastScore = fe.Score
					st.LastError = ""
				})
				t.log.Printf("flv structure %s: codec=%s encrypted=%v live=%v tags=%d audio=%v",
					host, s.Codec, s.Encrypted, s.Live, s.Tags, s.HasAudio)
				t.record(fe)
				return fe, nil
			}
		}
	}
	// 真实时长：缓存/容器元数据优先；都没有时置 0，交给 capture 用首段
	// ffmpeg 的 info 输出补，不再单独起 ffprobe 进程。
	durMS := int64(0)
	if cm, ok := t.cacheGet(c); ok {
		if cm.durMS > 0 {
			durMS = cm.durMS
		}
	}
	if t.cfg.metadata && len(prefix) >= 12 {
		if hdr := media.InspectMediaHeader(c.URL, prefixCT, prefix); hdr.DurationMS > 0 {
			durMS = hdr.DurationMS
		}
	}
	if st != nil && st.Duration > 0 {
		durMS = int64(st.Duration * 1000)
	}
	// 只有当 Range 可用（服务端真的 206）时，补采中段/尾段才有意义；
	// 缓存里记录过的 Range 能力同样生效。
	ranged := prefixRanged
	if cm, ok := t.cacheGet(c); ok && cm.ranged {
		ranged = true
	}
	if durMS > 0 {
		e.DurationMS = durMS
	}
	segs, hw, engine, stderr, issue, durOut, err := t.capture(c, durMS, ranged)
	if durOut > 0 {
		e.DurationMS = durOut
		durMS = durOut
	}
	t.cachePut(c, cachedMedia{durMS: durMS, ranged: ranged})
	if err != nil {
		e.Error = err.Error()
		e.DecodeEngine = engine
		e.DecodeIssue = issue
		e.Reasons = append(e.Reasons, "decode:"+issue)
		if stderr != "" {
			e.Error += ": " + trimStderr(stderr)
		}
		e.Structure = st
		// 解码失败时音频仍可能可用（BVC2 只加密视频轨），先把音频证据拿到。
		if a, aok := t.audioProbe(c); aok {
			e.Audio = &a
			t.updateStatus(func(st *status) { st.AudioOK++ })
			score, _, reasons := media.ScoreEvidenceExt(0, e.DurationMS, 0, 0, 0, t.db, nil, &a, st)
			e.Score = score
			e.Reasons = append(e.Reasons, reasons...)
			if score >= 40 {
				e.Verdict = "suspect"
			} else {
				e.Verdict = "unknown"
			}
		} else {
			e.Verdict = "error"
		}
		t.updateStatus(func(st *status) {
			st.LastError = e.Error
			st.LastVerdict = e.Verdict
			st.LastScore = e.Score
		})
		t.record(e)
		return e, err
	}
	// 分段统计：跨段的场景突变/运动不能混算，否则段边界会被当成高运动。
	var totalFrames int
	var hashes []string
	var fp string
	var scene int
	var black, motion float64
	for i, seg := range segs {
		h, hs, sc, bl, mo := analyzeFrames(seg, t.cfg.width, t.cfg.height)
		if i == 0 {
			fp = h
		}
		hashes = append(hashes, hs...)
		scene += sc
		black += bl
		if mo > motion {
			motion = mo
		}
		totalFrames += len(seg)
	}
	if len(segs) > 0 {
		black /= float64(len(segs))
	}
	e.Frames = totalFrames
	e.Segments = len(segs)
	e.Hardware = hw
	e.DecodeEngine = engine
	e.Structure = st
	e.Fingerprint = fp
	e.Fingerprints = hashes
	e.SceneChanges = scene
	e.BlackRatio = round2(black)
	e.Motion = round2(motion)
	var audio *media.AudioInfo
	if t.cfg.audio {
		if a, aok := t.audioProbe(c); aok {
			audio = &a
			e.Audio = audio
			t.updateStatus(func(st *status) { st.AudioOK++ })
		}
	}
	e.Score, e.Verdict, e.Reasons = media.ScoreEvidenceExt(totalFrames, durMS, scene, black, motion, t.db, hashes, audio, st)
	if len(segs) > 1 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("multi-segment:%d", len(segs)))
	}
	if stderr != "" && totalFrames == 0 {
		e.Error = "ffmpeg produced no frames: " + trimStderr(stderr)
		e.Verdict = "error"
	}
	t.updateStatus(func(st *status) {
		st.OK++
		if hw {
			st.HWOK++
		} else {
			st.CPUOK++
		}
		st.LastVerdict = e.Verdict
		st.LastScore = e.Score
	})
	if !hw && engine == "cpu" && t.cfg.hw {
		t.log.Printf("cpu fallback %s: segments=%d frames=%d", host, len(segs), totalFrames)
	}
	t.learnFingerprint(c, hashes)
	t.record(e)
	return e, nil
}

// learnFingerprint 把“已被规则判为广告”的候选指纹沉淀进指纹库，供后续
// 同内容换路径/换 CDN 的广告靠内容命中，而不是每次重新采样。
// 只有精确广告位 host 的高优先级候选（或显式 -learn 人工补种）才入库。
// 共享 CDN 上仅凭 /ad/ 路径不能证明整段素材是广告，防止指纹库被误标污染。
func (t *tap) learnFingerprint(c media.Candidate, hashes []string) {
	if !t.cfg.dbWrite || t.db == nil {
		return
	}
	manual := t.cfg.learn
	confirmedAdHost := c.Priority >= 3 && media.IsAdSlotHost(c.Host)
	if !confirmedAdHost && !manual {
		return
	}
	// 纯黑/平坦帧的 dHash 接近全零，入学会让“黑场开头”的任意视频都命中，先剔除。
	strong := make([]string, 0, len(hashes))
	for _, h := range hashes {
		if media.HammingHex(h, "0000000000000000") < 3 {
			continue
		}
		strong = append(strong, h)
	}
	hs := strong
	if len(hs) > 4 {
		hs = hs[:4]
	}
	if len(hs) < 3 {
		return
	}
	src := "media-tap:confirmed-ad-host"
	if manual {
		src = "media-tap:manual"
	}
	added, err := t.db.Add(media.FingerprintEntry{Hashes: hs, Label: "ad", Source: src})
	t.mu.Lock()
	switch {
	case err == nil && added:
		t.st.Learned++
	case err == nil:
		// 已被现有条目覆盖，不重复入库。
	case errors.Is(err, media.ErrDBFull):
		t.st.LearnDrop++
	default:
		t.st.LearnDrop++
	}
	t.mu.Unlock()
	if err == nil && added {
		t.log.Printf("learn %s: %d frames -> fingerprints=%d", c.Host, len(hs), t.db.Count())
	} else if err != nil && !errors.Is(err, media.ErrDBFull) {
		t.log.Printf("learn %s: %v", c.Host, err)
	} else if errors.Is(err, media.ErrDBFull) {
		t.log.Printf("learn %s: fingerprint db full (%d)", c.Host, t.db.Count())
	}
}

func (t *tap) record(e media.Evidence) {
	t.recordMu.Lock()
	defer t.recordMu.Unlock()
	if err := media.WriteAppend(t.cfg.out, e); err != nil {
		t.log.Printf("write evidence: %v", err)
		t.updateStatus(func(st *status) { st.LastError = err.Error() })
	}
}

// decodeIssue 分类解码失败原因：硬件类失败才值得回退 CPU，内容级失败重试没有意义。
const (
	issueHWInit   = "hw-init"         // VAAPI/设备初始化失败
	issueHWDriver = "hw-driver"       // iHD/i965/LIBVA 驱动问题
	issueCodec    = "codec-encrypted" // 加密轨/未知编码，换解码器也解不开
	issueFormat   = "format"          // 容器截断/非法数据
	issueNetwork  = "network"         // 取流失败（403/404/TLS/连接）
	issueTimeout  = "timeout"         // 采样超时
	issueEmpty    = "empty"           // 解码无输出
)

func isContentIssue(issue string) bool {
	return issue == issueCodec || issue == issueFormat
}

func classifyDecode(stderr string, err error, hw bool) string {
	low := strings.ToLower(stderr)
	if errors.Is(err, context.DeadlineExceeded) {
		return issueTimeout
	}
	switch {
	case strings.Contains(low, "no start code is found"),
		strings.Contains(low, "non-existing pps"),
		strings.Contains(low, "bytevc1"),
		strings.Contains(low, "bvc2"),
		strings.Contains(low, "encv"),
		strings.Contains(low, "could not find codec parameters"),
		strings.Contains(low, "decoder not found"):
		return issueCodec
	case strings.Contains(low, "failed to initialise vaapi"),
		strings.Contains(low, "device setup failed"),
		strings.Contains(low, "no va display"),
		strings.Contains(low, "vaapi"),
		strings.Contains(low, "hwaccel initialisation"),
		strings.Contains(low, "impossible to convert between the formats"),
		strings.Contains(low, "hardware device"):
		return issueHWInit
	case strings.Contains(low, "libva"),
		strings.Contains(low, "ihd"),
		strings.Contains(low, "i965"),
		strings.Contains(low, "drmrender"):
		return issueHWDriver
	case strings.Contains(low, "partial file"),
		strings.Contains(low, "invalid data found when processing input"),
		strings.Contains(low, "moov atom not found"),
		strings.Contains(low, "could not find codec parameters for stream"):
		return issueFormat
	case strings.Contains(low, "server returned"),
		strings.Contains(low, "http error"),
		strings.Contains(low, "403 forbidden"),
		strings.Contains(low, "404 not found"),
		strings.Contains(low, "connection refused"),
		strings.Contains(low, "connection reset"),
		strings.Contains(low, "ssl"),
		strings.Contains(low, "tls"),
		strings.Contains(low, "name or service not known"):
		return issueNetwork
	}
	if err == nil {
		return issueEmpty
	}
	if hw {
		return issueHWInit
	}
	return issueEmpty
}

func (t *tap) noteIssue(kind string) {
	t.updateStatus(func(st *status) {
		if st.HWFail == nil {
			st.HWFail = map[string]uint64{}
		}
		st.HWFail[kind]++
	})
	t.hwGate.fail(kind, time.Now())
}

// parseFFmpegDuration 从 ffmpeg 的 info 输出里取总时长（毫秒）。
func parseFFmpegDuration(stderr string) int64 {
	const tag = "Duration: "
	i := strings.Index(stderr, tag)
	if i < 0 {
		return 0
	}
	s := stderr[i+len(tag):]
	if j := strings.IndexAny(s, ",\n"); j >= 0 {
		s = s[:j]
	}
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 3 {
		return 0
	}
	h, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	m, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	f, err3 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0
	}
	ms := int64((float64(h)*3600 + float64(m)*60 + f) * 1000)
	if ms <= 0 || ms > 6*3600*1000 {
		return 0
	}
	return ms
}

func (t *tap) cacheKey(c media.Candidate) string {
	return media.NormalizeHost(c.Host) + "|" + streamURLKey(c.URL)
}

func (t *tap) cacheGet(c media.Candidate) (cachedMedia, bool) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	v, ok := t.cache[t.cacheKey(c)]
	if !ok || time.Since(v.checked) > cacheTTL {
		return cachedMedia{}, false
	}
	return v, true
}

func (t *tap) cachePut(c media.Candidate, v cachedMedia) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	if len(t.cache) >= cacheMax {
		now := time.Now()
		for k, e := range t.cache {
			if now.Sub(e.checked) > cacheTTL {
				delete(t.cache, k)
			}
		}
		if len(t.cache) >= cacheMax {
			t.cache = map[string]cachedMedia{}
		}
	}
	v.checked = time.Now()
	t.cache[t.cacheKey(c)] = v
}

// isManifestType 判断是否为 HLS/DASH 清单：清单不能按时间轴 seek 采样。
func isManifestType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "mpegurl") || strings.Contains(ct, "dash+xml") || strings.Contains(ct, "m3u8")
}

// span 是一段采样窗口：seek 起点、时长、本段帧上限。
type span struct {
	seek   float64
	secs   float64
	frames int
}

// buildSpans 决定采样窗口。时长未知、直播、HLS/DASH 清单只采开头一段；
// 20s 以上的整段媒体补中段和尾段，用于命中中插广告。
func (t *tap) buildSpans(c media.Candidate, durMS int64, allowMulti bool) []span {
	first := span{seek: 0, secs: t.cfg.seconds, frames: t.cfg.maxFrames}
	if !t.cfg.segments || !allowMulti || durMS < 20000 || media.IsLiveMediaURL(c.URL) {
		return []span{first}
	}
	if isManifestType(c.ContentType) {
		return []span{first}
	}
	seg := t.cfg.seconds
	if seg > 3 {
		seg = 3
	}
	per := t.cfg.maxFrames / 3
	if per < 3 {
		per = 3
	}
	dur := float64(durMS) / 1000
	mid := dur/2 - seg/2
	end := dur - seg - 1
	spans := []span{{seek: 0, secs: seg, frames: per}}
	if mid > seg*3 {
		spans = append(spans, span{seek: mid, secs: seg, frames: per})
	}
	if end > seg*3 && end > mid+seg*2 {
		spans = append(spans, span{seek: end, secs: seg, frames: per})
	}
	return spans
}

// capture 先试硬解，再按失败原因决定是否回退软件解码，并覆盖 start/mid/end 多段。
// 返回每段的帧序列；engine 是真正产出帧的引擎（vaapi / cpu）。
// 时长未知时会用第一段 ffmpeg 的 info 输出解析总时长，再补采中段/尾段，
// 这样不必额外起一个 ffprobe 进程。
func (t *tap) capture(c media.Candidate, durMS int64, allowMulti bool) (segs [][][]byte, hw bool, engine string, stderr string, issue string, durOut int64, err error) {
	spans := t.buildSpans(c, durMS, allowMulti)
	engine = "cpu"
	if t.cfg.hw && t.hwGate.allow(time.Now()) {
		engine = "vaapi"
	} else if t.cfg.hw {
		t.updateStatus(func(st *status) { st.HWSkipped++ })
	}
	hw = engine == "vaapi"
	fallbackUsed := false
	first := true
	wantDur := durMS <= 0 && allowMulti && t.cfg.segments && !media.IsLiveMediaURL(c.URL) && !isManifestType(c.ContentType)
	for i := 0; i < len(spans); i++ {
		sp := spans[i]
		to := t.cfg.timeout
		if engine == "vaapi" {
			to = t.cfg.timeout / 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		frames, serr, cerr := t.runFFmpegSeg(ctx, c, engine == "vaapi", sp.seek, sp.secs, sp.frames, first && wantDur)
		cancel()
		if len(frames) > 0 {
			if engine == "vaapi" {
				t.hwGate.success()
			}
			// 中段/尾段失败时不强求，已经采到的段照常使用。
			segs = append(segs, frames)
			if first && wantDur {
				if d := parseFFmpegDuration(serr); d > 0 {
					durOut = d
					t.log.Printf("duration %s: %.2fs (ffmpeg)", c.Host, float64(d)/1000)
					// 补采中段/尾段：spans[0] 已经采过，循环从 i=1 继续。
					spans = t.buildSpans(c, d, allowMulti)
				}
			}
			first = false
			continue
		}
		if cerr == nil {
			cerr = errors.New("no frames")
		}
		kind := classifyDecode(serr, cerr, engine == "vaapi")
		t.noteIssue(kind)
		if isContentIssue(kind) {
			// 加密轨/坏容器换 CPU 也解不出来，整条任务放弃，省掉完整解码。
			if len(segs) == 0 {
				t.mu.Lock()
				t.st.HWSkipped++
				t.mu.Unlock()
				return nil, false, "", strings.TrimSpace(stderr + " | " + serr), kind, durOut, cerr
			}
			break
		}
		if engine == "vaapi" && t.cfg.fallback {
			if !fallbackUsed {
				t.mu.Lock()
				t.st.CPUFallback++
				t.mu.Unlock()
				fallbackUsed = true
				t.log.Printf("cpu fallback %s: issue=%s", c.Host, kind)
			}
			engine = "cpu"
			hw = false
			ctx2, cancel2 := context.WithTimeout(context.Background(), t.cfg.timeout)
			frames2, serr2, cerr2 := t.runFFmpegSeg(ctx2, c, false, sp.seek, sp.secs, sp.frames, false)
			cancel2()
			if len(frames2) > 0 {
				segs = append(segs, frames2)
				stderr = strings.TrimSpace(stderr + " | " + serr2)
				continue
			}
			kind2 := classifyDecode(serr2, cerr2, false)
			t.noteIssue(kind2)
			if isContentIssue(kind2) {
				issue = kind2
			} else if issue == "" {
				issue = kind2
			}
			stderr = strings.TrimSpace(stderr + " | " + serr2)
			err = cerr2
			break
		}
		issue = kind
		stderr = strings.TrimSpace(stderr + " | " + serr)
		err = cerr
		break
	}
	if len(segs) == 0 {
		if err == nil {
			err = errors.New("no frames")
		}
		if issue == "" {
			issue = issueEmpty
		}
		return nil, false, "", stderr, issue, durOut, err
	}
	if durOut == 0 {
		durOut = durMS
	}
	return segs, hw, engine, stderr, "", durOut, nil
}

// probeDuration 用 ffprobe 读媒体总时长（秒）。只在容器元数据拿不到时调用，
// 用于决定是否补采中段/尾段。
func (t *tap) probeDuration(c media.Candidate) float64 {
	ffprobe := strings.Replace(t.cfg.ffmpeg, "ffmpeg", "ffprobe", 1)
	args := []string{"-hide_banner", "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", "-i", c.URL}
	name := ffprobe
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if t.cfg.chroot != "" {
		name = "chroot"
		args = append([]string{t.cfg.chroot, ffprobe}, args...)
	}
	cmd = exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var ob, eb bytes.Buffer
	cmd.Stdout = &ob
	cmd.Stderr = &eb
	if err := cmd.Start(); err != nil {
		return 0
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-stop:
		}
	}()
	if err := cmd.Wait(); err != nil {
		return 0
	}
	s := strings.TrimSpace(ob.String())
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func (t *tap) runFFmpeg(ctx context.Context, c media.Candidate, hw bool) (frames [][]byte, stderr string, err error) {
	return t.runFFmpegSeg(ctx, c, hw, 0, t.cfg.seconds, t.cfg.maxFrames, false)
}

// runFFmpegSeg 按偏移采样一段。seek>0 时用输入端 -ss 做快速定位，
// 用于长媒体的中段/尾段采样。verbose 打开 info 日志以便解析 Duration。
func (t *tap) runFFmpegSeg(ctx context.Context, c media.Candidate, hw bool, seek, secs float64, maxFrames int, verbose bool) (frames [][]byte, stderr string, err error) {
	if hw {
		started := time.Now()
		select {
		case t.hwSlots <- struct{}{}:
			t.updateStatus(func(st *status) { st.GPUWaitMS += uint64(time.Since(started).Milliseconds()) })
			defer func() { <-t.hwSlots }()
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	level := "error"
	if verbose {
		level = "info"
	}
	args := []string{"-hide_banner", "-nostdin", "-v", level}
	if hw {
		args = append(args, "-hwaccel", "vaapi", "-hwaccel_device", t.cfg.device)
	}
	if h := headerBlock(c); h != "" {
		args = append(args, "-headers", h)
	}
	if seek > 0 {
		args = append(args, "-ss", fmt.Sprintf("%.2f", seek))
	}
	args = append(args,
		"-i", c.URL,
		"-t", fmt.Sprintf("%.2f", secs),
		"-vf", fmt.Sprintf("fps=%g,scale=%d:%d", t.cfg.fps, t.cfg.width, t.cfg.height),
		"-f", "rawvideo", "-pix_fmt", "rgb24", "pipe:1",
	)
	var cmd *exec.Cmd
	if t.cfg.chroot != "" {
		a := append([]string{t.cfg.chroot, t.cfg.ffmpeg}, args...)
		cmd = exec.CommandContext(ctx, "chroot", a...)
		// Alpine 内同时有 iHD/i965 时显式选择 iHD，避免选到不兼容的旧驱动。
		cmd.Env = append(os.Environ(), "LIBVA_DRIVER_NAME=iHD")
	} else {
		cmd = exec.CommandContext(ctx, t.cfg.ffmpeg, args...)
	}
	// exec.CommandContext 只杀 chroot 包装进程，里面的 ffmpeg 会变成孤儿继续占
	// 带宽/CPU，导致超时形同失效。这里单独成进程组，超时直接杀整组。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var eb bytes.Buffer
	cmd.Stderr = &eb
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, eb.String(), err
	}
	if err := cmd.Start(); err != nil {
		return nil, eb.String(), err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-stop:
		}
	}()
	frameSize := t.cfg.width * t.cfg.height * 3
	buf := make([]byte, frameSize)
	var got [][]byte
	if maxFrames < 1 {
		maxFrames = 1
	}
	for len(got) < maxFrames {
		if _, err := io.ReadFull(out, buf); err != nil {
			break
		}
		got = append(got, append([]byte(nil), buf...))
	}
	_ = out.Close()
	werr := cmd.Wait()
	stderr = eb.String()
	if len(got) > 0 {
		return got, stderr, nil
	}
	if werr == nil {
		werr = errors.New("no frames")
	}
	return nil, stderr, werr
}

// audioProbe 只解音频轨（-vn），用于音量包络特征。BVC2/加密只加密视频轨，
// 音频仍可正常解码，所以这条路径在解码失败时仍然有效。
func (t *tap) audioProbe(c media.Candidate) (media.AudioInfo, bool) {
	// 音频要单独建连（chroot 内 ffmpeg 启动 + TLS 握手可能要几秒），
	// 超时不能比视频采样更短，否则在 daemon 里会被 context 杀掉。
	to := t.cfg.timeout
	if to < 15*time.Second {
		to = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	pcm, stderr, err := t.runFFmpegAudio(ctx, c)
	if err != nil || len(pcm) < 3200 {
		if err != nil {
			t.log.Printf("audio %s: %v %s", c.Host, err, trimStderr(stderr))
		}
		return media.AudioInfo{}, false
	}
	return media.AnalyzePCM16Mono(pcm, 16000), true
}

func (t *tap) runFFmpegAudio(ctx context.Context, c media.Candidate) ([]byte, string, error) {
	args := []string{"-hide_banner", "-nostdin", "-v", "error"}
	if h := headerBlock(c); h != "" {
		args = append(args, "-headers", h)
	}
	args = append(args,
		"-i", c.URL,
		"-t", fmt.Sprintf("%.2f", t.cfg.audioSecs),
		"-vn", "-ac", "1", "-ar", "16000",
		"-f", "s16le", "-acodec", "pcm_s16le", "pipe:1",
	)
	var cmd *exec.Cmd
	if t.cfg.chroot != "" {
		a := append([]string{t.cfg.chroot, t.cfg.ffmpeg}, args...)
		cmd = exec.CommandContext(ctx, "chroot", a...)
		cmd.Env = append(os.Environ(), "LIBVA_DRIVER_NAME=iHD")
	} else {
		cmd = exec.CommandContext(ctx, t.cfg.ffmpeg, args...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var eb bytes.Buffer
	cmd.Stderr = &eb
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, eb.String(), err
	}
	if err := cmd.Start(); err != nil {
		return nil, eb.String(), err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-stop:
		}
	}()
	// 16k mono s16le = 32 KB/s；上限按 audio-seconds 留一倍余量。
	maxBytes := int64(16000*2*t.cfg.audioSecs) + 8192
	pcm, _ := io.ReadAll(io.LimitReader(out, maxBytes))
	_ = out.Close()
	werr := cmd.Wait()
	if len(pcm) > 0 {
		return pcm, eb.String(), nil
	}
	if werr == nil {
		werr = errors.New("no audio")
	}
	return nil, eb.String(), werr
}

func headerBlock(c media.Candidate) string {
	var b strings.Builder
	add := func(k, v string) {
		v = strings.ReplaceAll(strings.ReplaceAll(v, "\r", ""), "\n", "")
		if v == "" {
			return
		}
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(v)
		b.WriteString("\r\n")
	}
	// 只传防盗链/鉴权所必需的请求头；不写 User-Agent，避免改变 CDN 的返回策略。
	add("Referer", c.Referer)
	add("Cookie", c.Cookie)
	return b.String()
}

func analyzeFrames(frames [][]byte, width, height int) (hash string, hashes []string, scene int, black, motion float64) {
	if len(frames) == 0 {
		return "", nil, 0, 0, 0
	}
	var prev []byte
	var motionSum float64
	blackN := 0
	seen := make(map[string]struct{}, len(frames))
	for i, rgb := range frames {
		f, gray := media.AnalyzeRGB24(rgb, width, height)
		if i == 0 {
			hash = f.Hash
		}
		if _, ok := seen[f.Hash]; !ok && f.Hash != "" {
			seen[f.Hash] = struct{}{}
			hashes = append(hashes, f.Hash)
		}
		if f.Luma < 16 {
			blackN++
		}
		if prev != nil {
			d := media.SceneDiff(prev, gray)
			motionSum += d
			if d >= 20 {
				scene++
			}
		}
		prev = gray
	}
	black = float64(blackN) / float64(len(frames))
	if len(frames) > 1 {
		motion = motionSum / float64(len(frames)-1)
	}
	return hash, hashes, scene, black, motion
}

func (t *tap) updateStatus(fn func(*status)) {
	t.mu.Lock()
	fn(&t.st)
	t.mu.Unlock()
}

func (t *tap) writeStatus() {
	t.statusWriteMu.Lock()
	defer t.statusWriteMu.Unlock()
	t.mu.Lock()
	t.st.UpdatedAt = time.Now()
	t.st.Fingerprints = t.db.Count()
	t.st.QueueHigh, t.st.QueueLow = len(t.highQ), len(t.lowQ)
	t.st.GPUBusy = len(t.hwSlots)
	b, err := json.MarshalIndent(t.st, "", "  ")
	t.mu.Unlock()
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.cfg.status), 0o755)
	tmp := t.cfg.status + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		_ = os.Rename(tmp, t.cfg.status)
	}
}

func candidateKey(c media.Candidate) string {
	if c.FlowID != "" {
		return "flow:" + c.FlowID
	}
	return "host:" + media.NormalizeHost(c.Host) + "|" + streamURLKey(c.URL)
}

// streamURLKey 用 path + 稳定流 ID 做去重键；不带签名/过期等易变查询参数。
func streamURLKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return redactURL(raw)
	}
	base := u.Scheme + "://" + u.Host + u.Path
	for _, k := range []string{"unique_id", "streamid", "stream_id", "fileid", "file_id",
		"videoid", "video_id", "itemid", "item_id", "sid", "vid"} {
		if v := u.Query().Get(k); v != "" {
			if len(v) > 64 {
				v = v[:64]
			}
			return base + "|" + k + "=" + v
		}
	}
	return base
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func trimStderr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func shortID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
