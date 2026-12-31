// netsanitizer-dfi 是 P1 独立流量行为引擎。
//
// 它只读 P0 的 latest.json / closed.jsonl，做流级特征提取、启发式打分和
// 在线线性模型评分。学习模式只写模型和候选，拦截模式额外输出 block.json，
// 由 netsanitizerd 的 DFI 前置检查执行；进程本身不修改 nft/iptables。
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/netsanitizer/netsanitizer/internal/c2"
	"github.com/netsanitizer/netsanitizer/internal/dfi"
	"github.com/netsanitizer/netsanitizer/internal/flow"
	"github.com/netsanitizer/netsanitizer/internal/ipinfo"
	"github.com/netsanitizer/netsanitizer/internal/media"
	"github.com/netsanitizer/netsanitizer/internal/rustipc"
	"github.com/netsanitizer/netsanitizer/internal/securityban"
	"github.com/netsanitizer/netsanitizer/internal/sniblock"
	"github.com/netsanitizer/netsanitizer/internal/urlmodel"
)

// maxClosedLine 是 closed.jsonl 单行上限；超长记录直接跳过，不解析。
const maxClosedLine = 2 << 20

var (
	engineName = "dfi-p1-model"
	version    = "0.6.0" // 可通过 -ldflags -X main.version 覆盖
)

type options struct {
	flowDir                    string
	outDir                     string
	statusPath                 string
	closedPath                 string
	modelPath                  string
	blockPath                  string
	shadowLog                  string
	blockEvents                string
	dnsMap                     string
	quicSNI                    string
	sniBlock                   string
	focusPath                  string
	mediaEvidence              string
	securityStatus             string
	securityEvents             string
	securityAllowCloudPeriodic bool
	ipInfoDB                   string
	mediaTTL                   time.Duration
	samplesPath                string
	mode                       string
	interval                   time.Duration
	closedSec                  time.Duration
	top                        int
	minScore                   int
	minSamples                 uint64
	minPositives               uint64
	threshold                  float64
	learnMax                   int
	autoMinHoldout             uint64
	autoMinPrecision           float64
	autoMinRecall              float64
	autoMinAccuracy            float64
	holdoutFloor               int
	assocWindow                time.Duration
	assocMax                   int
	assocBlock                 bool
	assocCrossIP               bool
	assocMinScore              int
	narrowAdGate               bool
	narrowAdMinProb            float64
	highConfGate               bool
	highConfMinScore           int
	highConfMinProb            float64
	highConfKnown              bool
	gbdtPath                   string
	gbdtWeight                 float64
	urlModelPath               string
	urlCandidatesPath          string
	urlModelMode               string
	urlThreshold               float64
	urlMinSamples              uint64
	urlMinPositives            uint64
	urlLearn                   bool
	securityBlock              bool
	securityBlockTTL           time.Duration
	securityScore              int
	securityThresh             int
	securityMinEvents          int
	securityTable              string
	mediaMinConf               int
	mediaMinScore              int
	role                       string
	roleName                   string
	securityOnly               bool
	verbose                    bool
}

func main() {
	var o options
	flag.StringVar(&o.flowDir, "flow-dir", "/tmp/netsanitizer-flow", "P0 output directory")
	flag.StringVar(&o.outDir, "out-dir", "/tmp/netsanitizer-dfi", "DFI output directory")
	flag.StringVar(&o.statusPath, "status", "", "status.json path (default: out-dir/status.json)")
	flag.StringVar(&o.closedPath, "closed", "", "closed.jsonl path (default: flow-dir/closed.jsonl)")
	flag.StringVar(&o.modelPath, "model", "", "model.json path (default: out-dir/model.json)")
	flag.StringVar(&o.blockPath, "block", "", "block.json path (default: out-dir/block.json)")
	flag.StringVar(&o.shadowLog, "shadow-log", "", "shadow would-block JSONL path (default: out-dir/shadow.jsonl)")
	flag.StringVar(&o.blockEvents, "block-events", "/tmp/netsanitizer-block-events.jsonl", "engine block events (JSONL)")
	flag.StringVar(&o.dnsMap, "dns-map", "/tmp/netsanitizer-dns-map.json", "DNS host -> IP map")
	flag.StringVar(&o.quicSNI, "quic-sni", "/tmp/netsanitizer-flow/quic-sni.json", "QUIC Initial SNI -> IP map")
	flag.StringVar(&o.sniBlock, "sni-block", "/etc/netsanitizer/sni_block.txt", "exact SNI pre-block hosts for DFI positive labels")
	flag.StringVar(&o.focusPath, "focus", "/tmp/netsanitizer-cross-focus.jsonl", "edge focus queue (JSONL) from URL/rule engine")
	flag.StringVar(&o.mediaEvidence, "media-evidence", "/tmp/netsanitizer-media/verdicts.jsonl", "media-tap shadow evidence (JSONL)")
	flag.StringVar(&o.securityStatus, "security-status", "/tmp/netsanitizer-security/c2.json", "C2/外联异常状态输出")
	flag.StringVar(&o.ipInfoDB, "ipinfo-db", "/usr/share/netsanitizer/ip2region_v4.xdb", "本地 ip2region v4 归属库")
	flag.StringVar(&o.securityEvents, "security-events", "/tmp/netsanitizer-security/events.jsonl", "安全事件 JSONL")
	flag.BoolVar(&o.securityAllowCloudPeriodic, "security-allow-cloud-periodic", false, "允许把公有云上的稳定小流量心跳当作 C2 告警")
	flag.BoolVar(&o.securityBlock, "security-block", false, "C2 组合信号达到阈值时下发目标 IP TTL 阻断")
	flag.DurationVar(&o.securityBlockTTL, "security-block-ttl", 30*time.Minute, "C2 目标 IP 临时阻断时长")
	flag.IntVar(&o.securityScore, "security-min-score", 80, "C2 周期心跳触发阻断的最低分")
	flag.IntVar(&o.securityThresh, "security-min-reputation", 85, "目的 IP 信誉触发阻断的最低分")
	flag.IntVar(&o.securityMinEvents, "security-min-events", 2, "目的 IP 触发阻断的最少事件数")
	flag.StringVar(&o.securityTable, "security-table", "netsan_sec", "安全阻断 nft 表名")
	flag.IntVar(&o.mediaMinConf, "media-min-conf", 70, "媒体证据参与下发门的最低置信度")
	flag.IntVar(&o.mediaMinScore, "media-min-score", 70, "媒体证据参与下发门的最低风险分")
	flag.StringVar(&o.role, "role", "auto", "ad/security/auto：security 只做安全判定，永不下发广告阻断")
	flag.DurationVar(&o.mediaTTL, "media-ttl", 30*time.Minute, "media evidence retention (30-60m recommended)")
	flag.StringVar(&o.samplesPath, "samples", "/etc/netsanitizer/dfi-samples.jsonl", "manual labeled flow samples (JSONL)")
	flag.StringVar(&o.mode, "mode", "learn", "learn, shadow or block")
	flag.DurationVar(&o.interval, "interval", time.Second, "score interval")
	flag.DurationVar(&o.closedSec, "closed-interval", 30*time.Second, "closed.jsonl rescan interval")
	flag.IntVar(&o.top, "top", 200, "max flows in latest.json")
	flag.IntVar(&o.minScore, "min-score", 50, "minimum heuristic suspicious score")
	flag.Uint64Var(&o.minSamples, "min-samples", 300, "minimum model samples before block mode is ready")
	flag.Uint64Var(&o.minPositives, "min-positives", 30, "minimum positive samples before block mode is ready")
	flag.Float64Var(&o.threshold, "block-threshold", 0.88, "model probability threshold for block mode")
	flag.IntVar(&o.learnMax, "learn-max", 120, "max new samples trained per snapshot")
	flag.Uint64Var(&o.autoMinHoldout, "auto-min-holdout", 100, "minimum holdout samples before auto block")
	flag.Float64Var(&o.autoMinPrecision, "auto-min-precision", 0.85, "holdout precision floor for auto block")
	flag.Float64Var(&o.autoMinRecall, "auto-min-recall", 0.50, "holdout recall floor for auto block")
	flag.Float64Var(&o.autoMinAccuracy, "auto-min-accuracy", 0.85, "holdout accuracy floor for auto block")
	flag.IntVar(&o.holdoutFloor, "holdout-floor", 0, "cold-start positive sample floor (0 = auto)")
	flag.DurationVar(&o.assocWindow, "assoc-window", 60*time.Second, "video ad association window")
	flag.IntVar(&o.assocMax, "assoc-max", 2000, "max flows kept in association window")
	flag.BoolVar(&o.assocBlock, "assoc-block", false, "allow video ad association candidates to emit blocks")
	flag.BoolVar(&o.assocCrossIP, "assoc-cross-ip", false, "allow cross-IP association candidates to emit blocks")
	flag.IntVar(&o.assocMinScore, "assoc-min-score", 80, "minimum association score for block")
	flag.BoolVar(&o.narrowAdGate, "narrow-ad-gate", true, "allow exact ad host + high model probability to bypass heuristic score")
	flag.Float64Var(&o.narrowAdMinProb, "narrow-ad-min-prob", 0.85, "model probability floor for narrow ad host gate")
	flag.BoolVar(&o.highConfGate, "high-conf-gate", true, "allow high-confidence ad host evidence to emit a block")
	flag.IntVar(&o.highConfMinScore, "high-conf-min-score", 40, "minimum heuristic score for high-confidence ad hosts")
	flag.Float64Var(&o.highConfMinProb, "high-conf-min-prob", 0.72, "minimum model probability for high-confidence lexical ad hosts")
	flag.BoolVar(&o.highConfKnown, "high-conf-known", true, "treat known blocked ad hosts as high-confidence DFI blockers")
	flag.StringVar(&o.gbdtPath, "gbdt-model", "", "GBDT JSON model path (optional; fused with linear model)")
	flag.Float64Var(&o.gbdtWeight, "gbdt-weight", 0.3, "GBDT logit blend weight (0..1, 0 disables)")
	flag.StringVar(&o.urlModelPath, "url-model", "", "URL linear model JSON path (default: out-dir/url-model.json)")
	flag.StringVar(&o.urlCandidatesPath, "url-candidates", "", "URL model candidates JSON path (default: out-dir/url-candidates.json)")
	flag.StringVar(&o.urlModelMode, "url-model-mode", "shadow", "URL model output mode: shadow or enforce")
	flag.Float64Var(&o.urlThreshold, "url-threshold", 0.90, "URL model probability threshold for candidates")
	flag.Uint64Var(&o.urlMinSamples, "url-min-samples", 200, "minimum URL model samples before candidates are enforced")
	flag.Uint64Var(&o.urlMinPositives, "url-min-positives", 20, "minimum URL model positive samples before candidates are enforced")
	flag.BoolVar(&o.urlLearn, "url-learn", true, "train URL linear model from request context")
	flag.BoolVar(&o.verbose, "verbose", false, "verbose log")
	flag.Parse()

	if o.closedPath == "" {
		o.closedPath = filepath.Join(o.flowDir, "closed.jsonl")
	}
	if o.statusPath == "" {
		o.statusPath = filepath.Join(o.outDir, "status.json")
	}
	if o.modelPath == "" {
		o.modelPath = filepath.Join(o.outDir, "model.json")
	}
	if o.blockPath == "" {
		o.blockPath = filepath.Join(o.outDir, "block.json")
	}
	if o.shadowLog == "" {
		o.shadowLog = filepath.Join(o.outDir, "shadow.jsonl")
	}
	if o.urlModelPath == "" {
		o.urlModelPath = filepath.Join(o.outDir, "url-model.json")
	}
	if o.urlCandidatesPath == "" {
		o.urlCandidatesPath = filepath.Join(o.outDir, "url-candidates.json")
	}
	o.urlModelMode = strings.ToLower(strings.TrimSpace(o.urlModelMode))
	switch o.urlModelMode {
	case "shadow", "enforce":
	default:
		o.urlModelMode = "shadow"
	}
	if o.urlThreshold < 0.5 || o.urlThreshold > 0.99 {
		o.urlThreshold = 0.90
	}
	if o.urlMinSamples == 0 {
		o.urlMinSamples = 200
	}
	if o.urlMinPositives == 0 {
		o.urlMinPositives = 20
	}
	// 角色解析：安全侧车(out-dir 含 secur)只做 C2/外联安全判定，
	// 永不产出广告 blockEntries，也不依赖广告模型是否 ready。
	role := strings.ToLower(strings.TrimSpace(o.role))
	if role == "" || role == "auto" {
		pathLower := strings.ToLower(o.outDir)
		if strings.Contains(pathLower, "secur") {
			role = "security"
		} else {
			role = "ad"
		}
	}
	o.roleName = role
	o.securityOnly = role == "security"
	if o.securityOnly {
		o.mode = "security"
		o.learnMax = 0
		o.assocBlock = false
	}
	o.mode = strings.ToLower(strings.TrimSpace(o.mode))
	switch o.mode {
	case "block", "shadow", "learn", "auto", "security":
	default:
		o.mode = "learn"
	}
	// 允许低阈值模式：DFI 的模型概率长期偏低，低阈值只配合
	// isDFIAdHost/窄门控使用；纯模型路径仍要求 adHost 和 score 双重条件。
	if o.threshold < 0.05 || o.threshold > 0.99 {
		o.threshold = 0.88
	}
	if o.narrowAdMinProb < 0.05 || o.narrowAdMinProb > 0.99 {
		o.narrowAdMinProb = 0.85
	}
	if o.highConfMinProb < 0.05 || o.highConfMinProb > 0.99 {
		o.highConfMinProb = 0.85
	}
	if o.autoMinHoldout == 0 {
		o.autoMinHoldout = 100
	}
	if o.autoMinPrecision < 0.5 || o.autoMinPrecision > 0.99 {
		o.autoMinPrecision = 0.85
	}
	if o.autoMinRecall < 0.05 || o.autoMinRecall > 0.99 {
		o.autoMinRecall = 0.50
	}
	if o.autoMinAccuracy < 0.5 || o.autoMinAccuracy > 0.99 {
		o.autoMinAccuracy = 0.85
	}
	if o.mediaTTL < 5*time.Minute || o.mediaTTL > 2*time.Hour {
		o.mediaTTL = media.DefaultEvidenceTTL
	}
	if o.securityBlockTTL < 5*time.Minute || o.securityBlockTTL > 24*time.Hour {
		o.securityBlockTTL = 30 * time.Minute
	}
	if o.securityScore < 60 || o.securityScore > 95 {
		o.securityScore = 80
	}
	if o.securityThresh < 60 || o.securityThresh > 100 {
		o.securityThresh = 85
	}
	if o.securityMinEvents < 2 || o.securityMinEvents > 20 {
		o.securityMinEvents = 2
	}
	logger := log.New(os.Stderr, "[netsanitizer-dfi] ", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, logger, o); err != nil {
		logger.Fatalf("run: %v", err)
	}
	fmt.Fprintln(os.Stderr, "netsanitizer-dfi stopped")
}

type runner struct {
	o                options
	logger           *log.Logger
	model            *dfi.LinearModel
	assoc            *dfi.Associator
	hosts            *dfi.HostContext
	holdout          *dfi.Holdout
	media            *media.Store
	cctx             *dfi.ContextStore
	baseline         dfi.Baseline
	baselinePath     string
	baselineLoaded   bool
	thresholdTunedAt time.Time
	driftSince       time.Time
	driftLogged      bool
	samples          map[string]manualSample
	st               dfi.Status
	labels           labelSet
	labelCache       *labelLoader
	focus            focusSet
	train            map[string]time.Time
	shadowSeen       map[string]time.Time
	blockHosts       map[string]struct{}
	// modelThr 是“模型意见”的生效切点：默认等于 block 阈值，校准成功后被
	// 改成 holdout 上满足精度门禁的切点。所有模型输入门控都走它，避免概率
	// 尺度没校准的模型既不能加分也永远无法参与拦截。
	modelThr          float64
	gateLogAt         time.Time
	holdoutPath       string
	thresholdPath     string
	holdoutSaved      time.Time
	security          *c2.Monitor
	effective         string
	metrics           dfi.Metrics
	autoFailSince     time.Time
	autoPassSince     time.Time
	autoLastMetricAt  time.Time
	autoPassWindows   uint64
	autoCooldownUntil time.Time
	saved             time.Time
	metricsAt         time.Time
	metricsDirty      bool
	// URL 线性模型与请求上下文增量扫描。模型只写候选，不直接改 block.json，
	// 避免把“URL 级证据”误升级成整域阻断。
	urlModel      *urlmodel.Model
	urlTail       *contextTail
	urlTrained    map[string]time.Time
	urlCandidates map[string]urlCandidate
	urlSaved      time.Time
	urlModelSaved time.Time
	// URL 模型影子观测：分数环形样本用于 P95/P99，shadow 记录用来解释
	// “分数过线却没有候选”的护栏原因。
	urlScores []float64
	urlScoreI int
	urlShadow map[string]dfi.URLModelShadowEntry
}

// modelProbGate 返回“模型过线”门限：语义 host 的配置门限与校准切点取较低者，
// 保证校准后模型不会因为旧配置门限而永远无法参与判定。未校准时 modelThr
// 等于 block 阈值，行为与旧版一致。
func modelProbGate(cfg, modelThr float64) float64 {
	if modelThr <= 0 || modelThr > cfg {
		return cfg
	}
	return modelThr
}

func run(ctx context.Context, logger *log.Logger, o options) error {
	if err := os.MkdirAll(o.outDir, 0o755); err != nil {
		return err
	}
	started := time.Now()
	m, err := dfi.LoadModel(o.modelPath)
	if err != nil {
		logger.Printf("model: %v (using prior)", err)
		m = dfi.PriorModel()
	}
	if o.gbdtPath != "" && o.gbdtWeight > 0 {
		g, gerr := dfi.LoadGBDT(o.gbdtPath)
		if gerr != nil {
			logger.Printf("gbdt: %v (linear only)", gerr)
		} else {
			m.AttachGBDT(g, o.gbdtWeight)
			logger.Printf("gbdt: loaded %s features=%d trees=%d weight=%.2f", o.gbdtPath, len(g.Features), len(g.Trees), o.gbdtWeight)
		}
	}
	urlM, uerr := urlmodel.Load(o.urlModelPath)
	if uerr != nil {
		logger.Printf("url model: %v (using prior)", uerr)
		urlM = urlmodel.Prior()
	}
	logger.Printf("url model: path=%s dim=%d samples=%d positives=%d mode=%s threshold=%.2f",
		o.urlModelPath, urlM.Dim, urlM.Samples, urlM.Positives, o.urlModelMode, o.urlThreshold)
	ipInfo := openIPInfo(o.ipInfoDB, logger)
	if ipInfo != nil {
		defer ipInfo.Close()
	}
	secBlocker := securityban.New(o.securityTable)
	blockEnabled := o.securityBlock
	if blockEnabled && !secBlocker.Available() {
		logger.Printf("security block: nft not found, fallback to shadow")
		blockEnabled = false
	}
	if blockEnabled {
		if err := secBlocker.Ensure(); err != nil {
			logger.Printf("security block: ensure nft table: %v, fallback to shadow", err)
			blockEnabled = false
		} else {
			defer secBlocker.Cleanup()
		}
	}
	r := &runner{
		o:            o,
		logger:       logger,
		model:        m,
		assoc:        dfi.NewAssociator(o.assocWindow, o.assocMax),
		hosts:        dfi.NewHostContext(o.assocWindow, 2048),
		holdout:      dfi.NewHoldout(20, 2048),
		media:        media.NewStore(o.mediaEvidence, o.mediaTTL),
		baselinePath: filepath.Join(o.outDir, "baseline.json"),
		// mitm 写出的请求上下文旁路（client+host→path），用于把媒体证据
		// 收敛到 (host, 路径前缀)，而不是整 host 生效。
		cctx:          dfi.NewContextStore(filepath.Join(o.outDir, "context.jsonl"), o.mediaTTL),
		samples:       loadManualSamples(o.samplesPath),
		train:         map[string]time.Time{},
		shadowSeen:    map[string]time.Time{},
		blockHosts:    map[string]struct{}{},
		urlModel:      urlM,
		urlTail:       newContextTail(filepath.Join(o.outDir, "context.jsonl")),
		urlTrained:    map[string]time.Time{},
		urlCandidates: map[string]urlCandidate{},
		urlShadow:     map[string]dfi.URLModelShadowEntry{},
		security: c2.New(c2.Config{
			Enabled: true, StatusPath: o.securityStatus, EventPath: o.securityEvents,
			IPInfo:             ipInfo,
			AllowCloudPeriodic: o.securityAllowCloudPeriodic,
			BlockEnabled:       blockEnabled, BlockTTL: o.securityBlockTTL,
			BlockScore: o.securityScore, BlockThreshold: o.securityThresh,
			BlockMinEvents: o.securityMinEvents, Blocker: secBlocker.Ban,
		}),
	}
	r.effective = o.mode
	r.modelThr = o.threshold
	r.holdoutPath = filepath.Join(o.outDir, "holdout.json")
	r.thresholdPath = filepath.Join(o.outDir, "threshold.json")
	// 阈值校准结果优先于命令行默认值：否则每次重启都会退回 0.85，
	// 已校准的模型门控等于白做。
	var savedThr dfi.ThresholdState
	restoredThr := false
	if err := dfi.LoadSnapshot(r.thresholdPath, &savedThr); err == nil && savedThr.Tuned > 0 {
		if verr := savedThr.Validate(); verr == nil {
			o.threshold = savedThr.Threshold
			r.o.threshold = savedThr.Threshold
			if savedThr.ModelThreshold > 0 {
				r.modelThr = savedThr.ModelThreshold
			}
			if !savedThr.TunedAt.IsZero() {
				r.thresholdTunedAt = savedThr.TunedAt
			}
			restoredThr = true
			logger.Printf("threshold: restored %.3f (model %.3f, tuned %d)", savedThr.Threshold, r.modelThr, savedThr.Tuned)
		}
	}
	// holdout 断点续存：重启后不会把 2048 条评估样本清零，冷启动的
	// “TP=0”假象和重复攒样本的等待都能省掉。
	var savedHoldout dfi.HoldoutFile
	if err := dfi.LoadSnapshot(r.holdoutPath, &savedHoldout); err == nil && len(savedHoldout.Samples) > 0 {
		n := r.holdout.Restore(savedHoldout.Samples)
		logger.Printf("holdout: restored %d samples (saved %s)", n, savedHoldout.SavedAt.Format("2006-01-02 15:04:05"))
	}
	if r.effective == "auto" {
		r.effective = "shadow"
	}
	if o.holdoutFloor > 0 {
		r.holdout.SetPositiveFloor(o.holdoutFloor)
	}
	r.labelCache = newLabelLoader(o.blockEvents, o.dnsMap, o.quicSNI, o.sniBlock)
	r.labels = r.labelCache.current()
	r.st = dfi.Status{
		StartedAt:        started,
		UpdatedAt:        started,
		Engine:           engineName,
		Role:             o.roleName,
		Version:          version,
		Mode:             o.mode,
		EffectiveMode:    r.effective,
		SecurityOnly:     o.securityOnly,
		AutoMode:         o.mode == "auto",
		AutoMinHoldout:   o.autoMinHoldout,
		AutoMinPrecision: dfi.Round(o.autoMinPrecision * 100),
		AutoMinRecall:    dfi.Round(o.autoMinRecall * 100),
		AutoMinAccuracy:  dfi.Round(o.autoMinAccuracy * 100),
		FlowDir:          o.flowDir,
		OutDir:           o.outDir,
		ModelPath:        o.modelPath,
		BlockPath:        o.blockPath,
		BlockThreshold:   o.threshold,
		HoldoutThreshold: o.threshold,
		MinSamples:       o.minSamples,
		MinPositives:     o.minPositives,
		AssocWindowSec:   int(o.assocWindow.Seconds()),
		MediaTTLSec:      int64(o.mediaTTL.Seconds()),
		ManualSamples:    len(r.samples),
		Running:          true,
	}
	r.st.ModelSamples = m.Samples
	r.st.ModelPositives = m.Positives
	r.st.ModelNegatives = m.Negatives
	r.st.ModelAccuracy = dfi.Round(m.Accuracy())
	r.st.ModelReady = m.Ready(o.minSamples, o.minPositives)
	// 阈值恢复信息必须在 r.st 整体初始化之后回填：上面那个 Status 字面量
	// 会把 restore 阶段写进 r.st 的字段全部覆盖成零值，导致 threshold.json
	// 每轮保存都被改成 tuned=0，下次重启就不再恢复校准阈值。
	if restoredThr {
		r.st.ThresholdCurrent = savedThr.Threshold
		r.st.ThresholdTuned = savedThr.Tuned
		r.st.ThresholdTunedAt = savedThr.TunedAt
	}
	if m.GBDTReady() {
		r.st.GBDTModelPath = o.gbdtPath
		r.st.GBDTWeight = m.GBDTWeight
		r.st.GBDTFeatures = len(m.GBDT.Features)
		r.st.GBDTTrees = len(m.GBDT.Trees)
		r.st.GBDTReady = true
	}
	r.st.URLModelPath = o.urlModelPath
	r.st.URLModelMode = o.urlModelMode
	r.st.URLModelThreshold = o.urlThreshold
	r.st.URLModelSamples = r.urlModel.Samples
	r.st.URLModelPositives = r.urlModel.Positives
	r.st.URLModelNegatives = r.urlModel.Negatives
	r.st.URLModelAccuracy = dfi.Round(r.urlModel.Accuracy())
	r.st.URLModelReady = r.urlModel.Ready(o.urlMinSamples, o.urlMinPositives)
	r.writeStatus()

	var (
		closedOffset = loadClosedOffset(o.outDir, o.closedPath)
		lastClosed   time.Time
	)
	snapshotTicker := time.NewTicker(o.interval)
	defer snapshotTicker.Stop()
	closedTicker := time.NewTicker(o.closedSec)
	defer closedTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			r.st.Running = false
			r.st.UpdatedAt = time.Now()
			r.st.UptimeSec = int64(time.Since(started).Seconds())
			r.saveModel(true)
			r.saveURLModel(true)
			r.writeURLCandidates(time.Now())
			ss := r.security.Status()
			ss.Running = false
			ss.UpdatedAt = time.Now()
			r.security.Flush()
			r.writeStatus()
			return nil
		case <-snapshotTicker.C:
			r.processUnbans()
			r.security.Flush()
			if err := r.scoreLatest(filepath.Join(o.flowDir, "latest.json")); err != nil {
				r.st.LastError = err.Error()
				logger.Printf("score latest: %v", err)
			} else {
				r.st.LastError = ""
			}
			r.scoreURLs(time.Now())
			r.st.UpdatedAt = time.Now()
			r.st.UptimeSec = int64(time.Since(started).Seconds())
			r.st.ModelSamples = r.model.Samples
			r.st.ModelPositives = r.model.Positives
			r.st.ModelNegatives = r.model.Negatives
			r.st.ModelAccuracy = dfi.Round(r.model.Accuracy())
			r.st.ModelReady = r.model.Ready(o.minSamples, o.minPositives)
			r.saveModel(false)
			r.saveURLModel(false)
			r.writeStatus()
			if o.verbose {
				logger.Printf("mode=%s effective=%s scored=%d suspicious=%d max=%d top=%s samples=%d pos=%d blocks=%d",
					o.mode, r.effective, r.st.FlowsScored, r.st.Suspicious, r.st.MaxScore, r.st.TopClass,
					r.model.Samples, r.model.Positives, r.st.BlocksEmitted)
			}
		case <-closedTicker.C:
			if time.Since(lastClosed) < o.closedSec {
				continue
			}
			lastClosed = time.Now()
			n, err := r.scoreClosed(closedOffset, &closedOffset)
			if err != nil {
				logger.Printf("score closed: %v", err)
			} else {
				// 重启后从已落盘 offset 继续，不再整文件重扫历史；失败不覆盖旧 checkpoint。
				saveClosedOffset(o.outDir, o.closedPath, closedOffset)
				if o.verbose && n > 0 {
					logger.Printf("closed +%d", n)
				}
			}
		}
	}
}

// mediaManifestKind 报告该证据是否来自 HLS/DASH 清单解析。
// 清单里的 CUE-OUT/DATERANGE/SCTE35 是服务端自述的插播指令，属于“确定性证据”，
// 与画面指纹同等可信；只看 Kind 不做 score 判断，score 门槛由调用方决定。
func mediaManifestKind(kind string) bool {
	switch kind {
	case "hls", "dash", "flv-ad-manifest":
		return true
	}
	return false
}

// mediaVideoDefinitive 决定媒体证据能否让“视频流”形状越过视频守卫。
// 返回 allow 表示可以按 media-evidence 高置信下发；manifestDef 为 true 表示
// 依据是 HLS/DASH 清单里的插播指令，而不是画面指纹。
// 规则：
//   - 模型概率达到模型阈值：放行（原本就有的模型路径）；
//   - media-tap 判 ad 且带非空指纹：放行（已知广告画面）；
//   - hls/dash 清单判 ad 且分数 ≥85：放行，不需要指纹。清单里的
//     CUE-OUT/DATERANGE/SCTE35 是服务端自述的插播指令，可信度与指纹同级；
//     旧逻辑只认指纹，会把这类确定证据全部丢进 media_video_guard。
func mediaVideoDefinitive(prob, modelThr float64, verdict, kind string, score int, fingerprint string) (allow, manifestDef bool) {
	if prob >= modelThr {
		return true, false
	}
	if verdict != "ad" {
		return false, false
	}
	if fingerprint != "" {
		return true, false
	}
	if mediaManifestKind(kind) && score >= 85 {
		return true, true
	}
	return false, false
}

// mediaPath 用 mitm 的请求上下文取该 client+host 最近的请求路径，
// 供媒体证据按 (host, 路径前缀) 收敛；拿不到路径时返回空，退回整 host 口径。
func (r *runner) mediaPath(client, host string) string {
	if r.cctx == nil || host == "" {
		return ""
	}
	if e, ok := r.cctx.Lookup(client, host); ok {
		return e.Path
	}
	return ""
}

func (r *runner) saveModel(force bool) {
	if time.Since(r.saved) < 20*time.Second && !force {
		return
	}
	if err := r.model.Save(r.o.modelPath); err != nil {
		r.logger.Printf("save model: %v", err)
		return
	}
	r.saved = time.Now()
}

func (r *runner) writeStatus() {
	if err := writeJSON(r.o.statusPath, &r.st); err != nil {
		r.logger.Printf("write status: %v", err)
	}
}

func (r *runner) scoreLatest(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snap flow.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	now := time.Now()
	sourceAge := int64(0)
	if !snap.GeneratedAt.IsZero() {
		sourceAge = int64(now.Sub(snap.GeneratedAt).Seconds())
		if sourceAge < 0 {
			sourceAge = 0
		}
	}
	r.labels = r.labelCache.refresh()
	r.focus = loadFocus(r.o.focusPath)
	r.st.LabeledHosts = len(r.labels.blocked)
	r.st.FocusHosts = r.focus.count()
	r.samples = loadManualSamples(r.o.samplesPath)
	r.st.ManualSamples = len(r.samples)
	if err := r.media.Load(now); err != nil {
		r.logger.Printf("media evidence: %v", err)
	}
	r.st.MediaEvidence = r.media.Count()
	r.st.MediaAd = r.media.AdCount()
	r.st.MediaAgeSec = r.media.Age(now)
	if !r.focus.updated.IsZero() {
		r.st.FocusAgeSec = int64(now.Sub(r.focus.updated).Seconds())
		if r.st.FocusAgeSec < 0 {
			r.st.FocusAgeSec = 0
		}
	}
	r.st.DNSMapHosts = r.labels.hostCount
	if !r.labels.updated.IsZero() {
		r.st.DNSMapAgeSec = int64(now.Sub(r.labels.updated).Seconds())
		if r.st.DNSMapAgeSec < 0 {
			r.st.DNSMapAgeSec = 0
		}
	}

	scored := make([]dfi.Scored, 0, len(snap.Flows))
	suspicious := 0
	maxScore := 0
	topClass := ""
	blocked := 0
	skippedKnown, skippedVideo := 0, 0
	learnedPos, learnedNeg := 0, 0
	blockEntries := make([]dfi.BlockEntry, 0, 200)
	ready := r.model.Ready(r.o.minSamples, r.o.minPositives)

	// 先按启发式分数排序，学习时优先消费高信息量的流。
	// 预计算一次，避免 sort 比较器里对上千条流反复做 O(n log n) 次特征分析。
	// 排序会交换切片元素，因此缓存必须按稳定 key 查找，不能按下标。
	flowKey := func(rec flow.Record) string {
		if rec.ID != "" {
			return rec.ID
		}
		return rec.Client + "|" + rec.Server + "|" + strconv.Itoa(int(rec.ServerPort)) + "|" + rec.SNI
	}
	heurScore := make(map[string]int, len(snap.Flows))
	for i := range snap.Flows {
		si, _ := dfi.Analyze(snap.Flows[i])
		heurScore[flowKey(snap.Flows[i])] = si.Score
	}
	sort.SliceStable(snap.Flows, func(i, j int) bool {
		return heurScore[flowKey(snap.Flows[i])] > heurScore[flowKey(snap.Flows[j])]
	})

	for _, rec := range snap.Flows {
		if r.security != nil {
			// 长连接在关闭前不会进入 closed.jsonl；这里把已出现大上行特征的
			// 活流交给 C2 观察，补上“只观察已关闭流”的盲区。
			r.security.ObserveLive(rec)
		}
		s := dfi.ScoreRecord(rec)
		hosts := r.labels.hostsFor(rec.Server)
		// TLS SNI 是流本身携带的真实目标，优先级高于 IP→host；否则
		// content-host 保护和已知广告 host 判断都会用错域名。
		host := rec.SNI
		if host == "" && len(hosts) > 0 {
			host = hosts[0]
		}
		if host != "" {
			s.Host = host
		}
		// 关联窗口在入口处就收流，而不是只在 block 阶段判断已知性；
		// 这样短流关闭后仍能从 closed.jsonl 补回窗口，候选自身若已被命中则跳过。
		isBlocked := r.labels.isBlocked(host)
		focus := r.focus.hit(host, rec.Server) || (rec.SNI != "" && rec.SNI != host && r.focus.hit(rec.SNI, rec.Server))
		if focus {
			r.st.FocusHits++
			// 页面端/潜在特征已证明该 host 有异常，流量分数加一档；
			// 仍要过模型与 host 门禁才会进 block 候选，避免 focus 单独误杀。
			if s.Score+8 > 100 {
				s.Score = 100
			} else {
				s.Score += 8
			}
			s.Verdict = "focus"
			s.Reasons = append(s.Reasons, "edge-focus")
		}
		r.assoc.Observe(rec, host, isBlocked, now)

		y, label, labelHost := r.label(rec, hosts, s.Score, focus)
		manual := false
		if labelHost != "" {
			s.Host = labelHost
			host = labelHost
			isBlocked = r.labels.isBlocked(host)
			focus = r.focus.hit(host, rec.Server)
		}
		if label != "" {
			s.Label = label
		}
		// 人工确认样本只按 flow_id 精确命中，不泛化到 host/IP；用于把真实
		// 漏广告流补进训练集，避免自动标签把 CDN 上的正常视频带成广告。
		if ms, ok := r.samples[rec.ID]; ok {
			y = 1
			label = "manual:" + ms.Label
			manual = true
			s.Label = label
			if ms.Source != "" {
				s.Reasons = append(s.Reasons, "manual-sample:"+ms.Source)
			}
		}
		// media-tap 只做影子证据：附加媒体分数/指纹/原因；只有
		// mitm-preflight 的清单/FLV 头高置信证据才可参与有限加权。
		if rec.ServerPort != 0 && rec.ServerPort != 80 && rec.ServerPort != 443 {
			r.st.NonstdPorts++
		}
		mediaHost := host
		if mediaHost == "" {
			mediaHost = rec.SNI
		}
		if mediaHost == "" {
			mediaHost = rec.Server
		}
		mediaHigh := false
		if ev, ok := r.media.Lookup(mediaHost, rec.ID, r.mediaPath(rec.Client, mediaHost)); ok {
			s.MediaScore = ev.Score
			s.MediaVerdict = ev.Verdict
			s.MediaKind = ev.Kind
			s.MediaFrames = ev.Frames
			s.MediaFingerprint = ev.Fingerprint
			s.MediaReasons = append([]string(nil), ev.Reasons...)
			r.st.MediaHits++
			if mediaManifestKind(ev.Kind) {
				r.st.MediaManifestHits++
			}
			if ev.Verdict == "ad" {
				s.Reasons = append(s.Reasons, "media-tap:ad")
				// 统一证据仲裁：清单级/首段容器级/多帧指纹的高置信证据给启发式
				// 分数一个有限加权。它不是单独放行条件，最终仍需 host + 内容域
				// 保护过关（media-evidence 分支还会再查一次 isDFIContentHost）。
				// 阈值可通过 -media-min-conf/-media-min-score 调整，默认下调到
				// 70，让旁路证据真正参与下发门而不是只记 media_hits。
				if ev.Confidence >= r.o.mediaMinConf || ev.Score >= r.o.mediaMinScore {
					mediaHigh = true
					s.Score += 20
					if s.Score > 100 {
						s.Score = 100
					}
					r.st.MediaGate++
					s.Reasons = append(s.Reasons, "media-arb:ad")
				}
			} else if ev.Verdict == "pass" && ev.MetadataOnly && ev.DurationMS > 0 && ev.DurationMS <= 15000 {
				// BVC2/加密素材无法解码时，旁路只剩容器元数据。只有 15 秒以内
				// 才接近插片广告的量级；红果正片普遍 50–130 秒，之前按 60 秒
				// 判断等于把正片全标成“短”。元数据只能证明“短”，不能证明
				// “广告”，所以这里只加弱分，不再置 mediaHigh。
				s.Score += 4
				if s.Score > 100 {
					s.Score = 100
				}
				r.st.MediaMetaSuspect++
				s.Reasons = append(s.Reasons, "media-meta:short-clip")
			} else if ev.Verdict == "suspect" && ev.MetadataOnly {
				// 加密素材（BVC2/ByteVC1）没有画面指纹，只能靠 URL 广告端点和
				// 时长档位给出元数据 suspect。它仍然是弱证据：只加少量分并计数，
				// 不置 mediaHigh，是否下发继续由 host/model/内容域门决定。
				add := 6
				for _, reason := range ev.Reasons {
					if strings.HasPrefix(reason, "url:ad-") {
						add = 12
						break
					}
				}
				s.Score += add
				if s.Score > 100 {
					s.Score = 100
				}
				r.st.MediaMetaSuspect++
				s.Reasons = append(s.Reasons, "media-meta:suspect")
			} else if ev.Verdict == "suspect" {
				s.Reasons = append(s.Reasons, "media-tap:suspect")
				// 高置信 suspect（通常是容器/清单特征接近广告形态）只给弱加权，
				// 不足以单独推定广告，但能让它在模型/score 边缘时被仲裁看到。
				if ev.Confidence >= 90 && ev.Score >= r.o.mediaMinScore {
					mediaHigh = true
					s.Score += 8
					if s.Score > 100 {
						s.Score = 100
					}
					r.st.MediaGate++
					s.Reasons = append(s.Reasons, "media-arb:suspect")
				}
			}
		}

		x := dfi.ModelFeaturesForHost(s.Features, rec, host)
		if host != "" {
			dfi.AddHostFeatures(x, r.hosts.Observe(host, rec.Client, rec.Server, rec.ID, now))
		}
		prob, _ := r.model.Probability(x)
		s.ModelProb = dfi.Round(prob * 100)
		s.Verdict = "pass"

		// gate 分层计数：先统计每个条件的通过量，再统计最终可下发量。
		r.st.GateFlows++
		if s.Score >= 55 {
			r.st.GateScore++
		}
		if prob >= r.modelThr {
			r.st.GateModel++
		}
		if host != "" {
			r.st.GateHost++
		}
		// 精确广告 host 是白名单式枚举（红果/番茄 -ad 分片、字节 p*-ad-sign、
		// ads*-normal-lq/lf），本身就是强广告端点，不能再要求模型概率同时过线，
		// 否则模型在夜间/低样本时概率偏低，精确广告 host 会被整体漏掉。
		narrowHost := host != "" && isNarrowAdHost(host)
		narrow := r.o.narrowAdGate && narrowHost
		if narrow {
			r.st.GateNarrow++
			s.Reasons = append(s.Reasons, "narrow-ad-host")
		}
		// 高置信路径：精确广告 host、广告语义 host + 模型、已知广告 host、
		// 媒体前置预检证据、边缘 focus 五类输入之一成立才允许下发。
		// 普通流不再用“全局分数 + 模型”硬凑；普通视频/QUIC 形状和已知
		// 但非广告语义的 host 继续跳过。isDFIContentHost 负责最后一道
		// 内容域保护，避免把 B 站/抖音/飞书等正常 CDN 误当成广告。
		adHost := isDFIAdHost(host)
		highConf := false
		highReason := ""
		if host != "" && r.o.highConfGate {
			switch {
			// 窄广告 host 是精确域名（*-ad.qznovelvod.com、p*-ad-sign.byteimg.com、
			// ads*-normal-lq.zijieapi.com），低包数的 beacon 也应当能下发。
			// 精确广告 host 本身就是强终点：枚举后缀已经排除了 -reading-video
			// 等正片域，模型概率只作为旁路证据，不能再作为放行前置条件。
			case narrow:
				highConf = true
				highReason = "narrow-ad-host"
			case adHost && s.Score >= r.o.highConfMinScore && prob >= modelProbGate(r.o.highConfMinProb, r.modelThr):
				highConf = true
				highReason = "ad-host-model"
			case isBlocked && r.o.highConfKnown && (adHost || narrow) && s.Score >= 45:
				highConf = true
				highReason = "known-ad-host"
			}
		}
		if mediaHigh && host != "" && s.Score >= 40 && !isDFIContentHost(host) {
			// 共用视频 CDN：同一个 host 既发正片又发广告素材，DFI 只认 host，
			// 一旦按媒体证据下发就会把正片一起封。这类 host 交给 path/bucket
			// 规则精确命中，DFI 不下发。
			if isSharedVideoCDNHost(host) {
				r.st.MediaSharedSkip++
			} else if s.Class == "video-stream" || s.Class == "quic-video" {
				// 视频流是正片的主形状，媒体分数不能单独成立：要么模型概率
				// 过阈值，要么有“确定性证据”（见 mediaVideoDefinitive）。
				allow, manifestDef := mediaVideoDefinitive(prob, r.modelThr, s.MediaVerdict, s.MediaKind, s.MediaScore, s.MediaFingerprint)
				if allow {
					highConf = true
					highReason = "media-evidence"
					if manifestDef {
						r.st.MediaManifestArb++
					}
				} else {
					r.st.MediaVideoGuard++
				}
			} else {
				highConf = true
				highReason = "media-evidence"
			}
		}
		// edge-focus 只有“形状 + 焦点”两类弱证据，门限必须用配置的高置信概率
		// 底线（dfi_high_conf_min_prob），不能退到校准切点：真机校准切点是
		// 0.0159（1.6%），拿它当整站封禁门限会把 2.9% 概率的长视频站流判成
		// 高置信。视频流形状更要直接排除——正片和视频广告的流量形状相同，
		// focus 无法区分，按整站封会把 v.qq.com 这类站点整体黑掉（白屏事故）。
		if !highConf && focus && s.Score >= 55 && prob >= r.o.highConfMinProb {
			if s.Class == "video-stream" || s.Class == "quic-video" {
				s.Reasons = append(s.Reasons, "focus-video-guard")
			} else {
				highConf = true
				highReason = "edge-focus"
			}
		}
		// 所有高置信路径统一做内容域保护。之前只有 media 路径检查，
		// narrow/ad-host 仍可能把正常 CDN 的 -ad. 子域误封。
		if highConf && host != "" && isDFIContentHost(host) && !isDFIAdHost(host) {
			highConf = false
			highReason = "content-host"
		}
		if highConf {
			r.st.GateHighConf++
			if isBlocked {
				r.st.HighConfKnown++
			}
			switch highReason {
			case "narrow-ad-host":
				r.st.HighConfNarrow++
			case "ad-host-model":
				r.st.HighConfAdHost++
			case "known-ad-host":
				r.st.HighConfKnownHit++
			case "media-evidence":
				r.st.HighConfMedia++
			case "edge-focus":
				r.st.HighConfFocus++
			}
			s.Reasons = append(s.Reasons, "high-conf:"+highReason)
		}
		// 未达到高置信的已知 host / 视频形状不重复下发，但保留计数，
		// 方便区分“没有候选”和“候选被安全边界挡掉”。
		if isBlocked && !highConf {
			r.st.GateKnown++
			skippedKnown++
		}
		if !highConf && (s.Class == "video-stream" || s.Class == "quic-video") && host != "" {
			r.st.GateVideo++
			skippedVideo++
		}
		allPass := highConf
		wouldBlock := false
		if allPass {
			r.st.GateAll++
			wouldBlock = true
			r.st.WouldBlock++
		}

		if label != "" {
			splitKey := host
			if splitKey == "" {
				splitKey = rec.ID
			}
			sampleKey := rec.ID
			if sampleKey == "" {
				sampleKey = fmt.Sprintf("%s|%s|%d|%s", rec.Client, rec.Server, rec.ServerPort, rec.Proto)
			}
			if !manual && r.holdout.Observe(splitKey, sampleKey, host, x, y, label, now) {
				s.Verdict = "holdout"
				r.metricsDirty = true
			} else {
				limit := r.o.learnMax
				learned := learnedPos
				if y == 0 {
					limit = r.o.learnMax / 4
					learned = learnedNeg
					if r.model.Negatives > 8*r.model.Positives+80 {
						limit = 0
					}
				}
				if limit > 0 && learned < limit && r.shouldTrain(rec.ID, now) {
					r.model.TrainWeighted(x, y, label, 0.08, labelWeight(label))
					r.st.Learned++
					if y > 0 {
						learnedPos++
						r.st.LearnedPositive++
					} else {
						learnedNeg++
						r.st.LearnedNegative++
					}
				}
			}
		}
		if y > 0 && r.o.mode == "learn" && s.Verdict != "holdout" {
			s.Verdict = "learn-positive"
		}
		// 拦截模式即使模型已 ready 也继续在线训练，否则模型会停在旧分布上，
		// 概率长期上不去；训练标签来自现有引擎的独立证据，不会因为 DFI 自己拦过就自证。
		if r.blocking() && ready && wouldBlock && !r.o.securityOnly {
			s.Verdict = "block"
			blocked++
			r.st.HighConfBlocks++
			if host != "" {
				r.blockHosts[host] = struct{}{}
			} else {
				r.blockHosts[rec.Server] = struct{}{}
			}
			blockEntries = append(blockEntries, dfi.BlockEntry{
				Host:        host,
				IP:          rec.Server,
				Port:        rec.ServerPort,
				Proto:       rec.Proto,
				Class:       s.Class,
				Score:       s.Score,
				Probability: dfi.Round(prob * 100),
				Reason:      strings.Join(s.Reasons, "; "),
				ExpiresAt:   now.Add(2 * time.Minute),
			})
		}
		// 影子模式只记录 would-block，不写 block.json；即使模型已 ready 也不执行。
		if r.effective == "shadow" && wouldBlock {
			s.Verdict = "shadow-block"
			r.logShadow(rec, s, host, prob, ready, now)
		}
		if s.Score >= r.o.minScore || s.ModelProb >= r.modelThr*100 {
			scored = append(scored, s)
			suspicious++
			if s.Score > maxScore {
				maxScore = s.Score
				topClass = s.Class
			}
		}
	}
	dfi.Rank(scored)
	r.st.SkippedKnown = uint64(skippedKnown)
	r.st.SkippedVideo = uint64(skippedVideo)
	if len(scored) > r.o.top {
		scored = scored[:r.o.top]
	}
	if len(blockEntries) > 200 {
		blockEntries = blockEntries[:200]
	}
	r.st.BlocksEmitted = uint64(len(blockEntries))
	r.st.UniqueBlockHosts = len(r.blockHosts)

	assocs := r.assoc.Snapshot(now)
	assocTotal := len(assocs)
	if len(assocs) > 100 {
		assocs = assocs[:100]
	}
	assocBlocked := 0
	assocFiltered := 0
	assocSame, assocCross := 0, 0
	for _, a := range assocs {
		if a.Scope == "cross-ip" {
			assocCross++
		} else {
			assocSame++
		}
	}
	// 关联候选默认只观察；显式打开 dfi_assoc_block 后才允许它下发。
	// 这里仍要求模型 ready、能还原到候选域名，且候选域名不能是内容域名本身
	// 或其父域，避免把同一 CDN 的正片一起拦掉。跨 IP 候选还需要单独开关。
	if r.blocking() && ready && r.o.assocBlock && !r.o.securityOnly {
		for _, a := range assocs {
			if a.Score < r.o.assocMinScore {
				continue
			}
			if a.Scope == "cross-ip" && !r.o.assocCrossIP {
				continue
			}
			if a.CandidateHost == "" || a.ContentHost == "" || unsafeAssocHost(a.CandidateHost, a.ContentHost) {
				assocFiltered++
				continue
			}
			// 关联候选必须自身带广告语义：connectivitycheck、DNS、系统服务等
			// 普通 host 即使被模型关联到，也绝不能下发成 SNI/DFI block。
			if isDFIInfraHost(a.CandidateHost) || !isDFIAdHost(a.CandidateHost) {
				assocFiltered++
				continue
			}
			if r.labels.isBlocked(a.CandidateHost) {
				continue
			}
			dup := false
			for _, be := range blockEntries {
				if strings.EqualFold(be.Host, a.CandidateHost) {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			blockEntries = append(blockEntries, dfi.BlockEntry{
				Host:      a.CandidateHost,
				IP:        a.Server,
				Port:      a.ServerPort,
				Proto:     a.Proto,
				Class:     "video-ad-assoc",
				Score:     a.Score,
				Reason:    "视频广告关联: " + strings.Join(a.Reasons, "; "),
				ExpiresAt: now.Add(2 * time.Minute),
			})
			if a.CandidateHost != "" {
				r.blockHosts[a.CandidateHost] = struct{}{}
			}
			assocBlocked++
		}
	}
	if len(blockEntries) > 200 {
		blockEntries = blockEntries[:200]
	}
	r.st.BlocksEmitted = uint64(len(blockEntries))
	r.st.UniqueBlockHosts = len(r.blockHosts)
	r.st.AssocFlows = r.assoc.Len()
	r.st.AssocCandidates = assocTotal
	r.st.AssocSameIP = assocSame
	r.st.AssocCrossIP = assocCross
	r.st.AssocBlocks += uint64(assocBlocked)
	r.st.AssocFiltered += uint64(assocFiltered)
	r.st.BlocksEmitted = uint64(len(blockEntries))
	r.refreshHoldout(false)
	r.updateAutoMode(now)

	out := dfi.Snapshot{
		GeneratedAt:           now,
		SourceUpdated:         snap.GeneratedAt,
		Mode:                  r.effective,
		TotalFlows:            len(snap.Flows),
		Suspicious:            suspicious,
		Blocked:               blocked + assocBlocked,
		MinScore:              r.o.minScore,
		ModelSamples:          r.model.Samples,
		Flows:                 scored,
		AssociationCandidates: assocTotal,
		Associations:          assocs,
		AssocBlocked:          assocBlocked,
		MediaEvidence:         r.media.Count(),
		MediaAd:               r.media.AdCount(),
		MediaHits:             int(r.st.MediaHits),
		MediaGate:             r.st.MediaGate,
		NonstdPorts:           int(r.st.NonstdPorts),
	}
	if err := writeJSON(filepath.Join(r.o.outDir, "latest.json"), &out); err != nil {
		return err
	}
	if err := writeJSON(r.o.blockPath, &dfi.BlockFile{
		GeneratedAt: now,
		Mode:        r.effective,
		Ready:       ready && r.blocking(),
		Threshold:   r.o.threshold,
		Entries:     blockEntries,
	}); err != nil {
		return err
	}

	r.st.SourceUpdated = snap.GeneratedAt
	r.st.SourceAgeSec = sourceAge
	r.st.Snapshots++
	r.st.FlowsScored += uint64(len(snap.Flows))
	r.st.Suspicious = uint64(suspicious)
	r.st.MaxScore = maxScore
	r.st.TopClass = topClass
	r.st.Mode = r.o.mode
	r.st.EffectiveMode = r.effective
	return nil
}

func (r *runner) refreshHoldout(force bool) {
	if r.holdout == nil {
		return
	}
	if !force && !r.metricsDirty && !r.metricsAt.IsZero() {
		return
	}
	if !force && !r.metricsAt.IsZero() && time.Since(r.metricsAt) < 10*time.Second {
		return
	}
	m := r.holdout.EvaluateGate(r.model, r.o.threshold, r.o.autoMinPrecision)
	r.st.HoldoutSamples = m.Samples
	r.st.HoldoutPositives = m.Positives
	r.st.HoldoutNegatives = m.Negatives
	r.st.HoldoutPositiveFloor = r.holdout.PositiveFloor()
	r.st.HoldoutPositiveFloorActive = r.holdout.PositiveFloorActive()
	r.st.HoldoutEvaluationReady = m.EvaluationReady
	r.st.HoldoutPrecision = dfi.Round(m.Precision * 100)
	r.st.HoldoutRecall = dfi.Round(m.Recall * 100)
	r.st.HoldoutF1 = dfi.Round(m.F1 * 100)
	r.st.HoldoutAccuracy = dfi.Round(m.Accuracy * 100)
	r.st.HoldoutPRAUC = dfi.Round(m.PRAUC * 100)
	r.st.HoldoutThreshold = m.Threshold
	r.st.HoldoutMaxPositiveProb = m.MaxPositiveProb
	r.st.HoldoutBestF1 = dfi.Round(m.BestF1 * 100)
	r.st.HoldoutBestF1Threshold = m.BestF1Threshold
	r.st.HoldoutBestF1Precision = dfi.Round(m.BestF1Precision * 100)
	r.st.HoldoutBestF1Recall = dfi.Round(m.BestF1Recall * 100)
	r.st.HoldoutBrier = dfi.Round(m.Brier)
	r.st.HoldoutECE = dfi.Round(m.ECE)
	if m.GateThreshold > 0 {
		r.st.HoldoutGateThreshold = m.GateThreshold
		r.st.HoldoutGatePrecision = dfi.Round(m.GatePrecision * 100)
		r.st.HoldoutGateRecall = dfi.Round(m.GateRecall * 100)
	}
	r.st.HoldoutRecallAtP95 = dfi.Round(m.RecallAtPrecision95 * 100)
	r.st.HoldoutStrongPositives = m.StrongPositives
	r.st.HoldoutStrongPrecision = dfi.Round(m.StrongPrecision * 100)
	r.st.HoldoutStrongRecall = dfi.Round(m.StrongRecall * 100)
	r.st.HoldoutFN = m.FN
	r.st.HoldoutNearMiss = m.NearMiss
	r.st.HoldoutFNBands = m.FNBands
	r.st.HoldoutMissed = m.Missed
	if !m.UpdatedAt.IsZero() {
		r.st.HoldoutUpdatedAt = m.UpdatedAt
	}
	r.metrics = m
	r.metricsAt = time.Now()
	r.metricsDirty = false
	r.tuneThreshold(r.metricsAt)
	r.maintainBaseline(r.metricsAt)
	r.saveState(r.metricsAt)
}

// saveState 以 5 分钟为节流把 holdout 与阈值状态落盘，供重启后恢复。
// 两件事都不参与请求热路径，写文件的开销可以忽略。
func (r *runner) saveState(now time.Time) {
	if !r.holdoutSaved.IsZero() && now.Sub(r.holdoutSaved) < 5*time.Minute {
		return
	}
	r.holdoutSaved = now
	if snaps := r.holdout.Snapshot(); len(snaps) > 0 {
		if err := dfi.SaveSnapshot(r.holdoutPath, dfi.HoldoutFile{Version: 1, SavedAt: now, Samples: snaps}); err != nil {
			r.logger.Printf("holdout: save: %v", err)
		}
	}
	r.saveThreshold()
}

func (r *runner) saveThreshold() {
	st := dfi.ThresholdState{
		Threshold:      r.o.threshold,
		ModelThreshold: r.modelThr,
		Tuned:          r.st.ThresholdTuned,
		TunedAt:        r.st.ThresholdTunedAt,
	}
	if err := dfi.SaveSnapshot(r.thresholdPath, st); err != nil {
		r.logger.Printf("threshold: save: %v", err)
	}
}

// blocking 是当前实际执行模式，可能是手动 block，也可能是 auto 达标后的 block。
func (r *runner) blocking() bool {
	return r.effective == "block"
}

// updateAutoMode 在每次快照后判定及格线。auto 模式先以 shadow 运行；
// 三个不同的 holdout 评估且持续 45 秒达标才切 block，连续 2 分钟不达标
// 退回 shadow，并冷却 5 分钟，避免单个评估窗口造成拦截模式抖动。
func (r *runner) updateAutoMode(now time.Time) {
	gate := dfi.AutoGate{
		MinSamples:   r.o.minSamples,
		MinPositives: r.o.minPositives,
		MinHoldout:   r.o.autoMinHoldout,
		MinPrecision: r.o.autoMinPrecision,
		MinRecall:    r.o.autoMinRecall,
		MinAccuracy:  r.o.autoMinAccuracy,
	}
	res := gate.Check(r.model, r.metrics)
	if res.Pass && !r.metrics.UpdatedAt.IsZero() && now.Sub(r.metrics.UpdatedAt) > 10*time.Minute {
		res = dfi.GateResult{Reason: "holdout 评估已过期"}
	}
	r.st.AutoGatePass = res.Pass
	r.st.AutoGateReason = res.Reason
	r.st.AutoPassWindows = r.autoPassWindows
	r.st.AutoPassSince = r.autoPassSince
	r.st.AutoCooldownUntil = r.autoCooldownUntil
	if r.o.mode != "auto" {
		r.effective = r.o.mode
		r.st.AutoMode = false
		return
	}
	r.st.AutoMode = true
	if res.Pass {
		r.autoFailSince = time.Time{}
		if r.effective == "block" {
			return
		}
		metricAt := r.metrics.UpdatedAt
		if metricAt.IsZero() {
			metricAt = now
		}
		if metricAt.After(r.autoLastMetricAt) {
			r.autoLastMetricAt = metricAt
			if r.autoPassSince.IsZero() {
				r.autoPassSince = now
			}
			r.autoPassWindows++
		}
		r.st.AutoPassWindows = r.autoPassWindows
		r.st.AutoPassSince = r.autoPassSince
		if now.Before(r.autoCooldownUntil) {
			r.st.AutoGateReason = "holdout 达标，毕业冷却中"
			return
		}
		if r.autoPassWindows < 3 || now.Sub(r.autoPassSince) < 45*time.Second {
			r.st.AutoGateReason = fmt.Sprintf("holdout 达标，连续确认 %d/3", r.autoPassWindows)
			return
		}
		r.effective = "block"
		r.st.AutoPromotions++
		r.st.AutoChangedAt = now
		r.st.AutoGateReason = "连续 holdout 评估达标"
		r.logger.Printf("auto block: promoted after %d evaluations (%s)", r.autoPassWindows, res.Reason)
		return
	}
	r.autoPassSince = time.Time{}
	r.autoLastMetricAt = time.Time{}
	r.autoPassWindows = 0
	r.st.AutoPassWindows = 0
	r.st.AutoPassSince = time.Time{}
	if r.effective == "block" {
		if r.autoFailSince.IsZero() {
			r.autoFailSince = now
		}
		if now.Sub(r.autoFailSince) >= 2*time.Minute {
			r.effective = "shadow"
			r.st.AutoDemotions++
			r.st.AutoChangedAt = now
			r.autoFailSince = time.Time{}
			r.autoCooldownUntil = now.Add(5 * time.Minute)
			r.st.AutoCooldownUntil = r.autoCooldownUntil
			r.logger.Printf("auto block: demoted to shadow (%s)", res.Reason)
		}
	} else {
		r.autoFailSince = time.Time{}
	}
}

// loadBaseline 读取基线快照（首次调用时）。缺失属正常：用零值表示“没有基线”。
func (r *runner) loadBaseline() {
	if r.baselineLoaded {
		return
	}
	r.baselineLoaded = true
	b, err := dfi.LoadBaseline(r.baselinePath)
	if err != nil {
		return
	}
	r.baseline = b
	r.st.BaselineAccuracy = dfi.Round(b.Accuracy * 100)
	r.st.BaselineF1 = dfi.Round(b.F1 * 100)
	r.st.BaselineSamples = b.Samples
	r.st.BaselineAt = b.UpdatedAt
	if b.UpdatedAt.IsZero() == false {
		r.logger.Printf("baseline: loaded %s acc=%.1f f1=%.1f samples=%d", b.UpdatedAt.Format("01-02 15:04"), b.Accuracy*100, b.F1*100, b.Samples)
	}
}

// tuneThreshold 在 holdout 达到统计规模后，按“precision 不低于门禁下限”的
// best-F1 点小幅调整生产阈值。只在改善明显（F1 +2 个点）且 10 分钟内没调过时动，
// 避免阈值跟着噪声抖动。
func (r *runner) tuneThreshold(now time.Time) {
	r.st.ThresholdCurrent = r.o.threshold
	r.st.ModelThresholdCurrent = r.modelThr
	if r.holdout == nil || r.model == nil || r.metrics.Samples == 0 {
		return
	}
	if r.metrics.PositiveFloorActive || r.metrics.Samples < r.o.autoMinHoldout {
		return
	}
	// 校准只看样本量本身，不看旧阈值下的指标；但样本太少时“精度 100%”
	// 只是偶然，所以在保底和总量上都要够厚才允许移动阈值。
	if r.metrics.Positives < 32 || r.metrics.Samples < 400 {
		return
	}
	if !r.thresholdTunedAt.IsZero() && now.Sub(r.thresholdTunedAt) < 10*time.Minute {
		return
	}
	cand := 0.0
	gate := dfi.Metrics{}
	if g := r.holdout.EvaluateGate(r.model, r.o.threshold, r.o.autoMinPrecision); g.GateThreshold > 0 {
		cand = g.GateThreshold
		gate = g
	} else {
		// 没有任何切点能达到精度门禁：模型在当前数据上不可分离，
		// 保持原阈值不动，只把诊断口径写进状态，供后续离线重训决策。
		r.st.ModelGateUnreachable = true
		r.st.ModelGateBestPrecision = dfi.Round(r.metrics.BestF1Precision * 100)
		if r.gateLogAt.IsZero() || now.Sub(r.gateLogAt) >= 10*time.Minute {
			r.gateLogAt = now
			r.logger.Printf("calibration: no threshold meets precision %.0f%% (best f1 precision %.1f%% at %.3f, max positive prob %.3f)",
				r.o.autoMinPrecision*100, r.metrics.BestF1Precision*100, r.metrics.BestF1Threshold, r.metrics.MaxPositiveProb)
		}
		return
	}
	r.st.ModelGateUnreachable = false
	if cand < 0.01 || cand > 0.95 {
		return
	}
	// 安全纠偏：当前阈值下的 precision 已经低于门禁，而门禁切点本身达标，
	// 即使移动幅度不到 0.02 或 F1 增益不足也要移过去——否则模型会长期
	// 停在“精度不达标但阈值不动”的状态（生产曾卡在 83.97% vs 门禁 85%，
	// 门禁切点 85.12% 只差 0.004 却被 0.02 死区挡住）。
	safety := gate.GateThreshold > 0 && gate.GatePrecision >= r.o.autoMinPrecision &&
		r.metrics.Precision < r.o.autoMinPrecision && cand > r.o.threshold
	if math.Abs(cand-r.o.threshold) < 0.02 && !safety {
		return
	}
	m := r.holdout.Evaluate(r.model, cand)
	// 概率尺度没校准的模型，校准切点可能一次下移很大（0.85 → 0.26）。
	// 这种大幅下移只在“门禁切点本身成立”时才接受：精度不低于门禁、
	// 且召回确实显著提升，否则宁可不动阈值。
	if math.Abs(cand-r.o.threshold) > 0.5 {
		if gate.GatePrecision < r.o.autoMinPrecision || gate.GateRecall < 0.5 {
			if r.gateLogAt.IsZero() || now.Sub(r.gateLogAt) >= 10*time.Minute {
				r.gateLogAt = now
				r.logger.Printf("calibration: large move %.3f -> %.3f rejected (gate precision %.1f%%, recall %.1f%%)",
					r.o.threshold, cand, gate.GatePrecision*100, gate.GateRecall*100)
			}
			return
		}
	}
	if !safety && !dfi.ShouldRetune(r.metrics, m, r.o.threshold, cand, r.o.autoMinHoldout, r.o.autoMinPrecision, dfi.DefaultRetuneGain) {
		if r.gateLogAt.IsZero() || now.Sub(r.gateLogAt) >= 10*time.Minute {
			r.gateLogAt = now
			r.logger.Printf("calibration: retune rejected cur(%.3f prec %.1f%% f1 %.3f samples %d) cand(%.3f prec %.1f%% f1 %.3f samples %d)",
				r.o.threshold, r.metrics.Precision*100, r.metrics.F1, r.metrics.Samples,
				cand, m.Precision*100, m.F1, m.Samples)
		}
		return
	}
	r.logger.Printf("threshold: %.3f -> %.3f (holdout f1 %.1f%% -> %.1f%%, precision %.1f%% -> %.1f%%, ece %.3f)",
		r.o.threshold, cand, r.metrics.F1*100, m.F1*100, r.metrics.Precision*100, m.Precision*100, m.ECE)
	r.o.threshold = cand
	r.modelThr = cand
	r.thresholdTunedAt = now
	r.st.ThresholdCurrent = cand
	r.st.ThresholdTuned++
	r.st.ThresholdTunedAt = now
	r.saveThreshold()
}

// maintainBaseline 做两件事：
//  1. 与基线比较，连续 10 分钟退化就置 baseline_drift 并记一次日志（只观测，不改模式）；
//  2. 在没有退化、指标不低于基线且距上次刷新 ≥30 分钟时刷新基线快照。
func (r *runner) maintainBaseline(now time.Time) {
	r.loadBaseline()
	r.st.ThresholdCurrent = r.o.threshold
	if r.metrics.Samples == 0 {
		return
	}
	drift := dfi.CompareBaseline(r.baseline, r.metrics)
	// 只有基线本身是“可用结论”时才有比较意义：没有正样本命中的基线
	// 说明当时模型还不会区分，直接比较会得出假漂移。
	if r.baseline.Samples > 0 && r.baseline.F1 > 0 {
		if drift.Degraded {
			if r.driftSince.IsZero() {
				r.driftSince = now
				r.st.BaselineDriftSince = now
			}
			if now.Sub(r.driftSince) >= 10*time.Minute {
				r.st.BaselineDrift = true
				if !r.driftLogged {
					r.driftLogged = true
					r.logger.Printf("baseline drift: accuracy %.1f%% (delta %+.1fpp) f1 %.1f%% (delta %+.1fpp)",
						r.metrics.Accuracy*100, drift.AccuracyDelta*100, r.metrics.F1*100, drift.F1Delta*100)
				}
			}
		} else {
			r.driftSince = time.Time{}
			r.st.BaselineDrift = false
			r.st.BaselineDriftSince = time.Time{}
			r.driftLogged = false
		}
	}
	if r.metrics.Samples < r.o.autoMinHoldout || r.metrics.PositiveFloorActive {
		return
	}
	// 只有评估结论真正可用（正样本达标且区分能力非零）才写基线，
	// 否则“全判负”的模型也会被固化成基线，之后漂移判断全失效。
	if !r.metrics.EvaluationReady || r.metrics.F1 <= 0 || r.metrics.Precision <= 0 {
		return
	}
	needRefresh := r.baseline.Samples == 0 ||
		(!r.st.BaselineDrift && r.metrics.F1 >= r.baseline.F1 && now.Sub(r.baseline.UpdatedAt) >= 30*time.Minute)
	if !needRefresh {
		return
	}
	b := dfi.BaselineFromMetrics(r.metrics, r.o.mode)
	if err := dfi.SaveBaseline(r.baselinePath, b); err != nil {
		r.logger.Printf("baseline save: %v", err)
		return
	}
	r.baseline = b
	r.st.BaselineAccuracy = dfi.Round(b.Accuracy * 100)
	r.st.BaselineF1 = dfi.Round(b.F1 * 100)
	r.st.BaselineSamples = b.Samples
	r.st.BaselineAt = b.UpdatedAt
	r.st.BaselineDriftSince = time.Time{}
}

func (r *runner) logShadow(rec flow.Record, s dfi.Scored, host string, prob float64, ready bool, now time.Time) {
	if host == "" {
		return
	}
	if last, ok := r.shadowSeen[host]; ok && now.Sub(last) < 10*time.Minute {
		return
	}
	r.shadowSeen[host] = now
	if len(r.shadowSeen) > 2048 {
		for h, t := range r.shadowSeen {
			if now.Sub(t) > 30*time.Minute {
				delete(r.shadowSeen, h)
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(r.o.shadowLog), 0o755); err != nil {
		r.logger.Printf("shadow mkdir: %v", err)
		return
	}
	if fi, err := os.Stat(r.o.shadowLog); err == nil && fi.Size() > 32*1024*1024 {
		_ = os.Rename(r.o.shadowLog, r.o.shadowLog+".1")
	}
	ev := struct {
		Time    time.Time `json:"time"`
		Host    string    `json:"host"`
		IP      string    `json:"ip"`
		Port    uint16    `json:"port"`
		Proto   string    `json:"proto"`
		Class   string    `json:"class"`
		Score   int       `json:"score"`
		Prob    float64   `json:"probability"`
		Ready   bool      `json:"ready"`
		Reasons []string  `json:"reasons,omitempty"`
	}{
		Time: now, Host: host, IP: rec.Server, Port: rec.ServerPort, Proto: rec.Proto,
		Class: s.Class, Score: s.Score, Prob: dfi.Round(prob * 100), Ready: ready, Reasons: s.Reasons,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(r.o.shadowLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		r.logger.Printf("shadow open: %v", err)
		return
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		r.logger.Printf("shadow write: %v", err)
	}
	f.Close()
	r.st.ShadowEmitted++
}

func labelWeight(label string) float64 {
	switch label {
	case "engine-block":
		// 已知被现有规则拦截，但这不是 DFI 的目标未知流。权重再降一档：
		// 这类正例的流形状与普通流量高度重叠，权重过高会把模型往“域名词法”
		// 偏移，进而放大对正常 CDN 的误报。保留 0.35 只为学习形状先验。
		return 0.35
	case "heuristic-positive":
		return 0.15
	case "engine-allow":
		// 未被拦截的短小流只是弱负例，不等于真负例。
		return 0.30
	case "heuristic-negative":
		return 0.20
	default:
		return 1
	}
}

func (r *runner) shouldTrain(id string, now time.Time) bool {
	if id == "" {
		return true
	}
	last, ok := r.train[id]
	if ok && now.Sub(last) < 30*time.Second {
		return false
	}
	r.train[id] = now
	if len(r.train) > 4096 {
		for k, t := range r.train {
			if now.Sub(t) > 10*time.Minute {
				delete(r.train, k)
			}
		}
	}
	return true
}

// dfiInfraHosts 是“被其它引擎拦了，但不应该作为 DFI 广告正样本”的基础设施域名。
// 典型是 DoH/DNS 端点：拦它属于 DNS 层策略，流形状和广告流量完全不同，
// 把它当正样本会拉低 holdout precision（r81 只有 72.73%）。
var dfiInfraHosts = map[string]bool{
	"dns.alidns.com":          true,
	"doh.alidns.com":          true,
	"dns.google":              true,
	"doh.pub":                 true,
	"dns.qq.com":              true,
	"doh.360.cn":              true,
	"doh.opendns.com":         true,
	"doh.mullvad.net":         true,
	"doh.cleanbrowsing.org":   true,
	"use-application-dns.net": true,
	"dns.cloudflare.com":      true,
	"doh.cloudflare.com":      true,
}

func isDFIInfraHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	if dfiInfraHosts[host] {
		return true
	}
	// 只匹配明确的 DoH 子域/服务名，不用宽泛的 ".doh."，避免误伤正常站点。
	for _, suf := range []string{".doh.alidns.com", ".doh.pub", ".dns.google"} {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}

// isDFIContentHost 是最后一道内容域保护。DFI 的 known 标签可能来自旧的
// 误拦截或 SNI 列表，不能把 B 站/抖音/飞书等内容 CDN 当作广告 host 再阻断。
// 这里只放行明确的正常内容域，广告子域仍应走 isDFIAdHost 的精确判断。
func isDFIContentHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, suf := range []string{
		".hdslb.com", ".bilivideo.com", ".bilibili.com",
		".doubao.com", ".feishu.cn", ".larkoffice.com",
		".douyin.com", ".iesdouyin.com", ".douyinvod.com",
		".byteimg.com", ".pstatp.com", ".ixigua.com", ".ixiguavideo.com",
		".snssdk.com", ".amemv.com", ".huoshan.com", ".zjcdn.com",
		".adguard.org", ".kafan.cn", ".hicloud.com",
		// 长视频正片站/CDN：整站封禁会把 HTML 与播放器一起封掉，
		// 只需要靠规则与分片级判定处理其贴片，DFI 不得下发 host 级封禁。
		".v.qq.com", ".video.qq.com", ".qqvideo.com", ".tc.qq.com",
		".iqiyi.com", ".iqiyi.net", ".youku.com", ".mgtv.com", ".le.com",
	} {
		if host == strings.TrimPrefix(suf, ".") || strings.HasSuffix(host, suf) {
			return true
		}
	}
	return false
}

// label 返回弱标签：优先用 DNS 映射到现有引擎拦截过的域名；
// 没有域名时用启发式极端样本兜底，保证冷启动也有正负样本。
func (r *runner) label(rec flow.Record, hosts []string, score int, focus bool) (int, string, string) {
	// 基础设施域名不参与 DFI 训练：它们被 DNS/DoH 规则拦截并不代表
	// 流级行为像广告，混进正样本会直接污染 holdout 的 precision。
	if isDFIInfraHost(rec.SNI) {
		return 0, "", rec.SNI
	}
	var usableHosts []string
	for _, h := range hosts {
		if !isDFIInfraHost(h) {
			usableHosts = append(usableHosts, h)
		}
	}
	// 内容域保护必须先于 engine-block：旧 SNI/URL 规则曾经误拦过 bilibili、
	// douyin 等正常内容域，如果把这些流继续标成正样本，会反过来训练 DFI
	// 封禁内容 CDN。内容域命中只作为弱负样本/跳过，不参与广告正样本。
	if h := rec.SNI; isDFIContentHost(h) && !isDFIAdHost(h) {
		return 0, "content-host", h
	}
	for _, h := range usableHosts {
		if isDFIContentHost(h) && !isDFIAdHost(h) {
			return 0, "content-host", h
		}
	}
	// DNS map 通常只覆盖已放行的解析结果；被 DNS 前置阻断的广告域名没有 IP
	// 映射。TLS SNI 是流本身携带的真实目标，优先级高于 IP→host。
	if rec.SNI != "" && r.labels.isBlocked(rec.SNI) {
		return 1, "engine-block", rec.SNI
	}
	for _, h := range usableHosts {
		if r.labels.isBlocked(h) {
			return 1, "engine-block", h
		}
	}
	if len(usableHosts) > 0 {
		// 有域名但没有被现有引擎拦截：作为弱负样本；只取低分/短流，避免把视频误标成负。
		// 被 URL 规则标成“媒体关注”的 host 不写负标签，避免 DFI 把待复核样本学成正常。
		if focus {
			return 0, "", usableHosts[0]
		}
		if score <= 35 && rec.Bytes <= 512*1024 {
			return 0, "engine-allow", usableHosts[0]
		}
		return 0, "", usableHosts[0]
	}
	if rec.SNI != "" {
		if score <= 35 && rec.Bytes <= 512*1024 {
			return 0, "engine-allow", rec.SNI
		}
		return 0, "", rec.SNI
	}
	if score >= 80 {
		return 1, "heuristic-positive", ""
	}
	if score <= 15 {
		return 0, "heuristic-negative", ""
	}
	return 0, "", ""
}

// closedCheckpoint 记录 closed.jsonl 已消费到的字节位置。
// 只存 offset/size，不存 inode：流量日志按大小滚动时会从 0 重新判断。
type closedCheckpoint struct {
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	Head   string `json:"head,omitempty"` // 文件头指纹，用于识别日志轮转
}

func closedCheckpointPath(outDir string) string {
	return filepath.Join(outDir, "closed.offset")
}

func loadClosedOffset(outDir, closedPath string) int64 {
	p := closedCheckpointPath(outDir)
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	var cp closedCheckpoint
	if json.Unmarshal(b, &cp) != nil || cp.Offset < 0 {
		return 0
	}
	if fi, err := os.Stat(closedPath); err == nil {
		if fi.Size() < cp.Offset || cp.Size > 0 && fi.Size() < cp.Size {
			return 0
		}
	}
	// 文件大小可能已经超过旧 offset（轮转后的新文件继续写入），仅靠
	// size 比较无法识别。文件头变化就从头读，避免跳过新文件开头。
	if cp.Head != "" && closedHead(closedPath) != cp.Head {
		return 0
	}
	return cp.Offset
}

func closedHead(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 128)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

func saveClosedOffset(outDir, closedPath string, offset int64) {
	cp := closedCheckpoint{Offset: offset, Head: closedHead(closedPath)}
	if fi, err := os.Stat(closedPath); err == nil {
		cp.Size = fi.Size()
	}
	p := closedCheckpointPath(outDir)
	tmp := p + ".tmp"
	b, err := json.Marshal(cp)
	if err != nil {
		return
	}
	if err := os.WriteFile(tmp, b, 0644); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// scoreClosed 只对 closed.jsonl 做增量计数，不把短流写进 Top 快照。
func (r *runner) processUnbans() {
	const req = "/tmp/netsanitizer-security/unban.request"
	if _, err := os.Stat(req); err != nil {
		return
	}
	proc := req + ".processing"
	if err := os.Rename(req, proc); err != nil {
		return
	}
	defer os.Remove(proc)
	data, err := os.ReadFile(proc)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		ip := strings.TrimSpace(line)
		if ip == "" {
			continue
		}
		if r.security.Unban(ip) {
			r.logger.Printf("c2 unban: %s", ip)
		}
	}
}

func (r *runner) scoreClosed(_ int64, offset *int64) (int, error) {
	f, err := os.Open(r.o.closedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if fi.Size() < *offset {
		*offset = 0
	}
	if _, err := f.Seek(*offset, 0); err != nil {
		return 0, err
	}
	// closed.jsonl 可能包含启动前已经结束的流；每轮重新读一次标签文件，
	// 让历史广告流也能补成正样本，而不是只统计可疑数。
	r.labels = r.labelCache.refresh()
	r.focus = loadFocus(r.o.focusPath)
	r.samples = loadManualSamples(r.o.samplesPath)
	r.st.ManualSamples = len(r.samples)
	now := time.Now()
	if err := r.media.Load(now); err != nil {
		r.logger.Printf("media evidence: %v", err)
	}
	r.st.MediaEvidence = r.media.Count()
	r.st.MediaAd = r.media.AdCount()
	r.st.MediaAgeSec = r.media.Age(now)
	br := bufio.NewReaderSize(f, 1024*1024)
	n := 0
	learnedPos, learnedNeg := 0, 0
	for {
		line, rerr := rustipc.ReadLine(br, maxClosedLine)
		if errors.Is(rerr, rustipc.ErrLineTooLong) {
			// 超长记录（异常快照/坏写）不解析：把剩余字节读到换行丢掉，
			// offset 照常前进，否则下一次还会堵在同一行。
			var skipped int64
			for {
				frag, e := br.ReadSlice('\n')
				skipped += int64(len(frag))
				if e == nil {
					break
				}
				if e != bufio.ErrBufferFull {
					rerr = e
					break
				}
				if skipped > 64<<20 {
					break
				}
			}
			*offset += skipped
			r.st.ClosedOversize++
			if rerr != nil {
				break
			}
			continue
		}
		if rerr != nil {
			// 文件末尾的半行不能计入 offset，否则下一次会从中间开始，
			// 把一条完整 JSON 记录切坏。
			break
		}
		*offset += int64(len(line))
		var rec flow.Record
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		r.security.Observe(rec)
		res, _ := dfi.Analyze(rec)
		r.st.ClosedScored++
		if res.Score >= r.o.minScore {
			r.st.ClosedSuspicious++
		}
		hosts := r.labels.hostsFor(rec.Server)
		host := ""
		if rec.SNI != "" {
			host = rec.SNI
		} else if len(hosts) > 0 {
			host = hosts[0]
		}
		// closed 流通常不会出现在下一次 latest.json，关联窗口必须单独收一份，
		// 否则短视频广告流在关闭后马上从窗口里消失。
		r.assoc.Observe(rec, host, r.labels.isBlocked(host), now)
		n++
		s := dfi.ScoreRecord(rec)
		focus := r.focus.hit(host, rec.Server)
		y, label, labelHost := r.label(rec, hosts, s.Score, focus)
		manual := false
		if ms, ok := r.samples[rec.ID]; ok {
			y = 1
			label = "manual:" + ms.Label
			manual = true
			if ms.Source != "" {
				s.Reasons = append(s.Reasons, "manual-sample:"+ms.Source)
			}
		}
		mediaHost := host
		if mediaHost == "" {
			mediaHost = rec.SNI
		}
		if mediaHost == "" {
			mediaHost = rec.Server
		}
		if ev, ok := r.media.Lookup(mediaHost, rec.ID, r.mediaPath(rec.Client, mediaHost)); ok {
			s.MediaScore = ev.Score
			s.MediaVerdict = ev.Verdict
			s.MediaKind = ev.Kind
			s.MediaFrames = ev.Frames
			s.MediaFingerprint = ev.Fingerprint
			s.MediaReasons = append([]string(nil), ev.Reasons...)
			r.st.MediaHits++
			if mediaManifestKind(ev.Kind) {
				r.st.MediaManifestHits++
			}
		}
		if label == "" {
			continue
		}
		if labelHost != "" {
			host = labelHost
		}
		x := dfi.ModelFeaturesForHost(s.Features, rec, host)
		if host != "" {
			dfi.AddHostFeatures(x, r.hosts.Observe(host, rec.Client, rec.Server, rec.ID, now))
		}
		splitKey := host
		if splitKey == "" {
			splitKey = rec.ID
		}
		sampleKey := rec.ID
		if sampleKey == "" {
			sampleKey = fmt.Sprintf("%s|%s|%d|%s", rec.Client, rec.Server, rec.ServerPort, rec.Proto)
		}
		if !manual && r.holdout.Observe(splitKey, sampleKey, host, x, y, label, now) {
			r.metricsDirty = true
			continue
		}
		limit := r.o.learnMax
		learned := learnedPos
		if y == 0 {
			limit = r.o.learnMax / 4
			learned = learnedNeg
			if r.model.Negatives > 8*r.model.Positives+80 {
				limit = 0
			}
		}
		if limit <= 0 || learned >= limit || !r.shouldTrain(rec.ID, now) {
			continue
		}
		r.model.TrainWeighted(x, y, label, 0.08, labelWeight(label))
		r.st.Learned++
		if y > 0 {
			learnedPos++
			r.st.LearnedPositive++
		} else {
			learnedNeg++
			r.st.LearnedNegative++
		}
	}
	return n, nil
}

type manualSample struct {
	FlowID string `json:"flow_id"`
	Label  string `json:"label"`
	Source string `json:"source,omitempty"`
}

func loadManualSamples(path string) map[string]manualSample {
	out := map[string]manualSample{}
	if path == "" {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var s manualSample
		if json.Unmarshal(sc.Bytes(), &s) != nil {
			continue
		}
		s.FlowID = strings.TrimSpace(s.FlowID)
		if s.FlowID == "" {
			continue
		}
		if s.Label == "" {
			s.Label = "ad"
		}
		out[s.FlowID] = s
	}
	return out
}

type labelSet struct {
	blocked   map[string]bool
	hostByIP  map[string][]string
	hostCount int
	updated   time.Time
	sni       *sniblock.Set
}

func (l labelSet) hostsFor(ip string) []string {
	return l.hostByIP[ip]
}

func (l labelSet) isBlocked(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for i := 0; i < len(host); i++ {
		if i == 0 || host[i-1] == '.' {
			if l.blocked[host[i:]] {
				return true
			}
		}
	}
	if l.sni != nil {
		if _, ok := l.sni.Match(host); ok {
			return true
		}
	}
	return false
}

type focusSet struct {
	hosts   map[string]time.Time
	updated time.Time
}

func (f focusSet) count() int { return len(f.hosts) }

func (f focusSet) hit(host, ip string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(f.hosts) == 0 {
		return false
	}
	if _, ok := f.hosts[host]; ok {
		return true
	}
	// focus 队列也可能来自绝对分片 host；按后缀匹配，兼容带端口的写法。
	for i := 0; i < len(host); i++ {
		if i == 0 || host[i-1] == '.' {
			if _, ok := f.hosts[host[i:]]; ok {
				return true
			}
		}
	}
	return false
}

// loadFocus 读取 URL/规则引擎的 focus 队列。只保留最近 10 分钟的 host，
// 文件缺失或格式错误时返回空集，不影响 DFI 原有流程。
func loadFocus(path string) focusSet {
	f := focusSet{hosts: map[string]time.Time{}}
	if path == "" {
		return f
	}
	file, err := os.Open(path)
	if err != nil {
		return f
	}
	defer file.Close()
	now := time.Now()
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev struct {
			Time string `json:"time"`
			Host string `json:"host"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ev.Host), "."))
		if host == "" {
			continue
		}
		ts := now
		if t, err := time.Parse(time.RFC3339, ev.Time); err == nil {
			ts = t
		}
		if now.Sub(ts) > 10*time.Minute {
			continue
		}
		f.hosts[host] = ts
		if ts.After(f.updated) {
			f.updated = ts
		}
	}
	return f
}

func loadLabels(blockEvents, dnsMapPath, quicSNIPath, sniBlockPath string) labelSet {
	l := labelSet{blocked: map[string]bool{}, hostByIP: map[string][]string{}}
	if sniBlockPath != "" {
		if set, _ := sniblock.Load(sniBlockPath); set != nil {
			l.sni = set
		}
	}
	addHost := func(ip, host string) {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if ip == "" || host == "" {
			return
		}
		for _, old := range l.hostByIP[ip] {
			if old == host {
				return
			}
		}
		l.hostByIP[ip] = append(l.hostByIP[ip], host)
	}
	if blockEvents != "" {
		for _, path := range []string{blockEvents, blockEvents + ".1"} {
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), 1024*1024)
			for sc.Scan() {
				var ev struct {
					Host   string `json:"host"`
					Kind   string `json:"kind"`
					Engine string `json:"engine"`
				}
				if json.Unmarshal(sc.Bytes(), &ev) != nil {
					continue
				}
				if ev.Host == "" || ev.Kind == "css" || ev.Kind == "semantic" || ev.Engine == "dfi" {
					continue
				}
				l.blocked[strings.ToLower(strings.TrimSuffix(ev.Host, "."))] = true
			}
			f.Close()
		}
	}
	if dnsMapPath != "" {
		if b, err := os.ReadFile(dnsMapPath); err == nil {
			var m struct {
				UpdatedAt time.Time           `json:"updated_at"`
				Hosts     map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(b, &m) == nil {
				l.updated = m.UpdatedAt
				l.hostCount = len(m.Hosts)
				for host, ips := range m.Hosts {
					host = strings.ToLower(strings.TrimSuffix(host, "."))
					if host == "" {
						continue
					}
					for _, ip := range ips {
						if ip == "" {
							continue
						}
						addHost(ip, host)
					}
				}
			}
		}
	}
	if quicSNIPath != "" {
		if b, err := os.ReadFile(quicSNIPath); err == nil {
			var m struct {
				UpdatedAt time.Time           `json:"updated_at"`
				Hosts     map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(b, &m) == nil {
				for ip, names := range m.Hosts {
					for _, host := range names {
						addHost(ip, host)
					}
				}
			}
		}
	}
	return l
}

func isNarrowAdHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	// 红果/番茄广告分片：只放行 *-ad，不放行 *-reading-video。
	if strings.HasSuffix(h, "-ad.qznovelvod.com") {
		return true
	}
	// 字节广告签名素材：p3-ad-sign / p26-orange-sign 等，不碰 p6-novel-sign 内容图。
	if strings.HasSuffix(h, "-ad-sign.byteimg.com") || strings.HasSuffix(h, "-orange-sign.byteimg.com") {
		return true
	}
	// 字节广告 API：ads0-normal-lq ... ads5-normal-lf。
	if strings.HasPrefix(h, "ads") &&
		(strings.HasSuffix(h, "-normal-lq.zijieapi.com") || strings.HasSuffix(h, "-normal-lf.zijieapi.com")) {
		return true
	}
	return false
}

func isDFIAdHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if isNarrowAdHost(h) {
		return true
	}
	// 只认强广告语义标签，避免把 stats、download、reading 等正常子域误伤。
	for _, label := range []string{"ad", "ads", "advert", "adserver", "adservice", "ad-track", "adx"} {
		if strings.HasPrefix(h, label+".") || strings.Contains(h, "."+label+".") ||
			strings.Contains(h, "-"+label+".") {
			return true
		}
	}
	for _, suf := range []string{"doubleclick.net", "googlesyndication.com", "googleadservices.com", "adnxs.com", "adcolony.com"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func unsafeAssocHost(candidate, content string) bool {
	c := strings.ToLower(strings.TrimSuffix(candidate, "."))
	d := strings.ToLower(strings.TrimSuffix(content, "."))
	if c == "" || d == "" || c == d {
		return true
	}
	// 候选如果是内容域的父域，按 host 后缀拦截会连带命中正片，保守跳过。
	if strings.HasSuffix(d, "."+c) {
		return true
	}
	return false
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// openIPInfo 按默认路径和兼容路径依次寻找本地归属库；缺失时返回 nil，
// 不影响 DFI 启动，只是 C2 状态里不会出现 server_name。
func openIPInfo(path string, logger *log.Logger) *ipinfo.Resolver {
	candidates := []string{
		path,
		"/usr/share/netsanitizer/ip2region_v4.xdb",
		"/usr/share/netsanitizer/ip2region_v4.xdb",
		"/etc/netsanitizer/ip2region_v4.xdb",
	}
	seen := map[string]bool{}
	for _, p := range candidates {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(p); err != nil {
			continue
		}
		r, err := ipinfo.Open(p)
		if err != nil {
			logger.Printf("ipinfo: open %s: %v", p, err)
			continue
		}
		logger.Printf("ipinfo: loaded %s", p)
		return r
	}
	logger.Printf("ipinfo: local DB not found; server_name disabled")
	return nil
}

// isSharedVideoCDNHost 判断“同一个 host 既发正片又发广告素材”的共用视频 CDN。
// 红果/番茄的 v*-reading-video*/videocdn 就是这种形态：正片走 6fcc8e 桶，
// 广告素材走 0f0753 桶，host 完全一样。DFI 只能按 host 下发，一旦凭媒体
// 证据封 host，正片就被一起封死。这类 host 一律交给 path/bucket 规则精确
// 命中，DFI 不参与下发。
func isSharedVideoCDNHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || !strings.Contains(h, "qznovelvod.com") {
		return false
	}
	if strings.Contains(h, "-reading-video") || strings.Contains(h, "-reading-videocdn") {
		return true
	}
	// 部分正片 CDN 用 videocdn 前缀且不带 reading 字样。
	return strings.HasPrefix(h, "v") && strings.Contains(h, "reading-video")
}
