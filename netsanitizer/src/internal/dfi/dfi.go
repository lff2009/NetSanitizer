// Package dfi 是 NetSanitizer 的独立流量行为观察引擎（P1）。
//
// 它只读取 P0 的流快照，按流级形状做解释性打分；默认不参与拦截，
// block 模式下才按配置写出 block.json。
package dfi

import (
	"math"
	"sort"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

// Features 是打分实际使用的流级特征。字段保持扁平，方便直接写 JSON 和做离线对拍。
type Features struct {
	DurationMS  int64   `json:"duration_ms"`
	Packets     uint64  `json:"packets"`
	Bytes       uint64  `json:"bytes"`
	UpPackets   uint64  `json:"up_packets"`
	DownPackets uint64  `json:"down_packets"`
	UpBytes     uint64  `json:"up_bytes"`
	DownBytes   uint64  `json:"down_bytes"`
	DownRatio   float64 `json:"down_ratio"`
	AvgPacket   float64 `json:"avg_packet"`
	AvgUpPacket float64 `json:"avg_up_packet"`
	AvgDownPkt  float64 `json:"avg_down_packet"`
	BytesPerSec float64 `json:"bytes_per_sec"`
	DownBPS     float64 `json:"down_bytes_per_sec"`

	PktLenBins [8]uint64 `json:"pkt_len_bins"`
	IATBins    [8]uint64 `json:"iat_bins"`
	Bursts     uint64    `json:"bursts"`
	DirChanges uint64    `json:"dir_changes"`
	MaxGapMS   int64     `json:"max_gap_ms"`

	Syn uint64 `json:"syn"`
	Fin uint64 `json:"fin"`
	Rst uint64 `json:"rst"`

	SmallPktRatio float64 `json:"small_pkt_ratio"`
	LargePktRatio float64 `json:"large_pkt_ratio"`
	TinyPktRatio  float64 `json:"tiny_pkt_ratio"`
	DownLargePct  float64 `json:"down_large_pct"`
}

// Result 是一条流的打分结果。
type Result struct {
	Score   int      `json:"score"`
	Class   string   `json:"class"`
	Reasons []string `json:"reasons,omitempty"`
}

// Scored 是输出给 UI/离线分析的扁平流记录。
type Scored struct {
	ID         string    `json:"id"`
	Client     string    `json:"client"`
	ClientPort uint16    `json:"client_port"`
	Server     string    `json:"server"`
	ServerPort uint16    `json:"server_port"`
	Proto      string    `json:"proto"`
	Host       string    `json:"host,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	DurationMS int64     `json:"duration_ms"`
	Packets    uint64    `json:"packets"`
	Bytes      uint64    `json:"bytes"`
	UpBytes    uint64    `json:"up_bytes"`
	DownBytes  uint64    `json:"down_bytes"`

	Score     int      `json:"score"`
	Class     string   `json:"class"`
	Reasons   []string `json:"reasons,omitempty"`
	Features  Features `json:"features"`
	Label     string   `json:"label,omitempty"`
	ModelProb float64  `json:"model_prob"`
	FlowProb  float64  `json:"flow_prob,omitempty"`
	Verdict   string   `json:"verdict,omitempty"`

	// 媒体旁路证据：只展示、不单独参与 block。Score 是解释性分数，
	// 不是 DFI 模型概率；Verdict=ad 仅代表已知指纹命中或强媒体特征。
	MediaScore       int      `json:"media_score,omitempty"`
	MediaVerdict     string   `json:"media_verdict,omitempty"`
	MediaKind        string   `json:"media_kind,omitempty"`
	MediaFrames      int      `json:"media_frames,omitempty"`
	MediaFingerprint string   `json:"media_fingerprint,omitempty"`
	MediaReasons     []string `json:"media_reasons,omitempty"`
}

// Snapshot 是 P1 的输出快照。Flows 只保留达到阈值的 Top N。
type Snapshot struct {
	GeneratedAt   time.Time `json:"generated_at"`
	SourceUpdated time.Time `json:"source_updated_at"`
	Mode          string    `json:"mode"`
	TotalFlows    int       `json:"total_flows"`
	Suspicious    int       `json:"suspicious"`
	Blocked       int       `json:"blocked"`
	MinScore      int       `json:"min_score"`
	ModelSamples  uint64    `json:"model_samples"`
	Flows         []Scored  `json:"flows"`
	// 视频广告流关联结果：同客户端、同端口/协议的短窗口候选，允许跨 CDN IP。
	AssociationCandidates int           `json:"association_candidates"`
	Associations          []Association `json:"associations,omitempty"`
	AssocBlocked          int           `json:"assoc_blocked"`

	// media-tap 影子证据计数。只用于观察，不进入 blockEntries。
	MediaEvidence    int    `json:"media_evidence"`
	MediaAd          int    `json:"media_ad"`
	MediaHits        int    `json:"media_hits"`
	MediaGate        uint64 `json:"media_gate"`
	MediaMetaSuspect uint64 `json:"media_meta_suspect"`
	NonstdPorts      int    `json:"nonstd_ports"`
}

// Status 是给 netsanitizerd/LuCI 读取的引擎状态。
// URLModelShadowEntry 是一次 URL 模型影子判定的可解释记录。它只出现在
// status.json，供页面排查“分数过线但未成候选”的原因。
type URLModelShadowEntry struct {
	URL         string  `json:"url"`
	Host        string  `json:"host"`
	Path        string  `json:"path"`
	Probability float64 `json:"probability"`
	Decision    string  `json:"decision"`
	Reason      string  `json:"reason,omitempty"`
}

type Status struct {
	StartedAt            time.Time `json:"started_at"`
	UpdatedAt            time.Time `json:"updated_at"`
	UptimeSec            int64     `json:"uptime_sec"`
	Engine               string    `json:"engine"`
	Role                 string    `json:"role"`
	Version              string    `json:"version"`
	Mode                 string    `json:"mode"`
	EffectiveMode        string    `json:"effective_mode"`
	FlowDir              string    `json:"flow_dir"`
	OutDir               string    `json:"out_dir"`
	ModelPath            string    `json:"model_path"`
	BlockPath            string    `json:"block_path"`
	SourceUpdated        time.Time `json:"source_updated_at,omitempty"`
	SourceAgeSec         int64     `json:"source_age_sec"`
	Snapshots            uint64    `json:"snapshots"`
	FlowsScored          uint64    `json:"flows_scored"`
	ClosedScored         uint64    `json:"closed_scored"`
	ClosedOversize       uint64    `json:"closed_oversize"`
	Suspicious           uint64    `json:"suspicious"`
	ClosedSuspicious     uint64    `json:"closed_suspicious"`
	MaxScore             int       `json:"max_score"`
	TopClass             string    `json:"top_class"`
	ModelSamples         uint64    `json:"model_samples"`
	ModelPositives       uint64    `json:"model_positives"`
	ModelNegatives       uint64    `json:"model_negatives"`
	ModelAccuracy        float64   `json:"model_accuracy"`
	ModelReady           bool      `json:"model_ready"`
	ModelKind            string    `json:"model_kind,omitempty"`
	FlowModelPath        string    `json:"flow_model_path,omitempty"`
	FlowModelReady       bool      `json:"flow_model_ready"`
	FlowModelSamples     uint64    `json:"flow_model_samples"`
	FlowHoldoutPrecision float64   `json:"flow_holdout_precision"`
	FlowHoldoutRecall    float64   `json:"flow_holdout_recall"`
	FlowHoldoutPRAUC     float64   `json:"flow_holdout_pr_auc"`
	FlowHoldoutMaxProb   float64   `json:"flow_holdout_max_positive_prob"`
	FlowHoldoutReady     bool      `json:"flow_holdout_ready"`
	GBDTModelPath        string    `json:"gbdt_model_path,omitempty"`
	GBDTWeight           float64   `json:"gbdt_weight,omitempty"`
	GBDTFeatures         int       `json:"gbdt_features,omitempty"`
	GBDTTrees            int       `json:"gbdt_trees,omitempty"`
	GBDTReady            bool      `json:"gbdt_ready,omitempty"`
	// URL 线性模型：独立于流级模型，只学习 host+path 的词法/字符 n-gram。
	// 它产出 url-candidates.json，由 netsanitizerd 按精确 URL 路径执行。
	URLModelPath       string  `json:"url_model_path,omitempty"`
	URLModelMode       string  `json:"url_model_mode,omitempty"`
	URLModelSamples    uint64  `json:"url_model_samples"`
	URLModelPositives  uint64  `json:"url_model_positives"`
	URLModelNegatives  uint64  `json:"url_model_negatives"`
	URLModelAccuracy   float64 `json:"url_model_accuracy"`
	URLModelReady      bool    `json:"url_model_ready"`
	URLModelThreshold  float64 `json:"url_model_threshold"`
	URLModelScored     uint64  `json:"url_model_scored"`
	URLModelLearned    uint64  `json:"url_model_learned"`
	URLModelCandidates uint64  `json:"url_model_candidates"`
	URLModelProbMax    float64 `json:"url_model_prob_max"`
	// shadow 可观测性：只看分数分布和词法护栏拦截原因，不改变 block.json。
	// 这样能区分“阈值过高”和“候选被 safe/adURLSignal 护栏挡住”。
	URLModelAboveThreshold uint64                `json:"url_model_above_threshold"`
	URLModelUnsafe         uint64                `json:"url_model_unsafe"`
	URLModelNoAdSignal     uint64                `json:"url_model_no_ad_signal"`
	URLModelP95            float64               `json:"url_model_p95"`
	URLModelP99            float64               `json:"url_model_p99"`
	URLModelShadow         []URLModelShadowEntry `json:"url_model_shadow,omitempty"`
	SecurityOnly           bool                  `json:"security_only"`
	AutoMode               bool                  `json:"auto_mode"`
	AutoGatePass           bool                  `json:"auto_gate_pass"`
	AutoGateReason         string                `json:"auto_gate_reason,omitempty"`
	AutoPromotions         uint64                `json:"auto_promotions"`
	AutoDemotions          uint64                `json:"auto_demotions"`
	AutoChangedAt          time.Time             `json:"auto_changed_at,omitempty"`
	AutoPassWindows        uint64                `json:"auto_pass_windows"`
	AutoPassSince          time.Time             `json:"auto_pass_since,omitempty"`
	AutoCooldownUntil      time.Time             `json:"auto_cooldown_until,omitempty"`
	AutoMinHoldout         uint64                `json:"auto_min_holdout"`
	AutoMinPrecision       float64               `json:"auto_min_precision"`
	AutoMinRecall          float64               `json:"auto_min_recall"`
	AutoMinAccuracy        float64               `json:"auto_min_accuracy"`
	BlockThreshold         float64               `json:"block_threshold"`
	MinSamples             uint64                `json:"min_samples"`
	MinPositives           uint64                `json:"min_positives"`
	Learned                uint64                `json:"learned"`
	LearnedPositive        uint64                `json:"learned_positive"`
	LearnedNegative        uint64                `json:"learned_negative"`
	LabeledHosts           int                   `json:"labeled_hosts"`
	// gate 计数：区分“候选—模型过线—分数过线—host 可还原—最终可下发”，
	// 用来判断 blocks_emitted=0 是模型没学出来，还是 host/规则把候选挡掉了。
	GateFlows      uint64 `json:"gate_flows"`
	GateScore      uint64 `json:"gate_score"`
	GateModel      uint64 `json:"gate_model"`
	GateNarrow     uint64 `json:"gate_narrow"`
	GateHost       uint64 `json:"gate_host"`
	GateAll        uint64 `json:"gate_all"`
	GateHighConf   uint64 `json:"gate_high_conf"`
	GateContent    uint64 `json:"gate_content"`
	HighConfKnown  uint64 `json:"high_conf_known"`
	HighConfBlocks uint64 `json:"high_conf_blocks"`
	// 窄口径与分原因计数，供 LuCI 判断高置信策略命中在哪一层。
	HighConfNarrow   uint64 `json:"high_conf_narrow"`
	HighConfAdHost   uint64 `json:"high_conf_ad_host"`
	HighConfKnownHit uint64 `json:"high_conf_known_hit"`
	HighConfMedia    uint64 `json:"high_conf_media"`
	HighConfFocus    uint64 `json:"high_conf_focus"`
	UniqueBlockHosts int    `json:"unique_block_hosts"`
	GateKnown        uint64 `json:"gate_known"`
	GateVideo        uint64 `json:"gate_video"`
	WouldBlock       uint64 `json:"would_block"`
	ShadowEmitted    uint64 `json:"shadow_emitted"`
	// holdout 指标来自不参与训练的独立切分；“精度”不再只是训练集准确率。
	HoldoutSamples             uint64  `json:"holdout_samples"`
	HoldoutPositives           uint64  `json:"holdout_positives"`
	HoldoutNegatives           uint64  `json:"holdout_negatives"`
	HoldoutPositiveFloor       int     `json:"holdout_positive_floor"`
	HoldoutPositiveFloorActive bool    `json:"holdout_positive_floor_active"`
	HoldoutEvaluationReady     bool    `json:"holdout_evaluation_ready"`
	HoldoutPrecision           float64 `json:"holdout_precision"`
	HoldoutRecall              float64 `json:"holdout_recall"`
	HoldoutF1                  float64 `json:"holdout_f1"`
	HoldoutAccuracy            float64 `json:"holdout_accuracy"`
	HoldoutPRAUC               float64 `json:"holdout_pr_auc"`
	HoldoutMaxPositiveProb     float64 `json:"holdout_max_positive_prob"`
	HoldoutBestF1              float64 `json:"holdout_best_f1"`
	HoldoutBestF1Threshold     float64 `json:"holdout_best_f1_threshold"`
	HoldoutRecallAtP95         float64 `json:"holdout_recall_at_precision_95"`
	HoldoutBestF1Precision     float64 `json:"holdout_best_f1_precision"`
	HoldoutBestF1Recall        float64 `json:"holdout_best_f1_recall"`
	HoldoutBrier               float64 `json:"holdout_brier"`
	HoldoutECE                 float64 `json:"holdout_ece"`
	HoldoutGateThreshold       float64 `json:"holdout_gate_threshold"`
	HoldoutGatePrecision       float64 `json:"holdout_gate_precision"`
	HoldoutGateRecall          float64 `json:"holdout_gate_recall"`
	// 强标签子集口径：排除 engine-block/heuristic 等已知规则覆盖的正例，
	// 只衡量 DFI 对未知流的精度/召回，用于诊断而非门禁。
	HoldoutStrongPositives uint64    `json:"holdout_strong_positives"`
	HoldoutStrongPrecision float64   `json:"holdout_strong_precision"`
	HoldoutStrongRecall    float64   `json:"holdout_strong_recall"`
	HoldoutThreshold       float64   `json:"holdout_threshold"`
	HoldoutUpdatedAt       time.Time `json:"holdout_updated_at,omitempty"`
	// 评估闭环：当前实际阈值、自动调参次数，以及相对基线快照的退化标记。
	ThresholdCurrent       float64   `json:"threshold_current"`
	ModelThresholdCurrent  float64   `json:"model_threshold_current"`
	ModelGateUnreachable   bool      `json:"model_gate_unreachable"`
	ModelGateBestPrecision float64   `json:"model_gate_best_precision"`
	ThresholdTuned         uint64    `json:"threshold_tuned"`
	ThresholdTunedAt       time.Time `json:"threshold_tuned_at,omitempty"`
	BaselineAccuracy       float64   `json:"baseline_accuracy"`
	BaselineF1             float64   `json:"baseline_f1"`
	BaselineSamples        uint64    `json:"baseline_samples"`
	BaselineAt             time.Time `json:"baseline_at,omitempty"`
	BaselineDrift          bool      `json:"baseline_drift"`
	BaselineDriftSince     time.Time `json:"baseline_drift_since,omitempty"`
	// 离线训练报告里的 holdout 指标，供在线 holdout 冷启动时展示。
	// 这不是当前在线模型的实时指标，UI 必须明确标注“离线”。
	OfflineHoldoutSamples   uint64  `json:"offline_holdout_samples"`
	OfflineHoldoutPositives uint64  `json:"offline_holdout_positives"`
	OfflineHoldoutPrecision float64 `json:"offline_holdout_precision"`
	OfflineHoldoutRecall    float64 `json:"offline_holdout_recall"`
	OfflineHoldoutPRAUC     float64 `json:"offline_holdout_pr_auc"`
	OfflineHoldoutReady     bool    `json:"offline_holdout_ready"`
	// 召回诊断：FN 数量、近阈值漏检、概率区间和具体 host。
	HoldoutFN       uint64         `json:"holdout_fn"`
	HoldoutNearMiss uint64         `json:"holdout_near_miss"`
	HoldoutFNBands  []MissedBand   `json:"holdout_fn_bands,omitempty"`
	HoldoutMissed   []MissedSample `json:"holdout_missed,omitempty"`
	SkippedKnown    uint64         `json:"skipped_known"`
	SkippedVideo    uint64         `json:"skipped_video"`
	BlocksEmitted   uint64         `json:"blocks_emitted"`
	DNSMapHosts     int            `json:"dns_map_hosts"`
	DNSMapAgeSec    int64          `json:"dns_map_age_sec"`
	// 交叉验证 focus 队列：URL 规则放行但疑似媒体的 host，DFI 优先复核。
	FocusHosts  int    `json:"focus_hosts"`
	FocusHits   uint64 `json:"focus_hits"`
	FocusAgeSec int64  `json:"focus_age_sec"`
	// 请求上下文旁路：Go 边缘写出的请求元数据，DFI 按 client+host 关联。
	ContextPath    string `json:"context_path,omitempty"`
	ContextRecords uint64 `json:"context_records"`
	ContextHosts   int    `json:"context_hosts"`
	ContextAgeSec  int64  `json:"context_age_sec"`
	ContextHits    uint64 `json:"context_hits"`
	ContextMisses  uint64 `json:"context_misses"`
	// 视频广告流关联：当前窗口内的流数、候选数和窗口长度。
	AssocFlows      int    `json:"assoc_flows"`
	AssocCandidates int    `json:"assoc_candidates"`
	AssocWindowSec  int    `json:"assoc_window_sec"`
	AssocSameIP     int    `json:"assoc_same_ip"`
	AssocCrossIP    int    `json:"assoc_cross_ip"`
	AssocBlocks     uint64 `json:"assoc_blocks"`
	// AssocFiltered 统计因基础设施/非广告 host/父子域关系被抑制的关联候选。
	// 它用于区分“没有关联候选”和“候选被安全门过滤”。
	AssocFiltered uint64 `json:"assoc_filtered"`
	// media-tap 影子采样：有证据条数、命中流次数、已知广告指纹数。
	MediaEvidence    int    `json:"media_evidence"`
	MediaAd          int    `json:"media_ad"`
	MediaHits        uint64 `json:"media_hits"`
	MediaGate        uint64 `json:"media_gate"`
	MediaMetaSuspect uint64 `json:"media_meta_suspect"`
	// 媒体证据被安全门挡下的计数：视频流概率不足、共用 CDN host 不下发。
	MediaVideoGuard uint64 `json:"media_video_guard"`
	MediaSharedSkip uint64 `json:"media_shared_host_skip"`
	// 清单级证据（hls/dash）的命中与真正进入高置信仲裁的次数。
	// 清单广告标记是服务端自述，不需要画面指纹即可作为视频流的放行理由。
	MediaManifestHits uint64 `json:"media_manifest_hits"`
	MediaManifestArb  uint64 `json:"media_manifest_arb"`
	NonstdPorts       uint64 `json:"nonstd_ports"`
	MediaAgeSec       int64  `json:"media_age_sec"`
	MediaTTLSec       int64  `json:"media_ttl_sec"`
	ManualSamples     int    `json:"manual_samples"`
	LastError         string `json:"last_error,omitempty"`
	Running           bool   `json:"running"`
}

// BlockEntry 是拦截模式下交给 netsanitizerd 的高置信度结论。
// 只按 DNS 映射到具体域名的流下发，避免用裸 IP 误伤 CDN 上的其它站点。
type BlockEntry struct {
	Host        string    `json:"host"`
	IP          string    `json:"ip"`
	Port        uint16    `json:"port"`
	Proto       string    `json:"proto"`
	Class       string    `json:"class"`
	Score       int       `json:"score"`
	Probability float64   `json:"probability"`
	Reason      string    `json:"reason,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// BlockFile 是 /tmp/netsanitizer-dfi/block.json 的格式。
type BlockFile struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Mode        string       `json:"mode"`
	Ready       bool         `json:"ready"`
	Threshold   float64      `json:"threshold"`
	Entries     []BlockEntry `json:"entries"`
}

func ratio(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

func pct(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) * 100 / float64(d)
}

// Analyze 对一条 P0 流做特征提取和解释性打分。
func Analyze(r flow.Record) (Result, Features) {
	f := Features{
		DurationMS:  r.DurationMS,
		Packets:     r.Packets,
		Bytes:       r.Bytes,
		UpPackets:   r.UpPackets,
		DownPackets: r.DownPackets,
		UpBytes:     r.UpBytes,
		DownBytes:   r.DownBytes,
		PktLenBins:  r.PktLenBins,
		IATBins:     r.IATBins,
		Bursts:      r.Bursts,
		DirChanges:  r.DirSwitches,
		MaxGapMS:    r.MaxGapMS,
		Syn:         r.TCPFlags.SYN,
		Fin:         r.TCPFlags.FIN,
		Rst:         r.TCPFlags.RST,
	}
	f.DownRatio = ratio(r.DownBytes, r.Bytes)
	if r.DurationMS > 0 {
		f.BytesPerSec = float64(r.Bytes) * 1000 / float64(r.DurationMS)
		f.DownBPS = float64(r.DownBytes) * 1000 / float64(r.DurationMS)
	}
	f.AvgPacket = ratio(r.Bytes, r.Packets)
	f.AvgUpPacket = ratio(r.UpBytes, r.UpPackets)
	f.AvgDownPkt = ratio(r.DownBytes, r.DownPackets)

	var small, large, tiny uint64
	for i, n := range r.PktLenBins {
		switch {
		case i <= 2:
			tiny += n
			small += n
		case i <= 4:
			small += n
		case i >= 5:
			large += n
		}
	}
	f.SmallPktRatio = ratio(small, r.Packets)
	f.LargePktRatio = ratio(large, r.Packets)
	f.TinyPktRatio = ratio(tiny, r.Packets)
	f.DownLargePct = pct(r.DownBytes, r.Bytes)

	score := 0
	reasons := make([]string, 0, 8)
	add := func(n int, why string) {
		score += n
		if n > 0 {
			reasons = append(reasons, why)
		}
	}

	// 视频段最典型的组合：UDP/443、下行占绝对多数、包大小稳定偏大、有短突发。
	if r.Proto == "udp" && r.ServerPort == 443 {
		add(18, "UDP/443（QUIC 视频候选）")
	}
	if f.DownRatio >= 0.85 && r.Bytes >= 4096 {
		add(18, "下行占比≥85% 且 ≥4KB")
	} else if f.DownRatio >= 0.70 {
		add(8, "下行占比≥70%")
	}
	if f.AvgDownPkt >= 700 {
		add(8, "下行平均包≥700B")
	}
	if f.LargePktRatio >= 0.5 {
		add(10, "大包占比≥50%")
	}
	if r.Bursts >= 2 {
		add(8, "存在≥2 个突发")
	}
	if r.Bursts >= 4 {
		add(4, "突发密集")
	}
	if r.DurationMS >= 2000 && r.DurationMS <= 60000 {
		add(8, "持续 2–60 秒")
	}
	if r.Bytes >= 4096 && r.Bytes <= 200*1024 {
		add(8, "4KB–200KB 视频分片量级")
	}
	if r.IATBins[5]+r.IATBins[6] >= 2 {
		add(10, "0.5–2 秒到达间隔")
	}
	if r.UpBytes > 0 && f.DownRatio >= 0.9 {
		add(8, "上行占比<10%")
	}
	if r.DirSwitches <= 3 {
		add(5, "方向切换少")
	}
	if r.Proto == "tcp" && r.TCPFlags.SYN > 0 {
		add(3, "TCP 建连完整")
	}

	// 页面/接口/批量下载的减分项，避免把所有 HTTPS 都打成视频。
	if r.Bytes < 1024 {
		add(-15, "有效载荷过小")
	}
	if r.Packets < 4 {
		add(-10, "包数过少")
	}
	if f.AvgPacket > 0 && f.AvgPacket < 300 {
		add(-8, "平均包<300B，偏交互")
	}
	if r.DurationMS > 120000 {
		add(-8, "持续>120 秒，偏长连接")
	}
	if r.Bytes > 2*1024*1024 {
		add(-10, ">2MB，偏批量下载")
	}

	// 只在“视频形状”成立时给分类加分；不把普通 HTTPS 当广告。
	class := "interactive"
	switch {
	case r.Proto == "udp" && r.ServerPort == 443 && r.DownBytes >= 4096 && f.DownRatio >= 0.8 && f.AvgDownPkt >= 600:
		class = "quic-video"
		add(10, "分类：QUIC 视频段")
	case r.Proto == "tcp" && r.ServerPort == 443 && r.Bytes >= 32*1024 && r.DurationMS >= 2000 && f.DownRatio >= 0.7:
		class = "video-stream"
		add(10, "分类：TCP 视频流")
	case r.Bytes >= 5*1024*1024:
		class = "bulk"
	case r.Bursts >= 2 && r.Bytes < 32*1024:
		class = "web-burst"
	case r.Bytes >= 1024 && r.Bytes <= 64*1024 && r.DurationMS < 5000 && f.AvgPacket < 600:
		// 短、小、突发多，但不像视频分片；更像广告/追踪信标。
		// 只有模型和有域名的学习标签都确认后才允许拦截。
		class = "ad-tracker"
		add(4, "分类：短连接信标")
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return Result{Score: score, Class: class, Reasons: reasons}, f
}

// ScoreRecord 把 P0 记录转成扁平输出。
func ScoreRecord(r flow.Record) Scored {
	res, feat := Analyze(r)
	feat.DownRatio = Round(feat.DownRatio)
	feat.AvgPacket = Round(feat.AvgPacket)
	feat.AvgUpPacket = Round(feat.AvgUpPacket)
	feat.AvgDownPkt = Round(feat.AvgDownPkt)
	feat.BytesPerSec = Round(feat.BytesPerSec)
	feat.DownBPS = Round(feat.DownBPS)
	feat.SmallPktRatio = Round(feat.SmallPktRatio)
	feat.LargePktRatio = Round(feat.LargePktRatio)
	feat.TinyPktRatio = Round(feat.TinyPktRatio)
	feat.DownLargePct = Round(feat.DownLargePct)
	return Scored{
		ID:         r.ID,
		Client:     r.Client,
		ClientPort: r.ClientPort,
		Server:     r.Server,
		ServerPort: r.ServerPort,
		Proto:      r.Proto,
		FirstSeen:  r.FirstSeen,
		LastSeen:   r.LastSeen,
		DurationMS: r.DurationMS,
		Packets:    r.Packets,
		Bytes:      r.Bytes,
		UpBytes:    r.UpBytes,
		DownBytes:  r.DownBytes,
		Score:      res.Score,
		Class:      res.Class,
		Reasons:    res.Reasons,
		Features:   feat,
	}
}

// Rank 按分数、下行字节、持续时长排序。
func Rank(items []Scored) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Score != items[j].Score {
			return items[i].Score > items[j].Score
		}
		if items[i].DownBytes != items[j].DownBytes {
			return items[i].DownBytes > items[j].DownBytes
		}
		return items[i].DurationMS > items[j].DurationMS
	})
}

// Round 把浮点特征收成 2 位，避免 UI/CSV 出现长尾小数。
func Round(v float64) float64 {
	return math.Round(v*100) / 100
}
