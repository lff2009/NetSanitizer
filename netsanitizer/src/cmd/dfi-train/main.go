// dfi-train 用已关闭的真实流快照做一次离线批量训练。
//
// 它不修改在线 DFI 进程，也不读写生产 model.json；默认只输出候选模型和
// 评估报告，确认指标后再手工部署。
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/dfi"
	"github.com/netsanitizer/netsanitizer/internal/flow"
)

type options struct {
	closedPath   string
	latestPath   string
	outModelPath string
	reportPath   string
	blockEvents  string
	dnsMap       string
	quicSNI      string
	sniBlock     string
	adRule       string
	focusPath    string
	negHost      string
	holdoutHost  string
	noHost       bool
	holdoutPct   int
	holdoutMax   int
	splitMode    string
	epochs       int
	lr           float64
	l2           float64
	negWeight    float64
	posWeight    float64
	seed         int64
}

type labels struct {
	blocked  map[string]bool
	hostByIP map[string][]string
	focus    map[string]bool
	negative map[string]bool
}

func main() {
	var o options
	flag.StringVar(&o.closedPath, "closed", "", "closed.jsonl path")
	flag.StringVar(&o.latestPath, "latest", "", "latest.json path (optional baseline context)")
	flag.StringVar(&o.outModelPath, "out-model", "", "candidate model output path")
	flag.StringVar(&o.reportPath, "report", "", "evaluation report output path")
	flag.StringVar(&o.blockEvents, "block-events", "", "block events JSONL")
	flag.StringVar(&o.dnsMap, "dns-map", "", "DNS host -> IP map JSON")
	flag.StringVar(&o.quicSNI, "quic-sni", "", "QUIC SNI map JSON")
	flag.StringVar(&o.sniBlock, "sni-block", "", "sni_block.txt")
	flag.StringVar(&o.adRule, "ad-rule", "", "extra ad-rule txt, comma separated")
	flag.StringVar(&o.focusPath, "focus", "", "cross focus JSONL")
	flag.StringVar(&o.negHost, "neg-host", "", "normal-video hosts treated as hard negatives, comma separated")
	flag.StringVar(&o.holdoutHost, "holdout-host", "", "explicit host(s) forced into holdout, comma separated")
	flag.BoolVar(&o.noHost, "no-host", false, "drop h:* host context features (unseen-host generalization test)")
	flag.IntVar(&o.holdoutPct, "holdout-pct", 20, "host-grouped or time holdout percent")
	flag.IntVar(&o.holdoutMax, "holdout-max", 8192, "max holdout samples")
	flag.StringVar(&o.splitMode, "split-mode", "time", "time or host")
	flag.IntVar(&o.epochs, "epochs", 160, "training epochs")
	flag.Float64Var(&o.lr, "lr", 0.05, "initial learning rate")
	flag.Float64Var(&o.l2, "l2", 0.01, "L2 regularization")
	flag.Float64Var(&o.negWeight, "neg-weight", 0.30, "negative sample weight")
	flag.Float64Var(&o.posWeight, "pos-weight", 1.0, "positive sample weight")
	flag.Int64Var(&o.seed, "seed", 20261213, "shuffle seed")
	flag.Parse()
	if o.closedPath == "" {
		fmt.Fprintln(os.Stderr, "-closed is required")
		os.Exit(2)
	}
	if o.outModelPath == "" {
		o.outModelPath = filepath.Join(filepath.Dir(o.closedPath), "model-trained.json")
	}
	if o.reportPath == "" {
		o.reportPath = filepath.Join(filepath.Dir(o.closedPath), "dfi-train-report.json")
	}
	if o.holdoutPct <= 0 || o.holdoutPct >= 80 {
		o.holdoutPct = 20
	}
	if o.holdoutMax <= 0 {
		o.holdoutMax = 8192
	}
	if o.epochs <= 0 {
		o.epochs = 160
	}
	if o.lr <= 0 {
		o.lr = 0.05
	}

	lab, err := loadLabels(o.blockEvents, o.dnsMap, o.quicSNI, o.sniBlock, o.adRule, o.focusPath, o.negHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load labels:", err)
		os.Exit(1)
	}
	records, err := loadRecords(o.closedPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load records:", err)
		os.Exit(1)
	}

	samples, err := buildSamples(records, lab, !o.noHost)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build samples:", err)
		os.Exit(1)
	}
	if len(samples) == 0 {
		fmt.Fprintln(os.Stderr, "no labeled samples")
		os.Exit(1)
	}

	// 按 host 分组切分。host 为空时用 server/port/proto 作为分组键，避免同一
	// 连接的不同观测同时出现在训练和验证里。
	var train, test []*sample
	holdoutPos := 0
	switch strings.ToLower(o.splitMode) {
	case "host":
		groups := make(map[string][]*sample)
		for _, s := range samples {
			key := s.group
			if key == "" {
				key = s.host
			}
			if key == "" {
				key = s.fallbackKey
			}
			groups[key] = append(groups[key], s)
		}
		holdout := make(map[string]bool)
		explicit := make(map[string]bool)
		for _, h := range strings.Split(o.holdoutHost, ",") {
			if h = normHost(h); h != "" {
				explicit[h] = true
			}
		}
		posHosts := make([]string, 0)
		for key, g := range groups {
			hasPos := false
			for _, s := range g {
				if s.y > 0 {
					hasPos = true
					break
				}
			}
			if hasPos {
				posHosts = append(posHosts, key)
			}
			if explicit[key] || hashKey(key)%100 < uint64(o.holdoutPct) {
				holdout[key] = true
			}
		}
		// 正例 host 很少时补抽，但只补小 host，避免单个 5k 流量的红果广告
		// host 把 holdout 变成 65% 正例而失去评估意义。
		for key := range holdout {
			for _, s := range groups[key] {
				if s.y > 0 {
					holdoutPos++
				}
			}
		}
		sort.Strings(posHosts)
		for _, key := range posHosts {
			if holdoutPos >= 300 {
				break
			}
			if holdout[key] || len(groups[key]) > 1000 {
				continue
			}
			holdout[key] = true
			for _, s := range groups[key] {
				if s.y > 0 {
					holdoutPos++
				}
			}
		}
		for key, g := range groups {
			if holdout[key] {
				test = append(test, g...)
			} else {
				train = append(train, g...)
			}
		}
		if len(test) > o.holdoutMax {
			test = capHoldout(test, o.holdoutMax)
		}
	default:
		// 时间切分：用最后 holdoutPct 的流做测试，模拟“未来流量”。
		// 这里同一 host 可能同时出现在训练和测试，指标用于估计线上识别率；
		// 未知 host 的泛化能力另用 -split-mode=host 看。
		sort.SliceStable(samples, func(i, j int) bool {
			if samples[i].first.Equal(samples[j].first) {
				return samples[i].fallbackKey < samples[j].fallbackKey
			}
			return samples[i].first.Before(samples[j].first)
		})
		nTest := len(samples) * o.holdoutPct / 100
		if nTest <= 0 {
			nTest = 1
		}
		if nTest > o.holdoutMax {
			nTest = o.holdoutMax
		}
		if nTest >= len(samples) {
			nTest = len(samples) - 1
		}
		train = samples[:len(samples)-nTest]
		test = samples[len(samples)-nTest:]
		for _, s := range test {
			if s.y > 0 {
				holdoutPos++
			}
		}
	}

	// 统一样本权重：正例按 posWeight，负例按 negWeight。
	for _, s := range train {
		if s.y > 0 {
			s.weight *= o.posWeight
		} else {
			s.weight *= o.negWeight
		}
	}

	model, trainStats := trainLogistic(train, o)
	if model == nil {
		fmt.Fprintln(os.Stderr, "training failed")
		os.Exit(1)
	}
	eval := evaluate(model, test)
	baseline := &evalResult{}
	if o.outModelPath != "" {
		old, err := dfi.LoadModel(filepath.Join(filepath.Dir(o.outModelPath), "model.json"))
		if err == nil && old != nil && old.Samples > 0 {
			baseline = evaluate(old, test)
		}
	}
	report := buildReport(o, len(records), samples, train, test, model, trainStats, eval, baseline, holdoutPos)
	if err := writeJSON(o.reportPath, report); err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		os.Exit(1)
	}
	if err := model.Save(o.outModelPath); err != nil {
		fmt.Fprintln(os.Stderr, "save model:", err)
		os.Exit(1)
	}
	fmt.Printf("records=%d labeled=%d train=%d holdout=%d pos_train=%d pos_holdout=%d\n",
		len(records), len(samples), len(train), len(test), countPos(train), countPos(test))
	fmt.Printf("candidate=%s report=%s\n", o.outModelPath, o.reportPath)
	fmt.Printf("holdout precision=%.2f%% recall=%.2f%% f1=%.2f%% pr_auc=%.2f%% threshold=%.4f\n",
		eval.Precision*100, eval.Recall*100, eval.F1*100, eval.PRAUC*100, eval.Threshold)
	if baseline != nil && baseline.Samples > 0 {
		fmt.Printf("baseline precision=%.2f%% recall=%.2f%% pr_auc=%.2f%%\n",
			baseline.Precision*100, baseline.Recall*100, baseline.PRAUC*100)
	}
}

type sample struct {
	x           map[string]float64
	y           int
	weight      float64
	source      string
	host        string
	group       string
	fallbackKey string
	first       time.Time
	score       int
}

func loadRecords(path string) ([]flow.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []flow.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for sc.Scan() {
		var r flow.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			continue
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].FirstSeen, out[j].FirstSeen
		if a.IsZero() {
			a = out[i].LastSeen
		}
		if b.IsZero() {
			b = out[j].LastSeen
		}
		if a.Equal(b) {
			return out[i].ID < out[j].ID
		}
		return a.Before(b)
	})
	return out, nil
}

func buildSamples(records []flow.Record, lab *labels, useHost bool) ([]*sample, error) {
	hosts := dfi.NewHostContext(60*time.Second, 4096)
	out := make([]*sample, 0, len(records))
	for _, rec := range records {
		res, feats := dfi.Analyze(rec)
		host := ""
		if rec.SNI != "" {
			host = normHost(rec.SNI)
		}
		if host == "" {
			hostsForIP := lab.hostByIP[rec.Server]
			if len(hostsForIP) > 0 {
				host = hostsForIP[0]
			}
		}
		x := dfi.ModelFeaturesForHost(feats, rec, host)
		now := rec.FirstSeen
		if now.IsZero() {
			now = rec.LastSeen
		}
		if now.IsZero() {
			now = time.Now()
		}
		if host != "" {
			st := hosts.Observe(host, rec.Client, rec.Server, rec.ID, now)
			if useHost {
				dfi.AddHostFeatures(x, st)
			}
		}
		score := res.Score
		y, source := 0, ""
		switch {
		case host != "" && lab.blocked[host]:
			y, source = 1, "engine-block"
		case host != "" && lab.focus[host]:
			// URL 层放行但疑似媒体的 host：不写负标签，留给后续人工/关联复核。
			source = "focus-skip"
		case host != "" && lab.negative[host]:
			y, source = 0, "hard-negative"
		case host != "" && score <= 35 && rec.Bytes <= 512*1024:
			y, source = 0, "engine-allow"
		case host == "" && score >= 80:
			y, source = 1, "heuristic-positive"
		case host == "" && score <= 15:
			y, source = 0, "heuristic-negative"
		default:
			source = "unlabeled"
		}
		if source == "" || source == "unlabeled" || source == "focus-skip" {
			continue
		}
		group := host
		if group == "" {
			group = rec.Server + "|" + fmt.Sprint(rec.ServerPort) + "|" + rec.Proto
		}
		out = append(out, &sample{
			x:           x,
			y:           y,
			weight:      sourceWeight(source),
			source:      source,
			host:        host,
			group:       group,
			fallbackKey: rec.ID,
			first:       now,
			score:       score,
		})
	}
	return out, nil
}

func sourceWeight(source string) float64 {
	switch source {
	case "engine-block":
		return 1.0
	case "engine-allow":
		return 0.30
	case "hard-negative":
		return 0.20
	case "heuristic-positive":
		return 0.15
	case "heuristic-negative":
		return 0.20
	default:
		return 0
	}
}

func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

// hostOnlyRule 区分“整域名阻断”和“只阻断某条路径”。
// 只有整域名规则才能给同 host 的所有流打正标签；`/ad/`、`/video/...`
// 这类路径规则只代表某次请求，不能把同 host 的正片流也污染成正例。
func hostOnlyRule(rule string) bool {
	r := strings.TrimSpace(strings.ToLower(rule))
	if r == "" {
		return false
	}
	if strings.HasPrefix(r, "0.0.0.0 ") {
		return true
	}
	if !strings.HasPrefix(r, "||") {
		return false
	}
	rest := strings.TrimPrefix(r, "||")
	if i := strings.Index(rest, "$"); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.ContainsAny(rest, "/*?") || strings.Contains(rest, "/") {
		return false
	}
	rest = strings.TrimSuffix(rest, "^")
	return strings.Contains(rest, ".")
}

func hashKey(s string) uint64 {
	h := uint64(1469598103934665603)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func capHoldout(test []*sample, max int) []*sample {
	// 保留正例样本和尽量多的负例 host；简单按 host 统计后从负例较多的 host
	// 开始裁掉，保证评估集里正例不被裁掉。
	type g struct {
		key  string
		pos  int
		neg  int
		rows []*sample
	}
	gs := map[string]*g{}
	for _, s := range test {
		k := s.group
		if k == "" {
			k = s.fallbackKey
		}
		if gs[k] == nil {
			gs[k] = &g{key: k}
		}
		gs[k].rows = append(gs[k].rows, s)
		if s.y > 0 {
			gs[k].pos++
		} else {
			gs[k].neg++
		}
	}
	var list []*g
	for _, v := range gs {
		list = append(list, v)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].pos != list[j].pos {
			return list[i].pos > list[j].pos
		}
		return list[i].neg > list[j].neg
	})
	out := make([]*sample, 0, max)
	for _, v := range list {
		if len(out)+len(v.rows) <= max || len(out) == 0 || v.pos > 0 && len(out) < max {
			out = append(out, v.rows...)
		}
		if len(out) >= max {
			break
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func countPos(s []*sample) int {
	n := 0
	for _, x := range s {
		if x.y > 0 {
			n++
		}
	}
	return n
}

func loadLabels(blockEvents, dnsMapPath, quicSNIPath, sniBlockPath, adRulePath, focusPath, negHost string) (*labels, error) {
	l := &labels{
		blocked:  map[string]bool{},
		hostByIP: map[string][]string{},
		focus:    map[string]bool{},
		negative: map[string]bool{},
	}
	addBlocked := func(host string) {
		host = normHost(host)
		if host != "" {
			l.blocked[host] = true
		}
	}
	addHost := func(ip, host string) {
		host = normHost(host)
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
					Rule   string `json:"rule"`
					Engine string `json:"engine"`
				}
				if json.Unmarshal(sc.Bytes(), &ev) != nil {
					continue
				}
				if ev.Host == "" || ev.Kind == "css" || ev.Kind == "semantic" || ev.Engine == "dfi" {
					continue
				}
				// 路径规则只证明某条 URL 被拦，不能把同 host 的正片流都当正例；
				// 只接受 host-only 规则，避免 v5-ex-reading-video-a 的正片污染模型。
				if !hostOnlyRule(ev.Rule) {
					continue
				}
				addBlocked(ev.Host)
			}
			f.Close()
		}
	}
	if dnsMapPath != "" {
		if b, err := os.ReadFile(dnsMapPath); err == nil {
			var m struct {
				Hosts map[string][]string `json:"hosts"`
			}
			if json.Unmarshal(b, &m) == nil {
				for host, ips := range m.Hosts {
					for _, ip := range ips {
						addHost(ip, host)
					}
				}
			}
		}
	}
	if quicSNIPath != "" {
		if b, err := os.ReadFile(quicSNIPath); err == nil {
			var m struct {
				Hosts map[string][]string `json:"hosts"`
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
	if sniBlockPath != "" {
		if err := parseRuleFile(sniBlockPath, l, true); err != nil {
			return nil, err
		}
	}
	for _, path := range strings.Split(adRulePath, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		if err := parseRuleFile(path, l, false); err != nil {
			return nil, err
		}
	}
	if focusPath != "" {
		if b, err := os.ReadFile(focusPath); err == nil {
			sc := bufio.NewScanner(strings.NewReader(string(b)))
			for sc.Scan() {
				var ev struct {
					Host string `json:"host"`
				}
				if json.Unmarshal(sc.Bytes(), &ev) == nil {
					l.focus[normHost(ev.Host)] = true
				}
			}
		}
	}
	for _, host := range strings.Split(negHost, ",") {
		if h := normHost(host); h != "" {
			l.negative[h] = true
		}
	}
	return l, nil
}

// parseRuleFile 只提取高置信 host 锚点。sniBlock=true 时所有 ||host^ 都算；
// 普通规则文件只接受 $sni 行或纯 host 锚点，路径/通配规则不当作正标签。
func parseRuleFile(path string, l *labels, sniBlock bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "@@") {
			continue
		}
		isSni := strings.Contains(strings.ToLower(line), "$sni")
		if !sniBlock && !isSni {
			continue
		}
		if !strings.HasPrefix(line, "||") {
			continue
		}
		rest := strings.TrimPrefix(line, "||")
		// 去掉 $sni / 选项，再找 host 结束符。
		if idx := strings.Index(rest, "$"); idx >= 0 {
			rest = rest[:idx]
		}
		rest = strings.TrimSpace(rest)
		rest = strings.TrimSuffix(rest, "^")
		if rest == "" || strings.ContainsAny(rest, "/*?") {
			continue
		}
		if !strings.ContainsAny(rest, ".") {
			continue
		}
		l.blocked[normHost(rest)] = true
	}
	return sc.Err()
}

type trainStats struct {
	Epochs       int     `json:"epochs"`
	FinalLoss    float64 `json:"final_loss"`
	TrainAcc     float64 `json:"train_accuracy"`
	FeatureN     int     `json:"feature_count"`
	ModelSamples uint64  `json:"model_samples"`
}

func trainLogistic(train []*sample, o options) (*dfi.LinearModel, trainStats) {
	if len(train) == 0 {
		return nil, trainStats{}
	}
	featureSet := map[string]bool{}
	for _, s := range train {
		for k := range s.x {
			featureSet[k] = true
		}
	}
	names := make([]string, 0, len(featureSet))
	for k := range featureSet {
		names = append(names, k)
	}
	sort.Strings(names)
	w := make(map[string]float64, len(names))
	for _, k := range names {
		w[k] = 0
	}
	var posW, negW float64
	for _, s := range train {
		if s.y > 0 {
			posW += s.weight
		} else {
			negW += s.weight
		}
	}
	bias := 0.0
	if posW > 0 && negW > 0 {
		bias = math.Log(posW / negW)
	}
	rng := rand.New(rand.NewSource(o.seed))
	lr := o.lr
	loss := 0.0
	for epoch := 0; epoch < o.epochs; epoch++ {
		// 每个 epoch 打乱一次，SGD 收敛比整批更快，也更不容易被时间顺序带偏。
		perm := rng.Perm(len(train))
		for _, idx := range perm {
			s := train[idx]
			z := bias
			for k, v := range s.x {
				if v != 0 {
					z += w[k] * v
				}
			}
			p := sigmoid(z)
			y := 0.0
			if s.y > 0 {
				y = 1.0
			}
			g := (p - y) * s.weight
			bias -= lr * g
			for k, v := range s.x {
				if v != 0 {
					w[k] -= lr * (g*v + o.l2*w[k])
				}
			}
			if epoch == o.epochs-1 {
				if y > 0.5 {
					loss -= math.Log(math.Max(p, 1e-9)) * s.weight
				} else {
					loss -= math.Log(math.Max(1-p, 1e-9)) * s.weight
				}
			}
		}
		lr *= 0.995
	}
	// 清理极小权重，模型文件更小；Product 的 Probability 对 0 权重会跳过。
	for k, v := range w {
		if math.Abs(v) < 1e-5 {
			delete(w, k)
		}
	}
	correct := uint64(0)
	for _, s := range train {
		p := predictRaw(bias, w, s.x)
		if (p >= 0.5) == (s.y > 0) {
			correct++
		}
	}
	m := &dfi.LinearModel{
		Version:    1,
		Bias:       bias,
		Weights:    w,
		Samples:    uint64(len(train)),
		Positives:  uint64(countPos(train)),
		Negatives:  uint64(len(train) - countPos(train)),
		Correct:    correct,
		UpdatedAt:  time.Now(),
		LastLoss:   loss / math.Max(1, float64(len(train))),
		LastSource: "offline-train",
	}
	st := trainStats{
		Epochs:       o.epochs,
		FinalLoss:    m.LastLoss,
		TrainAcc:     float64(correct) / float64(len(train)),
		FeatureN:     len(w),
		ModelSamples: uint64(len(train)),
	}
	return m, st
}

func predictRaw(bias float64, w map[string]float64, x map[string]float64) float64 {
	z := bias
	for k, v := range x {
		if v != 0 {
			z += w[k] * v
		}
	}
	return sigmoid(z)
}

func sigmoid(z float64) float64 {
	if z < -18 {
		return 0
	}
	if z > 18 {
		return 1
	}
	return 1 / (1 + math.Exp(-z))
}

type evalResult struct {
	Samples         uint64           `json:"samples"`
	Positives       uint64           `json:"positives"`
	Negatives       uint64           `json:"negatives"`
	TP              uint64           `json:"tp"`
	FP              uint64           `json:"fp"`
	TN              uint64           `json:"tn"`
	FN              uint64           `json:"fn"`
	Precision       float64          `json:"precision"`
	Recall          float64          `json:"recall"`
	F1              float64          `json:"f1"`
	Accuracy        float64          `json:"accuracy"`
	PRAUC           float64          `json:"pr_auc"`
	Threshold       float64          `json:"threshold"`
	BestF1Threshold float64          `json:"best_f1_threshold"`
	BestF1          float64          `json:"best_f1"`
	PrecisionFloor  float64          `json:"precision_floor"`
	RecallAtFloor   float64          `json:"recall_at_precision_floor"`
	Thresholds      []thresholdPoint `json:"thresholds,omitempty"`
}

type thresholdPoint struct {
	Threshold float64 `json:"threshold"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	TP        uint64  `json:"tp"`
	FP        uint64  `json:"fp"`
	FN        uint64  `json:"fn"`
}

type probRow struct {
	p float64
	y int
}

func evaluate(m *dfi.LinearModel, test []*sample) *evalResult {
	ev := &evalResult{Samples: uint64(len(test))}
	if m == nil || len(test) == 0 {
		return ev
	}
	rows := make([]probRow, 0, len(test))
	for _, s := range test {
		p, _ := m.Probability(s.x)
		rows = append(rows, probRow{p: p, y: s.y})
		if s.y > 0 {
			ev.Positives++
		} else {
			ev.Negatives++
		}
	}
	ev.PRAUC = prAUC(rows)
	// 找 F1 最优阈值，并单独找 precision>=0.85 时 recall 最大阈值。
	bestF1, bestThr := -1.0, 0.5
	bestRecall, bestRecallThr := -1.0, 0.5
	var points []thresholdPoint
	for i := 50; i <= 99; i++ {
		thr := float64(i) / 100
		ev := evalAt(rows, thr)
		points = append(points, thresholdPoint{
			Threshold: thr,
			Precision: ev.Precision,
			Recall:    ev.Recall,
			F1:        ev.F1,
			TP:        ev.TP,
			FP:        ev.FP,
			FN:        ev.FN,
		})
		if ev.F1 > bestF1 {
			bestF1, bestThr = ev.F1, thr
		}
		if ev.Precision >= 0.85 && ev.Recall > bestRecall {
			bestRecall, bestRecallThr = ev.Recall, thr
		}
	}
	if bestRecall < 0 {
		bestRecallThr = bestThr
		bestRecall = evalAt(rows, bestRecallThr).Recall
	}
	final := evalAt(rows, bestRecallThr)
	final.PRAUC = ev.PRAUC
	final.Thresholds = points
	final.Threshold = bestRecallThr
	final.BestF1Threshold = bestThr
	final.BestF1 = bestF1
	final.PrecisionFloor = 0.85
	final.RecallAtFloor = bestRecall
	*ev = final
	return ev
}

func evalAt(rows []probRow, thr float64) evalResult {
	var e evalResult
	e.Samples = uint64(len(rows))
	e.Threshold = thr
	for _, r := range rows {
		if r.y > 0 {
			e.Positives++
		} else {
			e.Negatives++
		}
		if r.p >= thr {
			if r.y > 0 {
				e.TP++
			} else {
				e.FP++
			}
		} else if r.y > 0 {
			e.FN++
		} else {
			e.TN++
		}
	}
	if e.TP+e.FP > 0 {
		e.Precision = float64(e.TP) / float64(e.TP+e.FP)
	}
	if e.Positives > 0 {
		e.Recall = float64(e.TP) / float64(e.Positives)
	}
	if e.Precision+e.Recall > 0 {
		e.F1 = 2 * e.Precision * e.Recall / (e.Precision + e.Recall)
	}
	if e.Samples > 0 {
		e.Accuracy = float64(e.TP+e.TN) / float64(e.Samples)
	}
	return e
}

func prAUC(rows []probRow) float64 {
	if len(rows) == 0 {
		return 0
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].p > rows[j].p })
	var tp, fp, pos uint64
	for _, r := range rows {
		if r.y > 0 {
			pos++
		}
	}
	if pos == 0 {
		return 0
	}
	var sum float64
	for _, r := range rows {
		if r.y > 0 {
			tp++
			sum += float64(tp) / float64(tp+fp)
		} else {
			fp++
		}
	}
	return sum / float64(pos)
}

func buildReport(o options, records int, samples []*sample, train, test []*sample, m *dfi.LinearModel, ts trainStats, ev, baseline *evalResult, holdoutPos int) map[string]any {
	rep := map[string]any{
		"generated_at":      time.Now(),
		"closed_path":       o.closedPath,
		"records":           records,
		"labeled_samples":   len(samples),
		"train_samples":     len(train),
		"holdout_samples":   len(test),
		"train_positives":   countPos(train),
		"holdout_positives": countPos(test),
		"holdout_pos_hosts": holdoutPos,
		"model_samples":     m.Samples,
		"model_positives":   m.Positives,
		"model_negatives":   m.Negatives,
		"model_train_acc":   ts.TrainAcc,
		"model_loss":        ts.FinalLoss,
		"feature_count":     ts.FeatureN,
		"epochs":            ts.Epochs,
		"holdout":           ev,
		"baseline":          baseline,
		"neg_weight":        o.negWeight,
		"pos_weight":        o.posWeight,
	}
	return rep
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
