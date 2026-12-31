// latent-train 用带标签的页面样本训练 NetSanitizer 的 latent 影子模型。
//
// 样本 JSONL 每行至少包含 url 和 body，可选 host、label、group：
//
//	{"host":"v13-reading-ad.qznovelvod.com","url":"https://...","body":"...","label":1}
//
// 没有 label 时可以用 -sni-block 把 SNI 广告 host 标成正例，用 -neg-host
// 指定正常内容 host；两者都没有命中的样本会跳过，避免把未知页面硬标成负例。
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/netsanitizer/netsanitizer/internal/latent"
)

type inputSample struct {
	Host  string `json:"host,omitempty"`
	URL   string `json:"url"`
	Body  string `json:"body"`
	Label *int   `json:"label,omitempty"`
	Group string `json:"group,omitempty"`
}

type row struct {
	host  string
	group string
	y     int
	idx   []int
	val   []float64
}

type options struct {
	samplesPath string
	outModel    string
	reportPath  string
	sniBlock    string
	negHosts    string
	dim         int
	epochs      int
	lr          float64
	l2          float64
	holdoutPct  int
	seed        int64
	maxBodyKB   int
	maxSamples  int
	posWeight   float64
	negWeight   float64
	hashMode    string
}

type report struct {
	Samples    int             `json:"samples"`
	Positives  int             `json:"positives"`
	Negatives  int             `json:"negatives"`
	Train      int             `json:"train"`
	Holdout    int             `json:"holdout"`
	Dim        int             `json:"dim"`
	Epochs     int             `json:"epochs"`
	HashMode   string          `json:"hash_mode"`
	Threshold  float64         `json:"threshold"`
	Precision  float64         `json:"precision"`
	Recall     float64         `json:"recall"`
	F1         float64         `json:"f1"`
	Accuracy   float64         `json:"accuracy"`
	TopWeights []weightSummary `json:"top_weights,omitempty"`
	Notes      string          `json:"notes,omitempty"`
}

type weightSummary struct {
	Feature string  `json:"feature"`
	Index   int     `json:"index"`
	Weight  float64 `json:"weight"`
}

func main() {
	var o options
	flag.StringVar(&o.samplesPath, "samples", "", "latent sample JSONL path")
	flag.StringVar(&o.outModel, "out-model", "", "candidate model output path")
	flag.StringVar(&o.reportPath, "report", "", "training report output path")
	flag.StringVar(&o.sniBlock, "sni-block", "", "sni_block.txt; hosts in it are positive labels")
	flag.StringVar(&o.negHosts, "neg-host", "", "comma-separated normal content hosts")
	flag.IntVar(&o.dim, "dim", 32768, "feature hash dimension")
	flag.IntVar(&o.epochs, "epochs", 220, "training epochs")
	flag.Float64Var(&o.lr, "lr", 0.05, "initial learning rate")
	flag.Float64Var(&o.l2, "l2", 0.01, "L2 regularization")
	flag.IntVar(&o.holdoutPct, "holdout-pct", 20, "host-grouped holdout percent")
	flag.Int64Var(&o.seed, "seed", 20261213, "shuffle seed")
	flag.IntVar(&o.maxBodyKB, "max-body-kb", 256, "max body bytes used per sample (KB)")
	flag.IntVar(&o.maxSamples, "max-samples", 200000, "max samples to read")
	flag.Float64Var(&o.posWeight, "pos-weight", 1.0, "positive sample weight")
	flag.Float64Var(&o.negWeight, "neg-weight", 0.5, "negative sample weight")
	flag.StringVar(&o.hashMode, "hash-mode", "signed2", "signed2 or unsigned")
	flag.Parse()

	if o.samplesPath == "" {
		fmt.Fprintln(os.Stderr, "-samples is required")
		os.Exit(2)
	}
	if o.outModel == "" {
		o.outModel = filepath.Join(filepath.Dir(o.samplesPath), "latent.model.json")
	}
	if o.reportPath == "" {
		o.reportPath = filepath.Join(filepath.Dir(o.samplesPath), "latent-train-report.json")
	}
	if o.dim < 32 || o.dim > 65536 {
		fmt.Fprintln(os.Stderr, "-dim must be 32..65536")
		os.Exit(2)
	}
	if o.holdoutPct <= 0 || o.holdoutPct >= 80 {
		o.holdoutPct = 20
	}
	if o.maxBodyKB <= 0 {
		o.maxBodyKB = 256
	}
	if o.maxSamples <= 0 {
		o.maxSamples = 200000
	}
	if o.epochs <= 0 {
		o.epochs = 220
	}
	if o.lr <= 0 {
		o.lr = 0.05
	}

	pos, neg, err := loadHostLabels(o.sniBlock, o.negHosts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load host labels:", err)
		os.Exit(1)
	}
	samples, err := loadSamples(o.samplesPath, pos, neg, o.maxBodyKB, o.maxSamples, o.dim, o.hashMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load samples:", err)
		os.Exit(1)
	}
	if len(samples) < 2 {
		fmt.Fprintln(os.Stderr, "not enough labeled samples")
		os.Exit(1)
	}
	posN, negN := 0, 0
	for _, s := range samples {
		if s.y > 0 {
			posN++
		} else {
			negN++
		}
	}
	if posN == 0 || negN == 0 {
		fmt.Fprintln(os.Stderr, "training needs both positive and negative samples")
		os.Exit(1)
	}

	train, test := splitHost(samples, o.holdoutPct, o.seed)
	if len(train) == 0 || len(test) == 0 {
		fmt.Fprintln(os.Stderr, "empty train/test split")
		os.Exit(1)
	}
	weights, bias := trainModel(train, o)
	threshold, m := evaluate(test, weights, bias)
	if threshold == 0 {
		threshold = 0.5
	}
	model := latent.Model{
		Dim:       o.dim,
		Bias:      bias,
		Weights:   weights,
		Version:   "latent-v2",
		HashMode:  o.hashMode,
		Threshold: threshold,
		Notes:     fmt.Sprintf("trained on %d samples, host-grouped holdout %d", len(train), len(test)),
	}
	if err := writeJSON(o.outModel, model); err != nil {
		fmt.Fprintln(os.Stderr, "write model:", err)
		os.Exit(1)
	}
	rep := report{
		Samples: len(samples), Positives: posN, Negatives: negN,
		Train: len(train), Holdout: len(test), Dim: o.dim, Epochs: o.epochs,
		HashMode: o.hashMode, Threshold: threshold,
		Precision: m.precision, Recall: m.recall, F1: m.f1, Accuracy: m.accuracy,
		TopWeights: topWeights(weights, train, 12), Notes: "host-grouped holdout",
	}
	if err := writeJSON(o.reportPath, rep); err != nil {
		fmt.Fprintln(os.Stderr, "write report:", err)
		os.Exit(1)
	}
	fmt.Printf("model=%s report=%s samples=%d holdout=%d precision=%.2f%% recall=%.2f%% f1=%.2f%%\n",
		o.outModel, o.reportPath, len(samples), len(test), m.precision*100, m.recall*100, m.f1*100)
}

func loadHostLabels(sniPath, negList string) (map[string]bool, map[string]bool, error) {
	pos := map[string]bool{}
	neg := map[string]bool{}
	for _, h := range strings.Split(negList, ",") {
		if h = normHost(h); h != "" {
			neg[h] = true
		}
	}
	if sniPath == "" {
		return pos, neg, nil
	}
	f, err := os.Open(sniPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "||") {
			continue
		}
		start := strings.Index(line, "||")
		end := strings.Index(line[start+2:], "^")
		if end < 0 {
			continue
		}
		h := line[start+2 : start+2+end]
		h = strings.TrimSpace(strings.TrimSuffix(h, "$sni"))
		if h == "" || strings.ContainsAny(h, "*?![]()") {
			continue
		}
		pos[normHost(h)] = true
	}
	return pos, neg, sc.Err()
}

func loadSamples(path string, pos, neg map[string]bool, maxBodyKB, max, dim int, mode string) ([]row, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), maxBodyKB*1024+64*1024)
	out := make([]row, 0, 1024)
	for sc.Scan() && len(out) < max {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var in inputSample
		if err := json.Unmarshal([]byte(line), &in); err != nil {
			continue
		}
		host := normHost(in.Host)
		if host == "" {
			host = hostFromURL(in.URL)
		}
		if host == "" && in.URL == "" {
			continue
		}
		y := -1
		if in.Label != nil && *in.Label >= 0 {
			if *in.Label > 0 {
				y = 1
			} else {
				y = 0
			}
		} else if isHostIn(host, pos) {
			y = 1
		} else if isHostIn(host, neg) {
			y = 0
		}
		if y < 0 {
			continue
		}
		body := in.Body
		if len(body) > maxBodyKB*1024 {
			body = body[:maxBodyKB*1024]
		}
		out = append(out, makeRows(host, in.URL, body, y, dim, mode))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func makeRows(host, rawURL, body string, y, dim int, mode string) row {
	if rawURL == "" {
		rawURL = "https://" + host + "/"
	}
	keys := latent.FeatureKeys(rawURL, []byte(body))
	agg := map[int]float64{}
	for _, k := range keys {
		i, sign := latent.HashFeature(k, dim, mode)
		agg[i] += sign
	}
	idx := make([]int, 0, len(agg))
	for i := range agg {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	val := make([]float64, 0, len(idx))
	for _, i := range idx {
		val = append(val, agg[i])
	}
	return row{host: host, group: host, y: y, idx: idx, val: val}
}

func splitHost(samples []row, pct int, seed int64) ([]row, []row) {
	groups := map[string][]row{}
	for _, s := range samples {
		groups[s.group] = append(groups[s.group], s)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	r := rand.New(rand.NewSource(seed))
	r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	target := len(samples) * pct / 100
	test := make([]row, 0, target+8)
	for _, k := range keys {
		if len(test) >= target {
			break
		}
		test = append(test, groups[k]...)
	}
	train := make([]row, 0, len(samples)-len(test))
	held := map[string]bool{}
	for _, s := range test {
		held[s.group] = true
	}
	for _, s := range samples {
		if !held[s.group] {
			train = append(train, s)
		}
	}
	return train, test
}

func trainModel(rows []row, o options) ([]float64, float64) {
	w := make([]float64, o.dim)
	bias := 0.0
	r := rand.New(rand.NewSource(o.seed + 1))
	order := make([]int, len(rows))
	for i := range order {
		order[i] = i
	}
	for epoch := 0; epoch < o.epochs; epoch++ {
		r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		lr := o.lr / (1 + 0.015*float64(epoch))
		for _, oi := range order {
			s := rows[oi]
			z := bias
			for j, idx := range s.idx {
				z += w[idx] * s.val[j]
			}
			p := sigmoid(z)
			weight := o.posWeight
			if s.y == 0 {
				weight = o.negWeight
			}
			g := (p - float64(s.y)) * weight
			bias -= lr * g
			for j, idx := range s.idx {
				w[idx] -= lr * (g*s.val[j] + o.l2*w[idx])
			}
		}
	}
	return w, bias
}

type metrics struct {
	precision, recall, f1, accuracy float64
}

func evaluate(rows []row, w []float64, bias float64) (float64, metrics) {
	bestT := 0.0
	best := metrics{}
	for t := 0.30; t <= 0.95+1e-9; t += 0.01 {
		tp, fp, fn, tn := 0, 0, 0, 0
		for _, s := range rows {
			z := bias
			for j, idx := range s.idx {
				z += w[idx] * s.val[j]
			}
			pred := 0
			if sigmoid(z) >= t {
				pred = 1
			}
			switch {
			case pred == 1 && s.y == 1:
				tp++
			case pred == 1 && s.y == 0:
				fp++
			case pred == 0 && s.y == 1:
				fn++
			default:
				tn++
			}
		}
		m := metrics{}
		if tp+fp > 0 {
			m.precision = float64(tp) / float64(tp+fp)
		}
		if tp+fn > 0 {
			m.recall = float64(tp) / float64(tp+fn)
		}
		if m.precision+m.recall > 0 {
			m.f1 = 2 * m.precision * m.recall / (m.precision + m.recall)
		}
		m.accuracy = float64(tp+tn) / float64(len(rows))
		if m.f1 > best.f1 || (m.f1 == best.f1 && m.recall > best.recall) {
			best, bestT = m, t
		}
	}
	return bestT, best
}

func topWeights(w []float64, rows []row, n int) []weightSummary {
	names := map[int]string{}
	for _, s := range rows {
		for _, idx := range s.idx {
			if names[idx] == "" {
				names[idx] = fmt.Sprintf("bucket:%d", idx)
			}
		}
	}
	all := make([]weightSummary, 0, len(w))
	for i, v := range w {
		if math.Abs(v) < 1e-6 {
			continue
		}
		name := names[i]
		if name == "" {
			name = fmt.Sprintf("bucket:%d", i)
		}
		all = append(all, weightSummary{Feature: name, Index: i, Weight: v})
	}
	sort.Slice(all, func(i, j int) bool { return math.Abs(all[i].Weight) > math.Abs(all[j].Weight) })
	if len(all) > n {
		all = all[:n]
	}
	return all
}

func isHostIn(host string, set map[string]bool) bool {
	host = normHost(host)
	for h := host; h != ""; {
		if set[h] {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return false
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return ""
	}
	return normHost(u.Hostname())
}

func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func sigmoid(x float64) float64 {
	if x < -30 {
		return 0
	}
	if x > 30 {
		return 1
	}
	return 1 / (1 + math.Exp(-x))
}
