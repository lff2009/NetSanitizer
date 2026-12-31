// netsanitizer-policy 是候选规则的人工复核与自动下发入口。
//
// promote/reject 只操作 policy store；apply 把已晋级且能安全生成规则的候选
// 写入独立规则文件；watch 常驻执行安全阀回滚，并在规则文件变化时触发 reload。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/enginepolicy"
)

func main() {
	storePath := flag.String("store", "/etc/netsanitizer/policy-candidates.json", "policy store path")
	outDefault := flag.String("out", "/tmp/netsanitizer-policy-rules.txt", "export/apply output path")
	confirmHost := flag.String("confirm-host", "", "host to confirm when promoting a host-wide candidate (no path)")
	flag.Parse()
	if flag.NArg() == 0 {
		usage()
		os.Exit(2)
	}
	s := enginepolicy.New(*storePath)
	if err := s.Load(); err != nil {
		fmt.Fprintf(os.Stderr, "load: %v\n", err)
		os.Exit(1)
	}
	switch flag.Arg(0) {
	case "json":
		b, _ := json.Marshal(s.Snapshot(0))
		fmt.Println(string(b))
	case "list":
		snap := s.Snapshot(0)
		b, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(b))
		if snap.Total == 0 {
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "STATE\tPROMOTABLE\tREADY\tHITS\tALLOWS\tSCORE\tPROB\tHOST\tKEY")
		for _, e := range snap.Entries {
			fmt.Fprintf(w, "%s\t%v\t%v\t%d\t%d\t%d\t%.2f\t%s\t%s\n",
				e.State, e.Promotable, e.Ready, e.Hits, e.Allows, e.Score, e.Probability, e.Host, e.Key)
		}
		_ = w.Flush()
	case "promote", "reject":
		if flag.NArg() < 2 {
			fmt.Fprintln(os.Stderr, "missing key or host")
			os.Exit(2)
		}
		key, ok := s.Find(flag.Arg(1))
		if !ok {
			fmt.Fprintf(os.Stderr, "candidate not found: %s\n", flag.Arg(1))
			os.Exit(1)
		}
		if flag.Arg(0) == "promote" {
			// 整站（无 path）候选一封就是整个域名，误判代价远大于路径级规则，
			// 因此必须手输域名二次确认，防止一条“流量形态异常”直接关站。
			if ent, ok := s.Peek(key); ok && ent.Scope == "host" && strings.TrimSpace(ent.Path) == "" &&
				!strings.EqualFold(strings.TrimSpace(*confirmHost), ent.Host) {
				fmt.Fprintf(os.Stderr, "refusing to promote host-wide candidate %s: re-run with -confirm-host %s\n", ent.Host, ent.Host)
				os.Exit(1)
			}
			if err := s.PromoteWithReason(key); err != nil {
				fmt.Fprintf(os.Stderr, "promote: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("promoted %s\n", key)
		} else {
			if !s.Reject(key) {
				os.Exit(1)
			}
			fmt.Printf("rejected %s\n", key)
		}
		if err := s.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "save: %v\n", err)
			os.Exit(1)
		}
	case "setrule":
		if flag.NArg() < 3 {
			fmt.Fprintln(os.Stderr, "missing key/host or rule")
			os.Exit(2)
		}
		key, err := s.SetRule(flag.Arg(1), flag.Arg(2))
		if err != nil {
			fmt.Fprintf(os.Stderr, "setrule: %v\n", err)
			os.Exit(1)
		}
		if err := s.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "save: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("updated %s: %s\n", key, flag.Arg(2))
	case "export":
		fs := flag.NewFlagSet("export", flag.ExitOnError)
		out := fs.String("out", *outDefault, "export output for promoted rules")
		_ = fs.Parse(flag.Args()[1:])
		n, err := s.Export(*out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "export: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("exported %d rules to %s\n", n, *out)
	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		out := fs.String("out", *outDefault, "apply output under rules.d")
		reload := fs.String("reload", "", "optional reload command after changed")
		_ = fs.Parse(flag.Args()[1:])
		n, changed, err := s.Apply(*out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "apply: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("rules=%d changed=%v path=%s\n", n, changed, *out)
		if changed && strings.TrimSpace(*reload) != "" {
			if err := reloadRules(*reload); err != nil {
				fmt.Fprintf(os.Stderr, "reload: %v\n", err)
				os.Exit(1)
			}
		}
	case "watch":
		fs := flag.NewFlagSet("watch", flag.ExitOnError)
		out := fs.String("out", *outDefault, "rules.d output path")
		reload := fs.String("reload", "ubus call netsanitizer reload", "reload command after changed")
		interval := fs.Duration("interval", 60*time.Second, "scan interval")
		auto := fs.Bool("auto-graduate", true, "auto promote high-confidence dfi/hls host candidates")
		minAge := fs.Duration("auto-min-age", 24*time.Hour, "minimum observation age before auto promote")
		minDays := fs.Int("auto-min-days", 2, "consecutive days with hits before auto promote")
		minHits := fs.Int("auto-min-hits", 6, "minimum hits before auto promote")
		minScore := fs.Int("auto-min-score", 70, "minimum score before auto promote")
		maxPerDay := fs.Int("auto-max-per-day", 3, "max auto promotions per day")
		_ = fs.Parse(flag.Args()[1:])
		if *interval < 10*time.Second {
			*interval = 10 * time.Second
		}
		opt := enginepolicy.AutoOptions{Enabled: *auto, MinAge: *minAge, MinDays: *minDays,
			MinHits: uint64(*minHits), MinScore: *minScore, MaxPerDay: *maxPerDay}
		if err := runWatch(*storePath, *out, *reload, *interval, opt); err != nil {
			fmt.Fprintf(os.Stderr, "watch: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", flag.Arg(0))
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: netsanitizer-policy [-store path] [-out path] "+
		"list|json|promote <key|host>|reject <key|host>|setrule <key|host> <rule>|"+
		"export [-out path]|apply [-out path] [-reload cmd]|watch [-out path] [-interval 60s] [-reload cmd]")
}

func runWatch(storePath, out, reload string, interval time.Duration, auto enginepolicy.AutoOptions) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		watchOnce(storePath, out, reload, auto)
		select {
		case <-t.C:
		case <-stop:
			return nil
		}
	}
}

func watchOnce(storePath, out, reload string, auto enginepolicy.AutoOptions) {
	s := enginepolicy.New(storePath)
	if err := s.Load(); err != nil {
		logf("load %s: %v", storePath, err)
		return
	}
	rejected := s.AutoRollback()
	graduated := s.AutoGraduate(auto)
	if len(rejected) > 0 || len(graduated) > 0 {
		if err := s.Save(); err != nil {
			logf("save policy: %v", err)
		}
		if len(rejected) > 0 {
			logf("auto rollback: %s", strings.Join(rejected, ","))
		}
		if len(graduated) > 0 {
			logf("auto graduate: %s", strings.Join(graduated, ","))
		}
	}
	n, changed, err := s.Apply(out)
	if err != nil {
		logf("apply %s: %v", out, err)
		return
	}
	if !changed {
		return
	}
	logf("applied %d rules to %s", n, out)
	if strings.TrimSpace(reload) == "" {
		return
	}
	if err := reloadRules(reload); err != nil {
		logf("reload: %v", err)
	}
}

var (
	reloadResultPath = "/tmp/netsanitizer-reload.res"
	reloadLockPath   = "/tmp/netsanitizer-reload.lock"
	reloadWaitTime   = 90 * time.Second
	reloadRetryDelay = 2 * time.Second
	reloadExec       = func(command string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "/bin/sh", "-c", command).CombinedOutput()
	}
)

func reloadRules(command string) error {
	var last error
	for i := 0; i < 3; i++ {
		began := time.Now()
		b, err := reloadExec(command)
		if err != nil {
			last = fmt.Errorf("%v: %s", err, strings.TrimSpace(string(b)))
			time.Sleep(reloadRetryDelay)
			continue
		}
		var ack struct {
			Started any `json:"started"`
		}
		_ = json.Unmarshal(b, &ack)
		started := false
		switch v := ack.Started.(type) {
		case nil:
			// 非 rpcd 的自定义同步 reload 命令保持原行为。
			return nil
		case bool:
			// OpenWrt rpcd 的 json_add_boolean 输出 true/false。
			started = v
		case float64:
			// 同时兼容旧脚本或自定义 RPC 输出的 0/1。
			started = v != 0
		default:
			last = fmt.Errorf("invalid reload started value: %v", v)
			time.Sleep(reloadRetryDelay)
			continue
		}
		if !started {
			// 已有快照重建在跑：等它结束后再补一次。旧实现只等 6 秒
			// 就返回 nil，规则文件变了但运行快照可能完全没加载。
			if err := waitReloadResult(began); err != nil {
				last = fmt.Errorf("wait active reload: %w", err)
				time.Sleep(reloadRetryDelay)
				continue
			}
			last = fmt.Errorf("reload busy; follow-up reload did not start")
			continue
		}
		if err := waitReloadResult(began); err != nil {
			last = err
			time.Sleep(reloadRetryDelay)
			continue
		}
		return nil
	}
	return last
}

func waitReloadResult(since time.Time) error {
	deadline := time.Now().Add(reloadWaitTime)
	for {
		if st, err := os.Stat(reloadResultPath); err == nil && !st.ModTime().Before(since.Add(-time.Second)) {
			b, err := os.ReadFile(reloadResultPath)
			if err == nil {
				var res struct {
					OK    bool   `json:"ok"`
					Rules int    `json:"rules"`
					Error string `json:"error"`
				}
				if json.Unmarshal(b, &res) == nil {
					if !res.OK {
						if res.Error == "" {
							res.Error = "unknown reload error"
						}
						return fmt.Errorf("reload failed: %s", res.Error)
					}
					// reloadworker 先写结果文件，再由 EXIT trap 删除锁。若在这里
					// 立刻补载，会把旧结果当成新结果并反复拿到 started=0。
					// 结果成功和锁释放都满足，才表示本轮 worker 真正结束。
					for {
						_, statErr := os.Stat(reloadLockPath)
						if os.IsNotExist(statErr) {
							return nil
						}
						if statErr != nil {
							return fmt.Errorf("reload lock state: %w", statErr)
						}
						if time.Now().After(deadline) {
							return fmt.Errorf("reload lock release timeout after %s", reloadWaitTime)
						}
						time.Sleep(250 * time.Millisecond)
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("reload result timeout after %s", reloadWaitTime)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func logf(format string, args ...any) {
	fmt.Printf("%s "+format+"\n", append([]any{time.Now().Format("2006-01-02 15:04:05")}, args...)...)
}
