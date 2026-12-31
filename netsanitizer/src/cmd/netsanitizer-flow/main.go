package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
	_ "time/tzdata" // 精简固件常缺 /usr/share/zoneinfo，内嵌时区库保证 TZ=Asia/Shanghai 生效

	"github.com/netsanitizer/netsanitizer/internal/flow"
)

func main() {
	var (
		iface     = flag.String("iface", "br-lan", "capture interface，多个用逗号分隔")
		interval  = flag.Duration("interval", time.Second, "snapshot interval")
		tcpIdle   = flag.Duration("tcp-idle", 3*time.Minute, "TCP flow idle timeout")
		udpIdle   = flag.Duration("udp-idle", 30*time.Second, "UDP flow idle timeout")
		maxFlows  = flag.Int("max-flows", 50000, "max active flows")
		maxOutput = flag.Int("max-output", 2000, "max flows in latest.json")
		outDir    = flag.String("out-dir", "/tmp/netsanitizer-flow", "output directory")
		quicSniff = flag.Bool("quic-sniff", false, "旁路解析 UDP/443 的 QUIC Initial，输出 SNI（只观察）")
		verbose   = flag.Bool("verbose", false, "verbose log")
	)
	flag.Parse()

	logger := log.New(os.Stderr, "[netsanitizer-flow] ", log.LstdFlags)
	cfg := flow.Config{
		Iface:     *iface,
		Interval:  *interval,
		TCPIdle:   *tcpIdle,
		UDPIdle:   *udpIdle,
		MaxFlows:  *maxFlows,
		MaxOutput: *maxOutput,
		OutDir:    *outDir,
		QUICSniff: *quicSniff,
	}
	obs, err := flow.NewObserver(cfg, logger)
	if err != nil {
		logger.Fatalf("init: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *verbose {
		logger.Printf("P0 observer starting iface=%s out=%s", cfg.Iface, filepath.Clean(cfg.OutDir))
	}
	if err := obs.Run(ctx); err != nil {
		logger.Fatalf("run: %v", err)
	}
	fmt.Fprintln(os.Stderr, "netsanitizer-flow stopped")
}
