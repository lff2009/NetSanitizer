package mitm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/orchestrator"
)

// securityProbeLoop 给 C2 / DNS 安全子层补 SLO：这两个引擎是 Rust 侧车，
// Go 不参与判定，但必须能把“状态文件多久没更新、读取耗时、解析失败”
// 计入编排器，否则概览页只能看到它们没有延迟数据。
func (s *Server) securityProbeLoop() {
	if s == nil || s.cfg == nil || s.cfg.SecurityStatusPath == "" {
		return
	}
	dir := filepath.Dir(s.cfg.SecurityStatusPath)
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		s.probeSecurityFile(orchestrator.EngineDNS, s.cfg.SecurityStatusPath)
		s.probeSecurityFile(orchestrator.EngineC2, filepath.Join(dir, "c2.json"))
		<-t.C
	}
}

func (s *Server) probeSecurityFile(engine orchestrator.Engine, path string) {
	start := time.Now()
	b, err := os.ReadFile(path)
	if err != nil {
		s.orch.Record(engine, orchestrator.OutcomeError, time.Since(start), err.Error())
		return
	}
	var st struct {
		Updated int64 `json:"updated"`
	}
	if json.Unmarshal(b, &st) != nil {
		s.orch.Record(engine, orchestrator.OutcomeError, time.Since(start), "decode")
		return
	}
	if st.Updated > 0 {
		ts := time.Unix(st.Updated, 0)
		if st.Updated > 1e12 { // 毫秒时间戳
			ts = time.UnixMilli(st.Updated)
		}
		if time.Since(ts) > 5*time.Minute {
			s.orch.Record(engine, orchestrator.OutcomeError, time.Since(start), "stale")
			return
		}
	}
	s.orch.Record(engine, orchestrator.OutcomeOK, time.Since(start), "")
}
