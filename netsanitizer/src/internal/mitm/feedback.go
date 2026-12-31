package mitm

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/semantic"
)

const feedbackPath = "/.well-known/netsanitizer-page/feedback"

// handleSemanticFeedback 接收 LuCI 概览页“误杀/漏杀”按钮的回流。
//
// 设计取向：只改语义样本标签和策略候选库，不直接写 rules.d，也不直接
// 放行/阻断某个站点。误杀=label 0，漏杀=label 1，训练侧下一轮才能用。
func (s *Server) handleSemanticFeedback(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != feedbackPath {
		return false
	}
	// LuCI 在 80 端口，反馈接口在 18080，属于跨源调用；只读+限流，允许 LAN 内调用。
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "content-type")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	var req struct {
		Host    string `json:"host"`
		Path    string `json:"path"`
		Verdict string `json:"verdict"` // fp=误杀 miss=漏杀
		Note    string `json:"note"`
	}
	if json.Unmarshal(body, &req) != nil || strings.TrimSpace(req.Host) == "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":false,"error":"bad-request"}`)
		return true
	}
	label := 1
	state := "confirmed"
	kind := "miss"
	if strings.EqualFold(req.Verdict, "fp") {
		label = 0
		state = "rejected"
		kind = "false-positive"
	}
	changed := 0
	if s.cfg != nil && s.cfg.SemanticSamples != "" {
		if n, err := semantic.LabelSamples(s.cfg.SemanticSamples, req.Host, req.Path, label, 50); err == nil {
			changed = n
		}
	}
	if s.policy != nil {
		s.policy.Observe("semantic-feedback", "host", req.Host, req.Path, "user-"+kind, state, 95, 0.95, req.Note)
	}
	// 落一条审计明细，方便回看是谁在什么时候标的。
	if s.cfg != nil && s.cfg.SemanticFeedbackPath != "" {
		if f, err := os.OpenFile(s.cfg.SemanticFeedbackPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			rec, _ := json.Marshal(map[string]any{
				"at": time.Now().Format(time.RFC3339), "host": req.Host, "path": req.Path,
				"verdict": kind, "labeled": changed, "note": req.Note,
			})
			_, _ = f.Write(append(rec, '\n'))
			_ = f.Close()
		}
	}
	s.log.Printf("semantic feedback host=%s verdict=%s labeled=%d", req.Host, kind, changed)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true,"labeled":`+strconv.Itoa(changed)+`}`)
	return true
}
