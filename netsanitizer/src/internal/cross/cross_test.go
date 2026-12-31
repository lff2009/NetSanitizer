package cross

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
)

func TestLedgerPairsAndDFIFill(t *testing.T) {
	l := New(true, "")
	tx := l.Begin("ads.example.com", "https://ads.example.com/a.m3u8", "192.168.1.2")
	tx.Note(EngineURL, "allow", "", "url-pass")
	tx.Note(EngineDFI, "block", "dfi:video-ad", "video-ad")
	tx.End()

	st := l.Stats()
	if st.DFIBlocks != 1 || st.DFIFill != 1 {
		t.Fatalf("dfi blocks/fill = %d/%d, want 1/1", st.DFIBlocks, st.DFIFill)
	}
	if st.Pairs[EngineDFI+"+"+EngineURL] != 1 {
		t.Fatalf("pair url+dfi = %d, want 1", st.Pairs[EngineDFI+"+"+EngineURL])
	}
}

func TestTxSignalsReturnsIndependentCopy(t *testing.T) {
	l := New(true, "")
	tx := l.Begin("ads.example.com", "https://ads.example.com/a.js", "")
	tx.Note(EngineURL, "allow", "", "url-pass")
	tx.Note(EngineDFI, "shadow", "candidate", "probability=0.8")
	got := tx.Signals()
	if len(got) != 2 || got[0].Engine != EngineURL || got[1].Engine != EngineDFI {
		t.Fatalf("signals=%+v", got)
	}
	got[0].Engine = "changed"
	if tx.Signals()[0].Engine != EngineURL {
		t.Fatal("Signals exposed transaction backing array")
	}
}

func TestLedgerHLSDeferredAndDNS(t *testing.T) {
	l := New(true, "")
	tx := l.Begin("video.example.com", "https://video.example.com/live.m3u8", "")
	tx.Note(EngineHLS, "predict", "/ad/", "manifest-rule")
	tx.Note(EngineHLS, "predict", "/ad/", "live-skip")
	tx.Note(EngineURL, "match", "$hls", "hls-rule")
	tx.End()

	st := l.Stats()
	if st.HLSPredicts != 1 || st.HLSDeferred != 1 {
		t.Fatalf("hls predict/deferred = %d/%d, want 1/1", st.HLSPredicts, st.HLSDeferred)
	}

	l.NoteDNS("video.example.com", "dns-rule")
	// DNS 与已有 URL/HLS host 关联，应产生 dns+url / dns+hls 对。
	if st2 := l.Stats(); st2.Pairs[EngineDNS+"+"+EngineURL] != 1 || st2.Pairs[EngineDNS+"+"+EngineHLS] != 1 {
		t.Fatalf("dns pairs = %+v, want dns+url and dns+hls = 1", st2.Pairs)
	} else if st2.DNSBlocks != 1 {
		t.Fatalf("dns blocks = %d, want 1", st2.DNSBlocks)
	}
}

func TestExternalPageSignalsTriggerDFIAndLatentCross(t *testing.T) {
	path := filepath.Join(t.TempDir(), "focus.jsonl")
	l := New(true, path)
	host := "page.example"
	l.NoteExternal(EngineAnti, host, "predict", "page-global", "adblockDetect", true)
	l.NoteExternal(EngineBehavior, host, "defer", "page-occlusion", "cover-adblock", true)
	l.NoteExternal(EngineLatent, host, "diff", "latent-shadow", "score=0.810", true)

	st := l.Stats()
	if st.AntiToDFI != 1 || st.BehaviorToDFI != 1 || st.LatentToDFI != 1 {
		t.Fatalf("to-dfi = anti:%d behavior:%d latent:%d, want 1/1/1",
			st.AntiToDFI, st.BehaviorToDFI, st.LatentToDFI)
	}
	if st.LatentCross != 1 {
		t.Fatalf("latent_cross = %d, want 1", st.LatentCross)
	}
	if st.FocusEvents < 1 {
		t.Fatalf("focus events = %d, want >=1", st.FocusEvents)
	}
}

func TestFocusDedupAndFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "focus.jsonl")
	l := New(true, path)
	l.Focus("Ads.Example.com.", "https://ads.example.com/a.ts", "rule-pass-media", "client")
	l.Focus("ads.example.com", "https://ads.example.com/a.ts", "rule-pass-media", "client")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines++
	}
	if lines != 1 {
		t.Fatalf("focus lines = %d, want 1 (dedup 30s)", lines)
	}
	if st := l.Stats(); st.FocusEvents != 1 || st.FocusHosts != 1 {
		t.Fatalf("focus stats = %+v", st)
	}
}

func TestHostVerdictConflict(t *testing.T) {
	l := New(true, "")
	tx := l.Begin("ads.example.com", "https://ads.example.com/x", "192.168.10.20")
	tx.Note(EngineURL, "allow", "allow-rule", "url passed")
	tx.End()
	// DNS 在 HTTP 之前，真实链路里只能通过 host 账本补进来。
	l.NoteDNS("ads.example.com", "dns-rule")

	st := l.Stats()
	if st.ConflictHosts != 1 {
		t.Fatalf("conflict hosts=%d, want 1 (url allow vs dns block)", st.ConflictHosts)
	}
	if st.AgreeHosts != 0 {
		t.Fatalf("agree hosts=%d, want 0 for conflicting verdicts", st.AgreeHosts)
	}
	if st.MultiHosts != 1 {
		t.Fatalf("multi hosts=%d, want 1", st.MultiHosts)
	}
}

func TestHostVerdictAgree(t *testing.T) {
	l := New(true, "")
	l.NoteDNS("ads.example.com", "dns-rule")
	tx := l.Begin("ads.example.com", "https://ads.example.com/x", "192.168.10.20")
	tx.Note(EngineURL, "block", "url-rule", "url blocked")
	tx.End()

	st := l.Stats()
	if st.AgreeHosts != 1 {
		t.Fatalf("agree hosts=%d, want 1", st.AgreeHosts)
	}
	if st.ConflictHosts != 0 {
		t.Fatalf("conflict hosts=%d, want 0", st.ConflictHosts)
	}
}
