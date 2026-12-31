package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setupReloadTest(t *testing.T, outputs []string, result string) *atomic.Int32 {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "reload.res")
	if err := os.WriteFile(path, []byte(result), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPath, oldLock, oldWait, oldDelay, oldExec := reloadResultPath, reloadLockPath, reloadWaitTime, reloadRetryDelay, reloadExec
	reloadResultPath = path
	reloadLockPath = filepath.Join(dir, "reload.lock")
	reloadWaitTime = 20 * time.Millisecond
	reloadRetryDelay = time.Millisecond
	var calls atomic.Int32
	reloadExec = func(string) ([]byte, error) {
		i := int(calls.Add(1)) - 1
		if i >= len(outputs) {
			i = len(outputs) - 1
		}
		return []byte(outputs[i]), nil
	}
	t.Cleanup(func() {
		reloadResultPath, reloadLockPath, reloadWaitTime, reloadRetryDelay, reloadExec = oldPath, oldLock, oldWait, oldDelay, oldExec
	})
	return &calls
}

func TestReloadRulesWaitsBusyWorkerAndStartsFollowup(t *testing.T) {
	calls := setupReloadTest(t, []string{`{"started":false}`, `{"started":true}`}, `{"ok":true,"rules":1}`)
	if err := reloadRules("fake"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("reload calls=%d want 2", calls.Load())
	}
}

func TestReloadRulesWaitsWorkerLockBeforeFollowup(t *testing.T) {
	calls := setupReloadTest(t, []string{`{"started":false}`, `{"started":true}`}, `{"ok":true,"rules":1}`)
	reloadWaitTime = 250 * time.Millisecond
	if err := os.Mkdir(reloadLockPath, 0o755); err != nil {
		t.Fatal(err)
	}
	// 结果文件已经可读，但 worker 的 EXIT trap 尚未删锁；此时补载仍应
	// 返回 started=0。只有等待锁释放后发起第二次调用才算完成。
	reloadExec = func(string) ([]byte, error) {
		calls.Add(1)
		if _, err := os.Stat(reloadLockPath); err == nil {
			return []byte(`{"started":false}`), nil
		}
		return []byte(`{"started":true}`), nil
	}
	time.AfterFunc(20*time.Millisecond, func() { _ = os.Remove(reloadLockPath) })
	if err := reloadRules("fake"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("reload calls=%d want 2", calls.Load())
	}
}

func TestReloadRulesBusyNeverReturnsFalseSuccess(t *testing.T) {
	calls := setupReloadTest(t, []string{`{"started":0}`}, `{"ok":true,"rules":1}`)
	if err := reloadRules("fake"); err == nil {
		t.Fatal("permanently busy reload must not return success")
	}
	if calls.Load() != 3 {
		t.Fatalf("reload calls=%d want 3", calls.Load())
	}
}

func TestReloadRulesPropagatesWorkerFailure(t *testing.T) {
	setupReloadTest(t, []string{`{"started":1}`}, `{"ok":false,"error":"snapshot build failed"}`)
	err := reloadRules("fake")
	if err == nil || !strings.Contains(err.Error(), "snapshot build failed") {
		t.Fatalf("error=%v", err)
	}
}

func TestReloadRulesKeepsSynchronousCommandCompatibility(t *testing.T) {
	calls := setupReloadTest(t, []string{`reloaded`}, ``)
	if err := reloadRules("fake"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
}
