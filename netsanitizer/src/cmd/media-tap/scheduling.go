package main

import (
	"context"
	"sync"
	"time"

	"github.com/netsanitizer/netsanitizer/internal/media"
)

const hardwareFailureCooldown = 5 * time.Minute

// hardwareGate 防止 VAAPI 驱动/设备故障时，每个候选都先等待一次硬解超时。
// 内容损坏、加密或网络错误不触发熔断，冷却结束后自动半开重试。
type hardwareGate struct {
	mu      sync.Mutex
	retryAt time.Time
}

func (g *hardwareGate) allow(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.retryAt.IsZero() || !now.Before(g.retryAt)
}

func (g *hardwareGate) fail(kind string, now time.Time) {
	if kind != issueHWInit && kind != issueHWDriver {
		return
	}
	g.mu.Lock()
	g.retryAt = now.Add(hardwareFailureCooldown)
	g.mu.Unlock()
}

func (g *hardwareGate) success() {
	g.mu.Lock()
	g.retryAt = time.Time{}
	g.mu.Unlock()
}

// enqueueMediaCandidate 让高优先级候选在队列满时等待，低优先级候选则直接丢弃。
// 媒体采样是 shadow 后台工作，不能为追积压而无限读取 spool、耗尽内存或拖住主进程。
func enqueueMediaCandidate(ctx context.Context, c media.Candidate, high, low chan<- media.Candidate) (queued, isHigh bool) {
	isHigh = c.Priority >= 2
	if isHigh {
		select {
		case high <- c:
			return true, true
		case <-ctx.Done():
			return false, true
		}
	}
	select {
	case low <- c:
		return true, false
	default:
		return false, false
	}
}
