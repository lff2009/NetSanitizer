package policy

import (
	"testing"
	"time"
)

// learnGuard 拒绝的主机（字节系广告承载域）只能拿到短窗口，
// 否则证书固定导致的握手失败会把过滤长期绕过。
func TestLearnGuardTrimsHold(t *testing.T) {
	e := New("smart", nil, nil, true, 2, 4*time.Hour, "")
	e.SetLearnShortHold(10 * time.Minute)
	e.SetLearnGuard(func(host string) bool { return host != "api5-normal-lq.fqnovel.com" })

	e.LearnPassthrough("api5-normal-lq.fqnovel.com", 0)
	e.LearnPassthrough("login.example.com", 0)

	got := e.Learned()
	now := time.Now()

	short, ok := got["api5-normal-lq.fqnovel.com"]
	if !ok {
		t.Fatal("ad-hold host not learned at all")
	}
	if d := short.Sub(now); d > 11*time.Minute {
		t.Errorf("ad-hold hold = %v, want <= 10m", d)
	}

	long, ok := got["login.example.com"]
	if !ok {
		t.Fatal("normal host not learned")
	}
	if d := long.Sub(now); d < 3*time.Hour {
		t.Errorf("normal hold = %v, want ~4h", d)
	}
}

// SetMaxHold 给所有主机加硬上限，避免"一次失败长期不过滤"。
func TestMaxHoldCapsEverything(t *testing.T) {
	e := New("smart", nil, nil, true, 2, 4*time.Hour, "")
	e.SetMaxHold(30 * time.Minute)

	e.LearnPassthrough("cdn.example.com", 0)
	got := e.Learned()
	exp, ok := got["cdn.example.com"]
	if !ok {
		t.Fatal("host not learned")
	}
	if d := exp.Sub(time.Now()); d > 31*time.Minute {
		t.Errorf("hold = %v, want <= 30m", d)
	}
}

// 已存在的长直通记录在热部署后必须被压回短窗口，否则改动看不出效果。
func TestLearnGuardShortensExistingHold(t *testing.T) {
	e := New("smart", nil, nil, true, 2, 4*time.Hour, "")
	e.LearnPassthrough("p3-sign.douyinpic.com", 4*time.Hour)

	e.SetLearnShortHold(10 * time.Minute)
	e.SetLearnGuard(func(host string) bool { return host != "p3-sign.douyinpic.com" })
	e.LearnPassthrough("p3-sign.douyinpic.com", 0)

	exp := e.Learned()["p3-sign.douyinpic.com"]
	if d := exp.Sub(time.Now()); d > 11*time.Minute {
		t.Errorf("existing hold = %v, want <= 10m", d)
	}
}

// RecordFailure 累计到阈值时同样要遵守上限。
func TestRecordFailureHonorsGuard(t *testing.T) {
	e := New("smart", nil, nil, true, 2, 4*time.Hour, "")
	e.SetLearnShortHold(10 * time.Minute)
	e.SetLearnGuard(func(host string) bool { return host != "p3-sign.douyinpic.com" })

	e.RecordFailure("p3-sign.douyinpic.com")
	e.RecordFailure("p3-sign.douyinpic.com")

	exp, ok := e.Learned()["p3-sign.douyinpic.com"]
	if !ok {
		t.Fatal("host not learned after threshold")
	}
	if d := exp.Sub(time.Now()); d > 11*time.Minute {
		t.Errorf("failure-learned hold = %v, want <= 10m", d)
	}
}
