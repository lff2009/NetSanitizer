// Package securityban 只做“目标地址 + TTL”的临时阻断，不负责信誉判断。
// 使用独立 nft 表，避免和 IPS 的 netsanitizer_ips 表互相覆盖。
package securityban

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTable = "netsan_sec"
	v4Set        = "ban_dst_v4"
	v6Set        = "ban_dst_v6"
	chain        = "prerouting"
)

// Runner 便于测试；默认调用系统的 nft。
type Runner func(args ...string) (string, error)

type Blocker struct {
	table string
	run   Runner

	mu      sync.Mutex
	ensured bool
}

func New(table string) *Blocker {
	if table == "" {
		table = DefaultTable
	}
	return &Blocker{table: table, run: execRunner}
}

func (b *Blocker) SetRunner(r Runner) { b.run = r }

func (b *Blocker) Available() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}

func execRunner(args ...string) (string, error) {
	out, err := exec.Command("nft", args...).CombinedOutput()
	return string(out), err
}

func (b *Blocker) command(args ...string) (string, error) {
	if b == nil || b.run == nil {
		return "", errors.New("securityban: nil blocker")
	}
	out, err := b.run(args...)
	if err != nil {
		return out, fmt.Errorf("nft %v: %w: %s", args, err, out)
	}
	return out, nil
}

// Ensure 幂等创建表、两个 timeout set 和 prerouting drop 规则。
// 已存在导致的报错被吞掉；nft 真正不可用时，Ban 会返回错误。
func (b *Blocker) Ensure() error {
	if b == nil {
		return errors.New("securityban: nil blocker")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ensured {
		return nil
	}
	if _, err := b.command("list", "table", "inet", b.table); err != nil {
		if _, aerr := b.command("add", "table", "inet", b.table); aerr != nil {
			// 并发创建时另一个实例可能已经建好表，再 list 一次确认。
			if _, lerr := b.command("list", "table", "inet", b.table); lerr != nil {
				return fmt.Errorf("securityban: ensure table: add=%v list=%w", aerr, lerr)
			}
		}
	}
	_, _ = b.command("add", "set", "inet", b.table, v4Set, "{", "type", "ipv4_addr;", "flags", "timeout;", "timeout", "1800s;", "}")
	_, _ = b.command("add", "set", "inet", b.table, v6Set, "{", "type", "ipv6_addr;", "flags", "timeout;", "timeout", "1800s;", "}")
	_, _ = b.command("add", "chain", "inet", b.table, chain, "{", "type", "filter", "hook", "prerouting", "priority", "-140;", "}")
	// 每次 Ensure 都重建链内规则：旧版本留下的是“无 ct state 全丢”，
	// 一旦误判某个目标，会把已经建立的连接一起掐断（表现为网页突然打不开）。
	// 这里先 flush 再按新语义重下，避免历史规则残留叠加。
	_, _ = b.command("flush", "chain", "inet", b.table, chain)
	_, _ = b.command("add", "rule", "inet", b.table, chain, "udp", "dport", "67", "accept")
	_, _ = b.command("add", "rule", "inet", b.table, chain, "udp", "dport", "68", "accept")
	_, _ = b.command("add", "rule", "inet", b.table, chain, "ip", "daddr", "224.0.0.0/3", "accept")
	_, _ = b.command("add", "rule", "inet", b.table, chain, "ip6", "daddr", "ff00::/8", "accept")
	_, _ = b.command("add", "rule", "inet", b.table, chain, "ip", "daddr", "@"+v4Set, "ct", "state", "new", "drop")
	_, _ = b.command("add", "rule", "inet", b.table, chain, "ip6", "daddr", "@"+v6Set, "ct", "state", "new", "drop")
	// nft 的 add 对已存在对象返回 File exists，无法据此判断环境是否可用；
	// 最终必须 list 一次确认 set/chain 真在表里，不能吞掉全部错误后假装成功。
	out, err := b.command("list", "table", "inet", b.table)
	if err != nil {
		return fmt.Errorf("securityban: verify table: %w", err)
	}
	// 自定义 Runner 可能不返回列表内容；只有拿到非空输出时才校验。
	if strings.TrimSpace(out) != "" {
		for _, want := range []string{v4Set, v6Set, chain} {
			if !strings.Contains(out, want) {
				return fmt.Errorf("securityban: table missing %s", want)
			}
		}
	}
	b.ensured = true
	return nil
}

func (b *Blocker) Ban(ip string, ttl time.Duration, reason string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.IsValid() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return fmt.Errorf("securityban: invalid external ip %q", ip)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 30 * time.Minute
	}
	if err := b.Ensure(); err != nil {
		return err
	}
	set := v4Set
	if addr.Is6() {
		set = v6Set
	}
	_, err = b.command("add", "element", "inet", b.table, set, "{", addr.String(), "timeout", fmt.Sprintf("%ds", int(ttl.Seconds())), "}")
	if err != nil {
		// 重复 Ban 时 nft 返回 File exists，但内存里可能刚被清空/重启过。
		// 先确认元素是否真的在集合里；不在再 delete+add 刷新一次 TTL，
		// 不能像旧实现那样对同一条 add 盲目重试。
		if b.setHas(set, addr.String()) {
			return nil
		}
		_, _ = b.command("delete", "element", "inet", b.table, set, "{", addr.String(), "}")
		if _, aerr := b.command("add", "element", "inet", b.table, set, "{", addr.String(), "timeout", fmt.Sprintf("%ds", int(ttl.Seconds())), "}"); aerr != nil {
			return fmt.Errorf("securityban: ban %s: %w", addr, aerr)
		}
		if !b.setHas(set, addr.String()) {
			return fmt.Errorf("securityban: ban %s: element not present after add", addr)
		}
	}
	return nil
}

func (b *Blocker) setHas(set, addr string) bool {
	out, err := b.command("list", "set", "inet", b.table, set)
	if err != nil {
		return false
	}
	for _, f := range strings.Fields(out) {
		if f == addr {
			return true
		}
	}
	return false
}

func (b *Blocker) Unban(ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.IsValid() {
		return fmt.Errorf("securityban: invalid ip %q", ip)
	}
	if err := b.Ensure(); err != nil {
		return err
	}
	set := v4Set
	if addr.Is6() {
		set = v6Set
	}
	_, err = b.command("delete", "element", "inet", b.table, set, "{", addr.String(), "}")
	return err
}

func (b *Blocker) Cleanup() error {
	if b == nil {
		return nil
	}
	_, err := b.command("delete", "table", "inet", b.table)
	return err
}
