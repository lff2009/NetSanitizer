package rules

import (
	"os"
	"runtime"
	"runtime/pprof"
	"testing"
)

func TestSnapshotProductionMemoryDiagnostic(t *testing.T) {
	path := os.Getenv("RULES_SNAPSHOT")
	if path == "" {
		t.Skip("RULES_SNAPSHOT not set")
	}
	rs := New()
	if err := rs.LoadSnapshot(path); err != nil {
		t.Fatal(err)
	}
	seen := make(map[*NetRule]struct{}, rs.CountNet())
	shared, owned, without := 0, 0, 0
	visit := func(r *NetRule) {
		if r == nil {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		switch {
		case r.NetRuleOptions == nil:
			without++
		case r.NetRuleOptions == emptyNetRuleOptions:
			shared++
		default:
			owned++
		}
	}
	for _, list := range rs.netHost {
		for _, r := range list {
			visit(r)
		}
	}
	for _, r := range rs.netGen {
		visit(r)
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("rules=%d shared_options=%d owned_options=%d nil_options=%d heap_alloc=%d heap_sys=%d", len(seen), shared, owned, without, ms.HeapAlloc, ms.HeapSys)
	if out := os.Getenv("RULES_HEAP_PROFILE"); out != "" {
		f, err := os.Create(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.WriteHeapProfile(f); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
