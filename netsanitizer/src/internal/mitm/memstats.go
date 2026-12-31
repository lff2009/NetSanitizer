package mitm

import "runtime"

// goMemStats 是状态页可见的 Go 堆指标。它不做采样、不触发 GC，
// 只在 status 快照时读一次，用来区分“规则数据占用”和“GC 未归还”。
type goMemStats struct {
	HeapAlloc   uint64 `json:"heap_alloc"`
	HeapInuse   uint64 `json:"heap_inuse"`
	HeapSys     uint64 `json:"heap_sys"`
	StackInuse  uint64 `json:"stack_inuse"`
	HeapObjects uint64 `json:"heap_objects"`
	NumGC       uint32 `json:"num_gc"`
}

func readGoMem() *goMemStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return &goMemStats{
		HeapAlloc:   ms.HeapAlloc,
		HeapInuse:   ms.HeapInuse,
		HeapSys:     ms.HeapSys,
		StackInuse:  ms.StackInuse,
		HeapObjects: ms.HeapObjects,
		NumGC:       ms.NumGC,
	}
}
