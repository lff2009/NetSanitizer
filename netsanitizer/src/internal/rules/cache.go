package rules

import "sync"

// hostLRU 是带固定容量的 host→值 缓存。
//
// 之前这几张表用的是「满了就整表清空」：一旦站点数跨过阈值，所有热点站点的
// 选择器/CSS 都要在同一轮重新解析，形成周期性抖动（请求延迟尖刺 + 一次 GC
// 压力）。这里改成按插入顺序逐条淘汰最旧的一条，容量恒定、每次淘汰只影响
// 一个 host，热点条目在表里留得更久。
//
// 语义上是 FIFO 而非严格 LRU：Get 不改变淘汰顺序，这样读路径可以只用
// RLock，不需要为了刷新顺序去抢写锁。
// defaultHostLRU 是零值 hostLRU 的兜底容量。
const defaultHostLRU = 1024

type hostLRU[T any] struct {
	mu    sync.RWMutex
	max   int
	items map[string]T
	order []string
	pos   int
}

func newHostLRU[T any](max int) *hostLRU[T] {
	if max <= 0 {
		max = 1
	}
	return &hostLRU[T]{
		max:   max,
		items: make(map[string]T, max),
		order: make([]string, 0, max),
	}
}

func (c *hostLRU[T]) Get(k string) (T, bool) {
	if c == nil {
		var zero T
		return zero, false
	}
	c.mu.RLock()
	v, ok := c.items[k]
	c.mu.RUnlock()
	return v, ok
}

func (c *hostLRU[T]) Put(k string, v T) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.max <= 0 { // 零值兜底：&Set{} 这类手工构造也要能用
		c.max = defaultHostLRU
	}
	if c.items == nil {
		c.items = make(map[string]T, c.max)
	}
	if _, ok := c.items[k]; ok {
		c.items[k] = v
		c.mu.Unlock()
		return
	}
	if len(c.order) < c.max {
		c.order = append(c.order, k)
	} else {
		old := c.order[c.pos]
		delete(c.items, old)
		c.order[c.pos] = k
		c.pos = (c.pos + 1) % c.max
	}
	c.items[k] = v
	c.mu.Unlock()
}

// Len 返回当前条目数（调试与测试用）。
func (c *hostLRU[T]) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	n := len(c.items)
	c.mu.RUnlock()
	return n
}

// Reset 清空整张表（规则重载时调用）。
func (c *hostLRU[T]) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.max <= 0 {
		c.max = defaultHostLRU
	}
	c.items = make(map[string]T, c.max)
	c.order = c.order[:0]
	c.pos = 0
	c.mu.Unlock()
}
