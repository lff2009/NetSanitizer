package rules

import "strings"

// dnsIndex 是 DNS 前置阻断专用的反向标签树。
//
// block/allow 表都是「域名后缀」语义：查询 ads.example.com 时，需要依次尝试
// ads.example.com、example.com、com。原来的实现每层做一次完整后缀的 map 查表，
// 这里改成从 TLD 往完整域名走的一次标签树遍历，key 只包含单个标签，避免反复
// 拼接/哈希长后缀。树在规则集 Finalize 后首次查询时构建，之后只读，可并发查询。
//
// 语义与 DNSBlock 保持一致：
//   - 任意一层 allow 命中，直接放行；
//   - block 取最具体（最深）的一层，返回该层的原始规则文本；
//   - 单标签通配（p*-ad-sign）在精确边未命中时回退到通配边，用于轮换 shard。
type dnsIndex struct {
	nodes      []dnsIndexNode
	blockCount int
	allowCount int
}

type dnsIndexNode struct {
	// 大多数节点只有一个子节点；内联第一个边，避免为 18 万个域名叶子建 map。
	firstLabel string
	firstID    int32
	children   map[string]int32
	// 单标签通配边，例如 p*-ad-sign 的 p*。只在确实存在带 * 的域名时分配；
	// 查询时先走精确边，再走通配边，避免把 p6/p9 这类轮换 shard 当字面量漏掉。
	wildcards []dnsWildcard
	blockSrc  string
	allow     bool
}

type dnsWildcard struct {
	label string
	id    int32
}

func (n *dnsIndexNode) child(label string) (int32, bool) {
	if n.firstID != 0 {
		if n.firstLabel == label {
			return n.firstID, true
		}
		if n.children == nil {
			return 0, false
		}
	}
	next, ok := n.children[label]
	return next, ok
}

func (n *dnsIndexNode) wildcardChild(label string) (int32, bool) {
	for _, w := range n.wildcards {
		if wildcardLabel(w.label, label) {
			return w.id, true
		}
	}
	return 0, false
}

// wildcardLabel 只实现域名标签内的 *，不做完整 glob：it 用于 p*-ad-sign、
// p*-orange-sign 这类轮换 shard，不引入 ? / [] 的额外语义。
func wildcardLabel(pattern, label string) bool {
	if pattern == "" || label == "" {
		return false
	}
	// 常见形式是前缀通配，先走快速路径；其余用线性回溯。
	if strings.HasSuffix(pattern, "*") && !strings.Contains(pattern[:len(pattern)-1], "*") {
		return strings.HasPrefix(label, pattern[:len(pattern)-1])
	}
	pi, li := 0, 0
	star, retry := -1, 0
	for li < len(label) {
		if pi < len(pattern) && pattern[pi] == label[li] {
			pi++
			li++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			retry = li
			pi++
			continue
		}
		if star >= 0 {
			pi = star + 1
			retry++
			li = retry
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func (n *dnsIndexNode) addChild(label string, id int32) {
	if n.firstID == 0 {
		n.firstLabel, n.firstID = label, id
		return
	}
	if n.children == nil {
		n.children = make(map[string]int32, 2)
		n.children[n.firstLabel] = n.firstID
	}
	n.children[label] = id
}

func newDNSIndex(block map[string]string, allow map[string]bool) *dnsIndex {
	idx := &dnsIndex{
		nodes:      make([]dnsIndexNode, 1, len(block)+len(allow)+1),
		blockCount: len(block),
		allowCount: len(allow),
	}
	for d := range allow {
		idx.insert(d, "", true)
	}
	for d, src := range block {
		idx.insert(d, src, false)
	}
	return idx
}

func (x *dnsIndex) insert(domain, src string, allow bool) {
	node := int32(0)
	for end := len(domain); end > 0; {
		start := strings.LastIndexByte(domain[:end], '.') + 1
		label := domain[start:end]
		var next int32
		var ok bool
		if strings.Contains(label, "*") {
			next, ok = x.nodes[node].wildcardChild(label)
			if !ok {
				next = int32(len(x.nodes))
				x.nodes[node].wildcards = append(x.nodes[node].wildcards, dnsWildcard{label: label, id: next})
				x.nodes = append(x.nodes, dnsIndexNode{})
			}
		} else {
			next, ok = x.nodes[node].child(label)
			if !ok {
				next = int32(len(x.nodes))
				x.nodes[node].addChild(label, next)
				x.nodes = append(x.nodes, dnsIndexNode{})
			}
		}
		node = next
		if start == 0 {
			break
		}
		end = start - 1
	}
	if allow {
		x.nodes[node].allow = true
	} else if x.nodes[node].blockSrc == "" {
		x.nodes[node].blockSrc = src
	}
}

// lookup 的 host 必须已转小写并去掉末尾的点。
func (x *dnsIndex) lookup(host string) (string, bool) {
	src, allow := x.walk(0, host, len(host))
	if allow {
		return "", false
	}
	return src, src != ""
}

// lookupState 返回三态结果：命中 @@ 例外时 allow=true，命中阻断时 src 非空。
// 单看 lookup 无法区分「没有规则」与「被例外放行」，跨层一致性需要这个区分。
func (x *dnsIndex) lookupState(host string) (src string, allow bool) {
	return x.walk(0, host, len(host))
}

// walk 从 host 尾部逐标签向下走。精确边和通配边都可能存在，必须两边都尝试：
// 精确边存在但只是普通节点时，不能阻止更浅的通配边命中。
func (x *dnsIndex) walk(node int32, host string, end int) (string, bool) {
	n := &x.nodes[node]
	if n.allow {
		return "", true
	}
	src := n.blockSrc
	if end <= 0 {
		return src, false
	}
	start := strings.LastIndexByte(host[:end], '.') + 1
	label := host[start:end]

	if next, ok := n.child(label); ok {
		if s, allow := x.walk(next, host, start-1); allow {
			return "", true
		} else if s != "" {
			return s, false
		}
	}
	if next, ok := n.wildcardChild(label); ok {
		if s, allow := x.walk(next, host, start-1); allow {
			return "", true
		} else if s != "" {
			return s, false
		}
	}
	return src, false
}

func (x *dnsIndex) counts() (nodes, block, allow int) {
	return len(x.nodes), x.blockCount, x.allowCount
}
