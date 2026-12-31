package mitm

import "io"

// readAllLimitHint 与 io.ReadAll(io.LimitReader(r, limit)) 语义一致，但会按
// Content-Length 预分配，避免 64KB→128KB→…→2MB 的多次扩容拷贝。
//
// 这里不做跨请求 buffer 池：失败路径会把 raw 挂回 resp.Body 继续转发，
// 池化需要额外复制，反而抵消收益；预分配已经能消掉大部分增长拷贝。
func readAllLimitHint(r io.Reader, limit, hint int64) ([]byte, error) {
	if limit <= 0 {
		limit = 1
	}
	if hint <= 0 {
		hint = 64 * 1024
	}
	if hint > limit {
		hint = limit
	}
	if hint > 512*1024 {
		hint = 512 * 1024
	}
	if hint < 8*1024 && limit > 8*1024 {
		hint = 8 * 1024
	}

	buf := make([]byte, 0, hint)
	for int64(len(buf)) < limit {
		if len(buf) == cap(buf) {
			newCap := cap(buf) * 2
			if newCap <= 0 {
				newCap = 64 * 1024
			}
			if int64(newCap) > limit {
				newCap = int(limit)
			}
			nb := make([]byte, len(buf), newCap)
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			if err == io.EOF {
				return buf, nil
			}
			return buf, err
		}
		if n == 0 {
			// Reader 允许返回 (0, nil)；继续循环会空转，按当前长度结束。
			return buf, nil
		}
	}
	return buf, nil
}
