package mitm

import (
	"io"
	"sync"
)

// streamCopyBufferSize 是响应体流式回写的单次缓冲大小。
// 默认 io.Copy 使用 32KB；这里提到 64KB，减少大响应的 Read/Write 次数。
const streamCopyBufferSize = 64 << 10

var streamCopyBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamCopyBufferSize)
		return &b
	},
}

// copyStream 用池化的 64KB 缓冲把 src 流式写到 dst。
//
// 这里刻意不走 io.CopyBuffer 的 ReaderFrom/WriterTo 快捷路径：HTTP 响应体
// 需要稳定使用 64KB 缓冲，而不是被底层实现悄悄换回默认 32KB。
// 裸 TCP 转发不要用本函数，见 passthrough 中保留的 io.Copy 说明。
func copyStream(dst io.Writer, src io.Reader) (int64, error) {
	bp := streamCopyBufferPool.Get().(*[]byte)
	defer streamCopyBufferPool.Put(bp)

	buf := *bp
	var written int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if werr != nil {
				return written, werr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}
