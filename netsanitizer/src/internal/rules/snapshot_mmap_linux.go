//go:build linux

package rules

import (
	"fmt"
	"os"
	"syscall"
)

// mapSnapshot 用只读 mmap 打开规则快照。多个实例映射同一个文件时，
// 快照字节页由内核 page cache 共享，不再各自 read 一份到私有堆。
// 返回的 release 必须在 gob 解码完成后调用。
func mapSnapshot(path string) ([]byte, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	size := st.Size()
	if size <= 0 {
		return nil, nil, fmt.Errorf("empty snapshot: %s", path)
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	return data, func() { _ = syscall.Munmap(data) }, nil
}
