//go:build !linux

package rules

import "os"

// 非 Linux 平台退回整文件读取；构建目标只有 OpenWrt/Linux，保留以便单测。
func mapSnapshot(path string) ([]byte, func(), error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return b, func() {}, nil
}
