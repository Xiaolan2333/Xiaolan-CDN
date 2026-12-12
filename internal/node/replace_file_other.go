//go:build !windows

package node

import "os"

// replaceFile 在非 Windows 平台使用 os.Rename；目标文件存在时由内核原子替换。
func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}
