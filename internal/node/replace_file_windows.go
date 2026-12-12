//go:build windows

package node

import "golang.org/x/sys/windows"

// replaceFile 使用 MoveFileEx(MOVEFILE_REPLACE_EXISTING) 替换目标文件。
// Windows 下 os.Rename 的成功语义受目标文件句柄/杀毒软件等影响，
// 显式调用 MoveFileEx 可以稳定覆盖已存在的缓存正文与 meta 文件。
func replaceFile(src, dst string) error {
	return windows.Rename(src, dst)
}
