//go:build !windows

package logs

import (
	"fmt"
	"os"
	"syscall"
)

func extractFileIdentity(stat os.FileInfo) (uint64, string) {
	if stat == nil {
		return 0, ""
	}
	if st, ok := stat.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Ino, fmt.Sprintf("%d:%d", st.Dev, st.Ino)
	}
	return 0, ""
}
