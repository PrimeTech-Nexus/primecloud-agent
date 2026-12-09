//go:build windows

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
	if fad, ok := stat.Sys().(*syscall.Win32FileAttributeData); ok && fad != nil {
		// Combine creation time high/low as a stable file identity token on Windows
		ctime := (uint64(fad.CreationTime.HighDateTime) << 32) | uint64(fad.CreationTime.LowDateTime)
		return ctime, fmt.Sprintf("win:%d", ctime)
	}
	return 0, ""
}
