//go:build !windows

package svc

import (
	"os"
	"path/filepath"
	"syscall"
)

// protectedPath reports whether path and every directory above it is owned by
// root and not writable by group or others.
func protectedPath(path string) bool {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		if filepath.Dir(p) == p {
			return true
		}
	}
}
