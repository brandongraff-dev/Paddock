//go:build !windows

package daemon

import (
	"os"
	"path/filepath"
	"syscall"
)

// fixOwnership hands files the root daemon created back to the owner of the
// state directory, so the user's own `paddock status` can read them.
func fixOwnership(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(dir)
	if err != nil {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return
	}
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if s, ok := fi.Sys().(*syscall.Stat_t); ok && (s.Uid != sys.Uid || s.Gid != sys.Gid) {
			_ = os.Lchown(p, int(sys.Uid), int(sys.Gid))
		}
		return nil
	})
}
