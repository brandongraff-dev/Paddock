//go:build !windows

package planter

import (
	"os"
	"syscall"
)

// owner is the real owner of the user's home when Arm runs as root (sudo):
// what Paddock creates there must belong to that user, not root.
type owner struct{ uid, gid int }

func ownerOf(home string) *owner {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(home)
	if err != nil {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	return &owner{int(st.Uid), int(st.Gid)}
}

func (o *owner) give(path string) {
	if o != nil {
		_ = os.Lchown(path, o.uid, o.gid)
	}
}
