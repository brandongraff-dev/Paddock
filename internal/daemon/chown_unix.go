//go:build !windows

package daemon

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// stateFiles are the files the root daemon creates directly in the state dir.
var stateFiles = []string{pidName, logName, infoName, lockName, "catches.jsonl", "catches.jsonl.lock", "fakeworld_host_key"}

// fixOwnership hands files the root daemon created back to the owner of the
// state directory, so the user's own `paddock status` can read them.
//
// The directory is user-writable, so a hostile same-user process can race it.
// We therefore never walk it by path: the directory is opened once with
// O_NOFOLLOW, and every chown is fchownat(dirfd, name, AT_SYMLINK_NOFOLLOW)
// relative to that descriptor, so swapping a path component for a symlink
// cannot redirect the chown to another file.
func fixOwnership(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid == 0 {
		return
	}
	uid, gid := int(st.Uid), int(st.Gid)
	chownIn(fd, uid, gid, stateFiles)

	sfd, err := unix.Openat(fd, "sessions", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	d := os.NewFile(uintptr(sfd), "sessions")
	defer d.Close()
	var sst unix.Stat_t
	if unix.Fstat(sfd, &sst) != nil {
		return
	}
	if int(sst.Uid) != uid && sst.Uid != 0 {
		return // not ours to touch
	}
	_ = unix.Fchownat(fd, "sessions", uid, gid, unix.AT_SYMLINK_NOFOLLOW)
	names, _ := d.Readdirnames(-1)
	chownIn(sfd, uid, gid, names)
}

func chownIn(dirfd, uid, gid int, names []string) {
	for _, n := range names {
		var s unix.Stat_t
		if err := unix.Fstatat(dirfd, n, &s, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if s.Mode&syscall.S_IFMT != syscall.S_IFREG {
			continue
		}
		if int(s.Uid) != uid || int(s.Gid) != gid {
			_ = unix.Fchownat(dirfd, n, uid, gid, unix.AT_SYMLINK_NOFOLLOW)
		}
	}
}
