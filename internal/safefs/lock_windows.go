//go:build windows

package safefs

import "golang.org/x/sys/windows"

func lockFile(fd uintptr, wait bool) error {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if !wait {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	ol := new(windows.Overlapped)
	return windows.LockFileEx(windows.Handle(fd), flags, 0, 1, 0, ol)
}

func unlockFile(fd uintptr) {
	ol := new(windows.Overlapped)
	_ = windows.UnlockFileEx(windows.Handle(fd), 0, 1, 0, ol)
}
