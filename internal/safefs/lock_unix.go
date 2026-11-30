//go:build !windows

package safefs

import "syscall"

func lockFile(fd uintptr, wait bool) error {
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for {
		err := syscall.Flock(int(fd), how)
		if err != syscall.EINTR {
			return err
		}
	}
}

func unlockFile(fd uintptr) { _ = syscall.Flock(int(fd), syscall.LOCK_UN) }
