package safefs

import (
	"errors"
	"os"
)

// ErrLocked means another process holds the lock.
var ErrLocked = errors.New("locked by another process")

// Lock is an advisory, exclusive, OS-level file lock. The OS drops it when the
// holder dies, so a crash never leaves a stale lock behind.
type Lock struct{ f *os.File }

// TryLock takes the lock at path without waiting; ErrLocked if it is held.
func TryLock(path string) (*Lock, error) { return lock(path, false) }

// WaitLock takes the lock at path, waiting for the holder.
func WaitLock(path string) (*Lock, error) { return lock(path, true) }

func lock(path string, wait bool) (*Lock, error) {
	f, err := OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f.Fd(), wait); err != nil {
		f.Close()
		return nil, ErrLocked
	}
	return &Lock{f}, nil
}

// Unlock releases the lock.
func (l *Lock) Unlock() {
	if l == nil || l.f == nil {
		return
	}
	unlockFile(l.f.Fd())
	l.f.Close()
	l.f = nil
}

// Held reports whether some process currently holds the lock at path. It only
// needs read access, so an unprivileged CLI can ask about a root daemon.
func Held(path string) bool {
	f, err := OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := lockFile(f.Fd(), false); err != nil {
		return true
	}
	unlockFile(f.Fd())
	return false
}
