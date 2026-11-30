// Package safefs opens and writes files inside Paddock's state directory
// without following symlinks. The state directory lives in the user's home,
// so a hostile same-user process can plant links in it; a privileged daemon
// must never write through them.
package safefs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrLink means the path is a symlink or not a regular file.
var ErrLink = errors.New("refusing to follow a link or special file")

// OpenFile is os.OpenFile that refuses symlinks (O_NOFOLLOW where the OS has
// it, plus an Lstat/SameFile check everywhere) and non-regular files.
func OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	if li, err := os.Lstat(path); err == nil && !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrLink)
	}
	f, err := os.OpenFile(path, flag|noFollow, perm)
	if err != nil {
		return nil, err
	}
	fi, ferr := f.Stat()
	li, lerr := os.Lstat(path)
	if ferr != nil || lerr != nil || !li.Mode().IsRegular() || !os.SameFile(fi, li) {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, ErrLink)
	}
	return f, nil
}

// ReadFile reads a regular file without following a symlink.
func ReadFile(path string) ([]byte, error) {
	f, err := OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, fi.Size()+1)
	buf := make([]byte, 32*1024)
	for {
		n, err := f.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil {
			break
		}
	}
	return b, nil
}

// WriteFile writes data atomically: a fresh exclusive temp file in the same
// directory, then a rename. A symlink at path is replaced, never written through.
func WriteFile(path string, data []byte, perm os.FileMode) error {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
