package svc

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// The service runs as root / SYSTEM / Administrator, so the file it executes
// must not be replaceable by an ordinary user: otherwise any same-user
// malware could swap the binary and get admin on the next boot. SecureExe
// returns exe itself when it already sits in a protected location, and
// otherwise installs a copy into one and returns that path.

// ProtectedExePath is where the privileged copy of the binary lives.
func ProtectedExePath(goos string) string {
	switch goos {
	case "darwin":
		return "/Library/PrivilegedHelperTools/paddock"
	case "windows":
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return filepath.Join(pf, "Paddock", "paddock.exe")
	}
	return "/usr/local/lib/paddock/paddock"
}

// SecureExe makes sure the binary the service will run is admin-owned.
func SecureExe(exe string) (string, error) {
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("locating the paddock binary: %w", err)
	}
	if protectedPath(real) {
		return real, nil
	}
	dst := ProtectedExePath(runtime.GOOS)
	if err := copyProtected(real, dst); err != nil {
		return "", fmt.Errorf("the paddock binary at %s can be modified by non-admin users, and the service runs as an administrator; copying it to %s failed: %w", real, dst, err)
	}
	return dst, nil
}

func sameContent(a, b string) bool {
	x, err1 := os.ReadFile(a)
	y, err2 := os.ReadFile(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// copyProtected installs src at dst (mode 0755) via a temp file and rename.
func copyProtected(src, dst string) error {
	if sameContent(src, dst) {
		return nil
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".paddock-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
