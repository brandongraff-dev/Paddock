//go:build !windows

package daemon

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func uidOf(t *testing.T, p string) int {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Uid)
}

func TestFixOwnershipDoesNotFollowLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	os.Mkdir(home, 0o700)
	if err := os.Chown(home, 4242, 4242); err != nil {
		t.Skip(err)
	}
	victim := filepath.Join(root, "victim")
	os.WriteFile(victim, []byte("x"), 0o600)
	// a planted symlink where the daemon's own files go, and as sessions/
	os.Symlink(victim, filepath.Join(home, "daemon.log"))
	elsewhere := filepath.Join(root, "elsewhere")
	os.Mkdir(elsewhere, 0o700)
	os.WriteFile(filepath.Join(elsewhere, "s.json"), []byte("x"), 0o600)
	os.Symlink(elsewhere, filepath.Join(home, "sessions"))
	own := filepath.Join(home, "daemon.json")
	os.WriteFile(own, []byte("{}"), 0o600)

	fixOwnership(home)

	if uidOf(t, victim) != 0 || uidOf(t, filepath.Join(elsewhere, "s.json")) != 0 {
		t.Fatal("chown followed a symlink out of the state dir")
	}
	if uidOf(t, own) != 4242 {
		t.Fatal("the daemon's own file should be handed to the user")
	}
}
