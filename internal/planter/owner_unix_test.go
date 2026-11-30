//go:build !windows

package planter

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestArmAsRootGivesFilesToHomeOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	home := setup(t)
	if err := os.Chown(home, 4242, 4243); err != nil {
		t.Skip(err)
	}
	m, err := Arm(Options{UserHome: home})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Decoys {
		for _, p := range append([]string{d.Path}, filepath.Dir(d.Path)) {
			st, _ := os.Lstat(p)
			if u := st.Sys().(*syscall.Stat_t).Uid; u != 4242 {
				t.Errorf("%s owned by uid %d, want 4242", p, u)
			}
		}
	}
}
