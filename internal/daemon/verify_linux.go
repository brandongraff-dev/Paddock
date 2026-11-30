//go:build linux

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// isPaddock checks that pid really runs a paddock binary before we signal it,
// because daemon.pid is a user-writable file.
func isPaddock(pid int) bool {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	return strings.HasPrefix(strings.ToLower(filepath.Base(exe)), "paddock")
}
