//go:build windows

package svc

import (
	"os"
	"path/filepath"
	"strings"
)

// protectedPath: only the Program Files trees are admin-writable only by default.
func protectedPath(path string) bool {
	p := strings.ToLower(filepath.Clean(path))
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if d := os.Getenv(env); d != "" {
			d = strings.ToLower(filepath.Clean(d)) + `\`
			if strings.HasPrefix(p, d) {
				return true
			}
		}
	}
	return false
}
