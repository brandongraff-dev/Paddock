//go:build windows

package daemon

import "os"

func processAlive(pid int) bool {
	p, err := os.FindProcess(pid) // OpenProcess: fails if the pid is gone
	if err != nil {
		return false
	}
	_ = p.Release()
	return true
}

func terminate(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
