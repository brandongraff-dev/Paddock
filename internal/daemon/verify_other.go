//go:build !linux

package daemon

// isPaddock: only Linux can cheaply verify the image; elsewhere the held
// daemon lock is the proof that a daemon runs.
func isPaddock(pid int) bool { return true }
