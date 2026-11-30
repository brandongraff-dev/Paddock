// Package hidewin stops helper programs from flashing console windows on
// Windows (the guard runs detached, so every child would get its own).
package hidewin

import "os/exec"

// Hide configures c to run without a visible window. No-op off Windows.
func Hide(c *exec.Cmd) { hide(c) }
