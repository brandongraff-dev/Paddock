//go:build !windows

package safefs

import "syscall"

const noFollow = syscall.O_NOFOLLOW
