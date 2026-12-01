//go:build !windows

package widget

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ScreenWork returns the usable screen area, asking the OS where it can
// (xrandr on X11, Finder on macOS) and falling back to DefaultWork.
func ScreenWork() Rect {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.CommandContext(ctx, "osascript", "-e",
			`tell application "Finder" to get bounds of window of desktop`).Output(); err == nil {
			if r, ok := ParseBounds(string(out)); ok {
				r.Y += 25      // menu bar
				r.H -= 25 + 70 // menu bar and a typical Dock
				return r
			}
		}
	case "linux":
		if os.Getenv("DISPLAY") != "" {
			if _, err := exec.LookPath("xrandr"); err == nil {
				if out, err := exec.CommandContext(ctx, "xrandr", "--current").Output(); err == nil {
					if r, ok := ParseXrandr(string(out)); ok {
						r.H -= 40 // a typical panel
						return r
					}
				}
			}
			if _, err := exec.LookPath("xdpyinfo"); err == nil {
				if out, err := exec.CommandContext(ctx, "xdpyinfo").Output(); err == nil {
					if r, ok := ParseXdpyinfo(string(out)); ok {
						r.H -= 40
						return r
					}
				}
			}
		}
	}
	return DefaultWork
}

// IsOpen reports whether a widget window from an earlier launch is still
// alive. Chromium keeps a SingletonLock symlink ("host-pid") in its profile
// directory for as long as that profile is in use.
func IsOpen() bool {
	t, err := os.Readlink(filepath.Join(ProfileDir(), "SingletonLock"))
	if err != nil {
		return false
	}
	i := strings.LastIndex(t, "-")
	if i < 0 {
		return false
	}
	pid, err := strconv.Atoi(t[i+1:])
	if err != nil || pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// Quit closes the native widget window; there is none outside Windows.
func Quit() {}

// Focus cannot raise another app's window without a toolkit; it reports false.
func Focus() bool { return false }

// KeepOnTop is Windows-only: other desktops decide stacking themselves.
func KeepOnTop(time.Duration) error { return errNoTopmost }

type topmostErr struct{}

func (topmostErr) Error() string { return "always-on-top is only supported on Windows" }

var errNoTopmost error = topmostErr{}

// TopmostSupported says whether KeepOnTop can work on this OS.
const TopmostSupported = false
