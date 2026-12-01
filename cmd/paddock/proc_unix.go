//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func isElevated() bool { return os.Geteuid() == 0 }

// detach makes the child outlive us and the terminal.
func detach(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// detachGUI starts a graphical app that outlives the terminal.
func detachGUI(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func installerWantsWidgetAtLogin() bool { return false }

func hideWindow(c *exec.Cmd) {}

func launchedFromExplorer() bool { return false }

func hideConsole() {}

// msgBox on Unix just prints; the GUI flavour is Windows-only.
func msgBox(title, text string, okCancel bool) bool {
	fmt.Printf("\n== %s ==\n%s\n", title, text)
	return true
}
