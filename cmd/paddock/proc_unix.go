//go:build !windows

package main

import (
	"errors"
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

func guiExe() string { return self() }

// errElevationDeclined is only ever returned on Windows (a No at the UAC prompt).
var errElevationDeclined = errors.New("permission was not given")

func runElevatedWindows(string, []string) error { return errors.New("windows only") }

func desktopUserHome() string { return "" }

func recordOwnerProfile(string) {}

func hideConsole() {}
