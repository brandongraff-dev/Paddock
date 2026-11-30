//go:build windows

package main

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	createNoWindow      = 0x08000000
	detachedProcess     = 0x00000008
	createNewProcessGrp = 0x00000200
	mbOK                = 0x0
	mbOKCancel          = 0x1
	mbIconInformation   = 0x40
	mbSetForeground     = 0x10000
	idOK                = 1
)

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// detach starts the child with no console, outliving us.
func detach(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: detachedProcess | createNoWindow | createNewProcessGrp}
}

func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

var (
	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	user32          = windows.NewLazySystemDLL("user32.dll")
	procConsoleList = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole = kernel32.NewProc("FreeConsole")
	procMessageBoxW = user32.NewProc("MessageBoxW")
)

// launchedFromExplorer is true when we are the only process attached to our
// console, which is what a double-click from Explorer looks like.
func launchedFromExplorer() bool {
	var ids [4]uint32
	n, _, _ := procConsoleList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return n == 1
}

func hideConsole() { procFreeConsole.Call() }

func msgBox(title, text string, okCancel bool) bool {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	flags := uintptr(mbIconInformation | mbSetForeground)
	if okCancel {
		flags |= mbOKCancel
	}
	r, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
	return r == idOK
}
