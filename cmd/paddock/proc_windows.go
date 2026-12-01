//go:build windows

package main

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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

// detachGUI starts a graphical app (a browser window) that outlives us. It
// must not set HideWindow: that would hide the app's own first window.
func detachGUI(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | createNewProcessGrp}
}

// installerWantsWidgetAtLogin is true when Setup.exe recorded that the user
// chose to see the widget at sign-in (the default choice in the installer).
func installerWantsWidgetAtLogin() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `Software\Paddock`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("WidgetAtLogin")
	return err == nil && v == "1"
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
