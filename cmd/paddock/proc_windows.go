//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	createNoWindow      = 0x08000000
	detachedProcess     = 0x00000008
	createNewProcessGrp = 0x00000200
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
)

// launchedFromExplorer is true when we are the only process attached to our
// console, which is what a double-click from Explorer looks like, or when
// there is no console at all (paddockw.exe, the windowed build that the
// Start menu shortcut and the scheduled tasks use).
func launchedFromExplorer() bool {
	var ids [4]uint32
	n, _, _ := procConsoleList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	if n == 0 {
		return strings.EqualFold(filepath.Base(self()), "paddockw.exe")
	}
	return n == 1
}

// guiExe returns the windowed twin of this executable (paddockw.exe next to
// paddock.exe) when the installer shipped one, else this executable. Use it
// for anything that runs without a terminal: no console window flashes.
func guiExe() string {
	me := self()
	dir, base := filepath.Split(me)
	if strings.EqualFold(base, "paddockw.exe") {
		return me
	}
	if w := filepath.Join(dir, "paddockw.exe"); fileExists(w) {
		return w
	}
	return me
}

var (
	shell32              = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteEx   = shell32.NewProc("ShellExecuteExW")
	procGetForeground    = user32.NewProc("GetForegroundWindow")
	procGetShellWindow   = user32.NewProc("GetShellWindow")
	procGetWindowProcess = user32.NewProc("GetWindowThreadProcessId")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIcon        uintptr
	hProcess     windows.Handle
}

// errElevationDeclined means the person said No at the Windows permission prompt.
var errElevationDeclined = errors.New("permission was not given")

// runElevatedWindows runs exe with args as an administrator and waits for
// it. This is the plain ShellExecute "runas" verb: one UAC prompt, owned by
// the window in front, with no PowerShell in between (a hidden PowerShell
// that elevates something is exactly what antivirus heuristics look for).
func runElevatedWindows(exe string, args []string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	params, err := windows.UTF16PtrFromString(winCommandLine(args))
	if err != nil {
		return err
	}
	const (
		seeMaskNoCloseProcess = 0x00000040
		seeMaskNoAsync        = 0x00000100
		swHide                = 0
		errorCancelled        = 1223
	)
	fg, _, _ := procGetForeground.Call()
	info := shellExecuteInfo{fMask: seeMaskNoCloseProcess | seeMaskNoAsync, hwnd: fg,
		lpVerb: verb, lpFile: file, lpParameters: params, nShow: swHide}
	info.cbSize = uint32(unsafe.Sizeof(info))
	if r, _, e := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == errorCancelled {
			return errElevationDeclined
		}
		return fmt.Errorf("could not ask Windows for permission: %v", e)
	}
	if info.hProcess == 0 {
		return nil
	}
	defer windows.CloseHandle(info.hProcess)
	if _, err := windows.WaitForSingleObject(info.hProcess, windows.INFINITE); err != nil {
		return err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err == nil && code != 0 {
		return fmt.Errorf("the elevated step failed (exit code %d)", code)
	}
	return nil
}

// desktopUserHome is the profile directory of the person at the desktop:
// the owner of the shell (Explorer) process. Setup.exe runs elevated, and on
// a PC where a standard user typed an administrator's password that is a
// different account from ours, so USERPROFILE would be the wrong home.
func desktopUserHome() string {
	hwnd, _, _ := procGetShellWindow.Call()
	if hwnd == 0 {
		return ""
	}
	var pid uint32
	procGetWindowProcess.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return ""
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	dir, err := tok.GetUserProfileDirectory()
	if err != nil {
		return ""
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return ""
	}
	return dir
}

// recordOwnerProfile remembers whose decoys these are so the uninstaller
// (which may run as a different administrator) can find and remove them.
func recordOwnerProfile(home string) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `Software\Paddock`, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetStringValue("UserProfile", home)
}

func hideConsole() { procFreeConsole.Call() }
