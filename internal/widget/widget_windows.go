//go:build windows

package widget

import (
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32            = windows.NewLazySystemDLL("user32.dll")
	procSPI           = user32.NewProc("SystemParametersInfoW")
	procFindWindow    = user32.NewProc("FindWindowW")
	procSetWindowPos  = user32.NewProc("SetWindowPos")
	procShowWindow    = user32.NewProc("ShowWindow")
	procSetForeground = user32.NewProc("SetForegroundWindow")
	procIsIconic      = user32.NewProc("IsIconic")
	procGetSysMetric  = user32.NewProc("GetSystemMetrics")
)

const (
	spiGetWorkArea = 0x0030
	swpNoSize      = 0x0001
	swpNoMove      = 0x0002
	swpNoActivate  = 0x0010
	swpShowWindow  = 0x0040
	swRestore      = 9
	smCxScreen     = 0
	smCyScreen     = 1
)

// hwndTopmost is (HWND)-1.
const hwndTopmost = ^uintptr(0)

type winRect struct{ Left, Top, Right, Bottom int32 }

// WorkArea is the screen minus the taskbar.
func WorkArea() (Rect, bool) {
	var r winRect
	ok, _, _ := procSPI.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&r)), 0)
	if ok != 0 && r.Right-r.Left > 200 && r.Bottom-r.Top > 200 {
		return Rect{int(r.Left), int(r.Top), int(r.Right - r.Left), int(r.Bottom - r.Top)}, true
	}
	cx, _, _ := procGetSysMetric.Call(smCxScreen)
	cy, _, _ := procGetSysMetric.Call(smCyScreen)
	if cx > 200 && cy > 200 {
		return Rect{0, 0, int(cx), int(cy) - 48}, true
	}
	return Rect{}, false
}

// findWindow looks for the widget: the native window first, then a Chromium
// app window titled "Paddock" (the fallback). Ordinary browser windows carry
// the browser name in the title, so only an app window matches exactly.
func findWindow() (uintptr, bool) {
	if h, ok := hostWindow(); ok {
		return h, true
	}
	return chromiumWindow()
}

func chromiumWindow() (uintptr, bool) {
	cls, _ := windows.UTF16PtrFromString("Chrome_WidgetWin_1")
	title, _ := windows.UTF16PtrFromString(WindowTitle)
	h, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)))
	return h, h != 0
}

// IsOpen reports whether a widget window already exists.
func IsOpen() bool { _, ok := findWindow(); return ok }

// Focus brings an existing widget window to the front.
func Focus() bool {
	h, ok := findWindow()
	if !ok {
		return false
	}
	if r, _, _ := procIsIconic.Call(h); r != 0 {
		procShowWindow.Call(h, swRestore)
	} else if v, _, _ := procIsWindowVisible.Call(h); v == 0 {
		procShowWindow.Call(h, swShow) // the native window was tucked into the tray
	}
	procSetForeground.Call(h)
	return true
}

// KeepOnTop waits (up to wait) for the window to appear, then makes it
// topmost. Best effort: it returns an error and changes nothing otherwise.
func KeepOnTop(wait time.Duration) error {
	end := time.Now().Add(wait)
	for {
		if h, ok := chromiumWindow(); ok {
			r, _, err := procSetWindowPos.Call(h, hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate|swpShowWindow)
			if r == 0 {
				return err
			}
			return nil
		}
		if time.Now().After(end) {
			return errors.New("the widget window did not appear")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// ScreenWork returns the usable screen area.
func ScreenWork() Rect {
	if r, ok := WorkArea(); ok {
		return r
	}
	return DefaultWork
}

// TopmostSupported says whether KeepOnTop can work on this OS.
const TopmostSupported = true
