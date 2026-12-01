//go:build windows

package widget

// The native widget window: a small borderless window Paddock owns, with the
// /widget page inside it through WebView2 (the Edge engine that ships with
// Windows 10 and 11). No browser frame, no browser profile, no sign-in
// prompts: the page draws its own title strip and asks this host to drag,
// minimise or close. A tray icon keeps the widget one click away.
//
// Pure Go (syscalls and github.com/wailsapp/go-webview2), no cgo. Everything
// here runs on one locked OS thread, as Win32 windows and WebView2 require.

import (
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

//go:embed paddock.ico
var iconICO []byte

// HostClass is the window class of the native widget; other Paddock
// processes find the window by it.
const HostClass = "PaddockWidget"

// NativeAvailable reports whether the WebView2 runtime is installed, i.e.
// whether RunHost can work on this machine.
func NativeAvailable() bool {
	v, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	return err == nil && v != ""
}

// HostOptions configures the native window.
type HostOptions struct {
	URL     string    // the widget page, token included
	DataDir string    // WebView2 user data folder
	Corner  Corner    // where to sit when nothing is remembered
	Saved   *Geometry // remembered top-left (device-independent pixels), or nil
	Topmost bool
	Debug   bool // allow DevTools and the context menu
	// OnCommand receives page messages the host does not handle itself
	// ("setup", "open:/", "painted", ...). It runs on its own goroutine.
	OnCommand func(h *Host, cmd string)
	// OnStart runs on its own goroutine once the window is on screen.
	OnStart func(h *Host)
	Logf    func(format string, a ...any)
}

// Host is a running native widget window.
type Host struct {
	o        HostOptions
	hwnd     uintptr
	web      *edge.Chromium
	ready    bool
	scale    float64
	tray     bool
	iconBig  uintptr
	iconTray uintptr
	taskbar  uint32 // the registered "TaskbarCreated" message

	mu      sync.Mutex
	pending []string // scripts waiting for the UI thread
}

var (
	gdi32   = windows.NewLazySystemDLL("gdi32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")
	dwmapi  = windows.NewLazySystemDLL("dwmapi.dll")

	procRegisterClassEx  = user32.NewProc("RegisterClassExW")
	procCreateWindowEx   = user32.NewProc("CreateWindowExW")
	procDefWindowProc    = user32.NewProc("DefWindowProcW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procGetMessage       = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessage  = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procPostMessage      = user32.NewProc("PostMessageW")
	procSendMessage      = user32.NewProc("SendMessageW")
	procReleaseCapture   = user32.NewProc("ReleaseCapture")
	procLoadCursor       = user32.NewProc("LoadCursorW")
	procCreateIconRes    = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon      = user32.NewProc("DestroyIcon")
	procGetWindowRect    = user32.NewProc("GetWindowRect")
	procIsWindowVisible  = user32.NewProc("IsWindowVisible")
	procGetCursorPos     = user32.NewProc("GetCursorPos")
	procCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	procAppendMenu       = user32.NewProc("AppendMenuW")
	procTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	procDestroyMenu      = user32.NewProc("DestroyMenu")
	procRegisterWinMsg   = user32.NewProc("RegisterWindowMessageW")
	procSetDpiContext    = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetDPIAware      = user32.NewProc("SetProcessDPIAware")
	procGetDpiForSystem  = user32.NewProc("GetDpiForSystem")
	procSetProp          = user32.NewProc("SetPropW")
	procGetProp          = user32.NewProc("GetPropW")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procShellNotifyIcon  = shell32.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttr = dwmapi.NewProc("DwmSetWindowAttribute")
)

const (
	wmDestroy       = 0x0002
	wmMove          = 0x0003
	wmSize          = 0x0005
	wmSetFocus      = 0x0007
	wmClose         = 0x0010
	wmEndSession    = 0x0016
	wmSetIcon       = 0x0080
	wmNCLButtonDown = 0x00A1
	wmCommand       = 0x0111
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmExitSizeMove  = 0x0232
	wmDpiChanged    = 0x02E0
	wmNull          = 0x0000
	wmApp           = 0x8000
	wmTray          = wmApp + 1 // tray icon callback
	wmEval          = wmApp + 2 // run the queued scripts
	wmQuit          = wmApp + 3 // close for real (Close)

	htCaption = 2

	wsPopup       = 0x80000000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsClipChild   = 0x02000000
	wsExAppWindow = 0x00040000

	csDropShadow = 0x00020000

	swHide     = 0
	swShow     = 5
	swMinimize = 6

	swpNoZOrder = 0x0004

	nimAdd     = 0
	nimDelete  = 2
	nifMessage = 0x1
	nifIcon    = 0x2
	nifTip     = 0x4

	mfString       = 0x0
	mfSeparator    = 0x800
	tpmRightButton = 0x0002
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	menuOpen = 1
	menuQuit = 2

	// DWMWA_WINDOW_CORNER_PREFERENCE / DWMWCP_ROUND and DWMWA_BORDER_COLOR (Windows 11)
	dwmCornerPreference = 33
	dwmCornerRound      = 2
	dwmBorderColor      = 34

	// the page background (#0b0a09) and the window hairline, as COLORREFs (0x00BBGGRR)
	colorBG     = 0x00090a0b
	colorBorder = 0x002a2c2e
)

// hwndNoTopmost is (HWND)-2.
const hwndNoTopmost = ^uintptr(1)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
	private uint32
}

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

// theHost is the one window of this process; the window procedure reads it.
var theHost *Host

func (h *Host) logf(format string, a ...any) {
	if h.o.Logf != nil {
		h.o.Logf(format, a...)
	}
}

// icoImage returns the encoded image in an .ico whose size is closest to
// (and preferably not below) want pixels.
func icoImage(ico []byte, want int) []byte {
	if len(ico) < 6 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(ico[4:6]))
	var best []byte
	bestSize := 0
	for i := 0; i < n; i++ {
		e := 6 + i*16
		if e+16 > len(ico) {
			break
		}
		size := int(ico[e])
		if size == 0 {
			size = 256
		}
		length := int(binary.LittleEndian.Uint32(ico[e+8 : e+12]))
		off := int(binary.LittleEndian.Uint32(ico[e+12 : e+16]))
		if off < 0 || length <= 0 || off+length > len(ico) {
			continue
		}
		better := best == nil ||
			(bestSize < want && size > bestSize) ||
			(bestSize > want && size >= want && size < bestSize)
		if better {
			best, bestSize = ico[off:off+length], size
		}
	}
	return best
}

func loadIcon(size int) uintptr {
	img := icoImage(iconICO, size)
	if img == nil {
		return 0
	}
	h, _, _ := procCreateIconRes.Call(uintptr(unsafe.Pointer(&img[0])), uintptr(len(img)), 1, 0x00030000,
		uintptr(size), uintptr(size), 0)
	return h
}

// RunHost opens the native widget window and runs it until it is closed.
// It returns an error if the window or the web view cannot be created (the
// caller then falls back to a browser app window).
func RunHost(o HostOptions) error {
	if theHost != nil {
		return errors.New("widget: a host is already running in this process")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Per-monitor DPI awareness, so the page is sharp at 125% and 150% scaling.
	if procSetDpiContext.Find() == nil {
		procSetDpiContext.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
	} else if procSetDPIAware.Find() == nil {
		procSetDPIAware.Call()
	}
	_ = windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)

	h := &Host{o: o, scale: 1}
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 && d <= 960 {
			h.scale = float64(d) / 96
		}
	}
	px := func(v int) int { return int(float64(v)*h.scale + 0.5) }

	var inst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &inst)
	h.iconBig = loadIcon(px(32))
	h.iconTray = loadIcon(px(16))
	cursor, _, _ := procLoadCursor.Call(0, 32512) // IDC_ARROW
	brush, _, _ := procCreateSolidBrush.Call(colorBG)
	class, _ := windows.UTF16PtrFromString(HostClass)
	title, _ := windows.UTF16PtrFromString(WindowTitle)

	win11 := false
	if _, _, build := windows.RtlGetNtVersionNumbers(); build >= 22000 {
		win11 = true
	}
	wc := wndClassEx{
		lpfnWndProc:   windows.NewCallback(hostWndProc),
		hInstance:     inst,
		hIcon:         h.iconBig,
		hIconSm:       h.iconTray,
		hCursor:       cursor,
		hbrBackground: brush,
		lpszClassName: class,
	}
	if !win11 {
		wc.style = csDropShadow // Windows 11 draws its own shadow around rounded windows
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("widget: register window class: %v", err)
	}

	// Placement, in physical pixels (this process is DPI aware).
	work := ScreenWork()
	w, ht := px(Width), px(Height)
	x, y := Position(o.Corner, work, w, ht, px(Margin))
	if o.Saved != nil && o.Saved.Valid() {
		g := Geometry{X: px(o.Saved.X), Y: px(o.Saved.Y), W: w, H: ht}
		if g.Fits(work) {
			x, y = g.X, g.Y
		}
	}

	theHost = h
	hwnd, _, err := procCreateWindowEx.Call(wsExAppWindow, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)),
		wsPopup|wsSysMenu|wsMinimizeBox|wsClipChild,
		uintptr(int32ptr(x)), uintptr(int32ptr(y)), uintptr(w), uintptr(ht), 0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		theHost = nil
		return fmt.Errorf("widget: create window: %v", err)
	}
	h.hwnd = hwnd
	procSendMessage.Call(hwnd, wmSetIcon, 1, h.iconBig)
	procSendMessage.Call(hwnd, wmSetIcon, 0, h.iconTray)
	if procDwmSetWindowAttr.Find() == nil {
		round, border := uint32(dwmCornerRound), uint32(colorBorder)
		procDwmSetWindowAttr.Call(hwnd, dwmCornerPreference, uintptr(unsafe.Pointer(&round)), 4)
		procDwmSetWindowAttr.Call(hwnd, dwmBorderColor, uintptr(unsafe.Pointer(&border)), 4)
	}

	// Show the (still empty, dark) window first. A WebView2 created inside a
	// hidden window can stay invisible after the window is shown: the page
	// loads and runs but nothing is painted, which is what an all-dark widget
	// is. Created inside a visible window it paints normally.
	if o.Topmost {
		h.setTopmost(true)
	}
	procShowWindow.Call(hwnd, swShow)
	procSetForeground.Call(hwnd)

	// The web view. Any failure in here ends the process (see the error
	// callback) and the launcher falls back to a browser app window.
	web := edge.NewChromium()
	web.DataPath = o.DataDir
	web.SetErrorCallback(func(err error) {
		h.logf("webview2: %v", err)
		if !h.ready {
			os.Exit(3)
		}
	})
	web.MessageCallback = func(message string, _ *edge.ICoreWebView2, _ *edge.ICoreWebView2WebMessageReceivedEventArgs) {
		h.command(message)
	}
	web.NavigationCompletedCallback = func(*edge.ICoreWebView2, *edge.ICoreWebView2NavigationCompletedEventArgs) {
		h.logf("navigation completed")
		h.reveal()
	}
	// The embedded Edge engine must never show browser UI of its own.
	web.AdditionalBrowserArgs = []string{"--disable-features=msSmartScreenProtection,msImplicitSignin,msWebOOUI,msPdfOOUI", "--no-first-run"}
	h.web = web
	if !web.Embed(hwnd) {
		procDestroyWindow.Call(hwnd)
		theHost = nil
		return errors.New("widget: WebView2 could not be embedded")
	}
	if s, err := web.GetSettings(); err == nil && s != nil {
		_ = s.PutIsStatusBarEnabled(false)
		_ = s.PutIsZoomControlEnabled(false)
		_ = s.PutAreDefaultContextMenusEnabled(o.Debug)
		_ = s.PutAreDevToolsEnabled(o.Debug)
		_ = s.PutIsBuiltInErrorPageEnabled(false)
		_ = s.PutAreBrowserAcceleratorKeysEnabled(o.Debug)
	}
	web.SetBackgroundColour(0x0b, 0x0a, 0x09, 255)
	// Tell the page it lives in the native window (it then draws the title
	// strip's window buttons and stops reporting browser geometry).
	web.Init(`window.__paddockHost={v:1}`)
	web.Resize()
	h.ready = true
	web.Navigate(o.URL)

	h.taskbar = registerMessage("TaskbarCreated")
	h.addTray()
	h.reveal()
	web.Focus()
	// tell the launcher the window is up (it falls back to a browser window otherwise)
	if prop, err := windows.UTF16PtrFromString(readyProp); err == nil {
		procSetProp.Call(hwnd, uintptr(unsafe.Pointer(prop)), 1)
	}
	if o.OnStart != nil {
		go o.OnStart(h)
	}

	var m winMsg
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
	web.ShuttingDown()
	theHost = nil
	return nil
}

// int32ptr keeps negative screen coordinates (a monitor left of the primary)
// intact when they travel as uintptr.
func int32ptr(v int) int32 { return int32(v) }

func registerMessage(name string) uint32 {
	p, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procRegisterWinMsg.Call(uintptr(unsafe.Pointer(p)))
	return uint32(r)
}

func hostWndProc(hwnd, msg, wp, lp uintptr) uintptr {
	h := theHost
	if h == nil || (h.hwnd != 0 && h.hwnd != hwnd) {
		r, _, _ := procDefWindowProc.Call(hwnd, msg, wp, lp)
		return r
	}
	switch uint32(msg) {
	case wmSize:
		if h.ready {
			h.web.Resize()
		}
		return 0
	case wmMove:
		if h.ready {
			_ = h.web.NotifyParentWindowPositionChanged()
		}
	case wmExitSizeMove:
		h.saveGeometry()
	case wmSetFocus:
		if h.ready {
			h.web.Focus()
		}
	case wmDpiChanged:
		// lParam points at the suggested new window rectangle
		r := (*winRect)(unsafe.Add(unsafe.Pointer(nil), lp))
		if d := uint32(wp) & 0xffff; d >= 96 {
			h.scale = float64(d) / 96
		}
		procSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top),
			swpNoZOrder|swpNoActivate)
		return 0
	case wmClose:
		// Alt+F4 or the taskbar's "Close window": tuck into the tray; the
		// tray menu (or the page) quits for real.
		if h.tray {
			h.hide()
		} else {
			procDestroyWindow.Call(hwnd)
		}
		return 0
	case wmEndSession:
		// sign-out, shutdown, or an installer replacing our files: really go
		if wp != 0 {
			procDestroyWindow.Call(hwnd)
		}
		return 0
	case wmDestroy:
		h.removeTray()
		procPostQuitMessage.Call(0)
		return 0
	case wmTray:
		switch uint32(lp) & 0xffff {
		case wmLButtonUp, wmLButtonDblClk:
			h.show()
		case wmRButtonUp:
			h.trayMenu()
		}
		return 0
	case wmEval:
		h.drain()
		return 0
	case wmQuit:
		procDestroyWindow.Call(hwnd)
		return 0
	}
	if h.taskbar != 0 && uint32(msg) == h.taskbar {
		h.tray = false
		h.addTray() // Explorer restarted: put the tray icon back
	}
	r, _, _ := procDefWindowProc.Call(hwnd, msg, wp, lp)
	return r
}

// reveal makes the web view paint: visible, the size of the window, and
// told where the window is. Turning visibility off and on again is the known
// cure for a WebView2 that came up invisible (WebView2Feedback issue 1077).
func (h *Host) reveal() {
	if !h.ready {
		return
	}
	_ = h.web.Hide()
	_ = h.web.Show()
	h.web.Resize()
	_ = h.web.NotifyParentWindowPositionChanged()
}

// command handles one message from the page. It runs on the UI thread.
func (h *Host) command(cmd string) {
	if cmd == "ready" {
		h.reveal() // the page's script is running; make sure it can be seen
	}
	switch {
	case cmd == "drag":
		// hand the mouse to Windows as if the title bar had been grabbed
		procReleaseCapture.Call()
		procPostMessage.Call(h.hwnd, wmNCLButtonDown, htCaption, 0)
	case cmd == "min":
		procShowWindow.Call(h.hwnd, swMinimize)
	case cmd == "close":
		if h.tray {
			h.hide()
		} else {
			procDestroyWindow.Call(h.hwnd)
		}
	case cmd == "quit":
		procDestroyWindow.Call(h.hwnd)
	case cmd == "topmost:1" || cmd == "topmost:0":
		h.setTopmost(cmd == "topmost:1")
	case strings.HasPrefix(cmd, "corner:"):
		if c, err := ParseCorner(strings.TrimPrefix(cmd, "corner:")); err == nil {
			h.moveTo(c)
		}
	default:
		if h.o.OnCommand != nil {
			go h.o.OnCommand(h, cmd)
		}
	}
}

func (h *Host) setTopmost(on bool) {
	after := hwndNoTopmost
	if on {
		after = hwndTopmost
	}
	procSetWindowPos.Call(h.hwnd, after, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActivate)
}

func (h *Host) rect() (winRect, bool) {
	var r winRect
	ok, _, _ := procGetWindowRect.Call(h.hwnd, uintptr(unsafe.Pointer(&r)))
	return r, ok != 0
}

func (h *Host) moveTo(c Corner) {
	r, ok := h.rect()
	if !ok {
		return
	}
	w, ht := int(r.Right-r.Left), int(r.Bottom-r.Top)
	x, y := Position(c, ScreenWork(), w, ht, int(float64(Margin)*h.scale+0.5))
	procSetWindowPos.Call(h.hwnd, 0, uintptr(int32ptr(x)), uintptr(int32ptr(y)), 0, 0, swpNoSize|swpNoZOrder|swpNoActivate)
	ForgetGeometry()
}

// saveGeometry remembers where the window was dropped, in
// device-independent pixels like the browser fallback reports it.
func (h *Host) saveGeometry() {
	r, ok := h.rect()
	if !ok || h.scale <= 0 {
		return
	}
	_ = SaveGeometry(Geometry{X: int(float64(r.Left) / h.scale), Y: int(float64(r.Top) / h.scale), W: Width, H: Height})
}

func (h *Host) hide() {
	procShowWindow.Call(h.hwnd, swHide)
	if h.ready {
		_ = h.web.Hide()
	}
}

func (h *Host) show() {
	if h.ready {
		_ = h.web.Show()
	}
	if r, _, _ := procIsIconic.Call(h.hwnd); r != 0 {
		procShowWindow.Call(h.hwnd, swRestore)
	} else {
		procShowWindow.Call(h.hwnd, swShow)
	}
	procSetForeground.Call(h.hwnd)
}

func (h *Host) trayData() notifyIconData {
	d := notifyIconData{hWnd: h.hwnd, uID: 1}
	d.cbSize = uint32(unsafe.Sizeof(d))
	return d
}

func (h *Host) addTray() {
	if h.tray || h.iconTray == 0 {
		return
	}
	d := h.trayData()
	d.uFlags = nifMessage | nifIcon | nifTip
	d.uCallbackMessage = wmTray
	d.hIcon = h.iconTray
	copy(d.szTip[:], windows.StringToUTF16("Paddock"))
	r, _, _ := procShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&d)))
	h.tray = r != 0
}

func (h *Host) removeTray() {
	if !h.tray {
		return
	}
	d := h.trayData()
	procShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
	h.tray = false
}

func (h *Host) trayMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	open, _ := windows.UTF16PtrFromString("Open Paddock")
	quit, _ := windows.UTF16PtrFromString("Close the widget (Paddock keeps guarding)")
	procAppendMenu.Call(menu, mfString, menuOpen, uintptr(unsafe.Pointer(open)))
	procAppendMenu.Call(menu, mfSeparator, 0, 0)
	procAppendMenu.Call(menu, mfString, menuQuit, uintptr(unsafe.Pointer(quit)))
	var pt struct{ x, y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForeground.Call(h.hwnd) // or the menu will not close when you click away
	id, _, _ := procTrackPopupMenu.Call(menu, tpmRightButton|tpmNoNotify|tpmReturnCmd, uintptr(pt.x), uintptr(pt.y), 0, h.hwnd, 0)
	procPostMessage.Call(h.hwnd, wmNull, 0, 0)
	switch id {
	case menuOpen:
		h.show()
	case menuQuit:
		procDestroyWindow.Call(h.hwnd)
	}
}

// Eval runs a script in the page. Safe from any goroutine.
func (h *Host) Eval(js string) {
	h.mu.Lock()
	h.pending = append(h.pending, js)
	h.mu.Unlock()
	procPostMessage.Call(h.hwnd, wmEval, 0, 0)
}

func (h *Host) drain() {
	h.mu.Lock()
	list := h.pending
	h.pending = nil
	h.mu.Unlock()
	if !h.ready {
		return
	}
	for _, js := range list {
		if url, ok := strings.CutPrefix(js, navPrefix); ok {
			h.web.Navigate(url)
			continue
		}
		h.web.Eval(js)
	}
}

// navPrefix marks a queued item as a URL to load rather than a script to run.
const navPrefix = "\x00navigate:"

// Navigate loads url in the window. Safe from any goroutine.
func (h *Host) Navigate(url string) { h.Eval(navPrefix + url) }

// Show brings the window to the front (out of the tray if need be). Safe
// from any goroutine.
func (h *Host) Show() { procPostMessage.Call(h.hwnd, wmTray, 0, wmLButtonUp) }

// Close closes the window for real. Safe from any goroutine.
func (h *Host) Close() { procPostMessage.Call(h.hwnd, wmQuit, 0, 0) }

// hostWindow finds a native widget window from any Paddock process.
func hostWindow() (uintptr, bool) {
	cls, _ := windows.UTF16PtrFromString(HostClass)
	h, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(cls)), 0)
	return h, h != 0
}

// Quit closes a native widget window that any Paddock process has open (it
// may be tucked into the tray). Disarm and uninstall call it: the window's
// process would otherwise keep the executable in use.
func Quit() {
	if h, ok := hostWindow(); ok {
		procPostMessage.Call(h, wmQuit, 0, 0)
	}
}

// readyProp is a window property the host sets once its web view exists.
const readyProp = "PaddockWidgetReady"

// HostReady reports whether a native widget window exists and its web view
// came up (the window itself appears a moment earlier, still empty).
func HostReady() bool {
	h, ok := hostWindow()
	if !ok {
		return false
	}
	prop, err := windows.UTF16PtrFromString(readyProp)
	if err != nil {
		return false
	}
	v, _, _ := procGetProp.Call(h, uintptr(unsafe.Pointer(prop)))
	return v != 0
}
