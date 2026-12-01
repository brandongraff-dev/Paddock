// Package widget opens Paddock's little desktop widget: the /widget page of
// the local dashboard in a small, standalone browser window (Chromium "app
// mode"), with no GUI toolkit and no cgo.
//
// Everything that decides what to run is a pure function (Plan, Position,
// ChromiumArgs, ParseCorner...) so it is tested on every OS; only the
// "find the window / keep it on top / ask the OS for the screen size" bits
// live in per-OS files.
package widget

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/config"
)

// The widget's outer window size in pixels (portrait, compact).
const (
	Width  = 340
	Height = 460
	Margin = 16 // gap to the screen edge
)

// WindowTitle is the page title, which is how the window is found again
// (to focus it or keep it on top).
const WindowTitle = "Paddock"

// Corner is a screen corner: br, bl, tr or tl.
type Corner string

// The four corners.
const (
	BottomRight Corner = "br"
	BottomLeft  Corner = "bl"
	TopRight    Corner = "tr"
	TopLeft     Corner = "tl"
)

// ParseCorner accepts br|bl|tr|tl (and spelled-out forms). "" means br.
func ParseCorner(s string) (Corner, error) {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "_", "-"))) {
	case "", "br", "bottom-right", "bottomright":
		return BottomRight, nil
	case "bl", "bottom-left", "bottomleft":
		return BottomLeft, nil
	case "tr", "top-right", "topright":
		return TopRight, nil
	case "tl", "top-left", "topleft":
		return TopLeft, nil
	}
	return BottomRight, fmt.Errorf("corner must be br, bl, tr or tl (got %q)", s)
}

// Rect is a screen rectangle in pixels.
type Rect struct{ X, Y, W, H int }

// Position returns the top-left of a w x h window tucked into corner c of the
// work area (the screen minus taskbar/menu bar), margin pixels from the edges.
func Position(c Corner, work Rect, w, h, margin int) (x, y int) {
	switch c {
	case BottomLeft:
		return work.X + margin, work.Y + work.H - h - margin
	case TopRight:
		return work.X + work.W - w - margin, work.Y + margin
	case TopLeft:
		return work.X + margin, work.Y + margin
	}
	return work.X + work.W - w - margin, work.Y + work.H - h - margin
}

// Geometry is the remembered window placement (config.Home()/widget.json).
type Geometry struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

// Valid is false for placements that are obviously garbage (a minimised
// window reports -32000; a hostile POST could say anything).
func (g Geometry) Valid() bool {
	return g.W >= 240 && g.W <= 900 && g.H >= 300 && g.H <= 1000 &&
		g.X > -4000 && g.X < 20000 && g.Y > -4000 && g.Y < 20000
}

// Fits reports whether the window's top-left lies inside the work area, so a
// remembered position on an unplugged monitor is dropped.
func (g Geometry) Fits(work Rect) bool {
	return g.X >= work.X-g.W/2 && g.Y >= work.Y-20 &&
		g.X <= work.X+work.W-g.W/2 && g.Y <= work.Y+work.H-g.H/2
}

func statePath() string { return filepath.Join(config.Home(), "widget.json") }

// LoadGeometry reads the remembered placement.
func LoadGeometry() (Geometry, bool) {
	b, err := os.ReadFile(statePath())
	if err != nil {
		return Geometry{}, false
	}
	var g Geometry
	if json.Unmarshal(b, &g) != nil || !g.Valid() {
		return Geometry{}, false
	}
	return g, true
}

// SaveGeometry remembers the placement (ignoring garbage).
func SaveGeometry(g Geometry) error {
	if !g.Valid() {
		return fmt.Errorf("widget: implausible geometry %+v", g)
	}
	if err := os.MkdirAll(config.Home(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(g)
	tmp := statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

// ForgetGeometry drops the remembered placement (an explicit --corner does this).
func ForgetGeometry() { _ = os.Remove(statePath()) }

// ProfileDir is the dedicated browser profile for the widget window, so it
// never touches the user's own browser profile.
func ProfileDir() string { return filepath.Join(config.Home(), "widget-profile") }

// ---- planning which browser to run and how ----

// Kinds of launch.
const (
	KindChromium = "chromium" // a Chromium-family browser in --app mode
	KindMacOpen  = "mac-open" // the same, started through `open -na`
	KindPopup    = "popup"    // default browser, small popup from /widget/launch
)

// Browser is an installed Chromium-family browser.
type Browser struct {
	Name string // "Microsoft Edge", "Google Chrome", ...
	Path string // executable (Windows/Linux) or app name for `open -na` (macOS)
}

// Env is everything Plan needs from the machine; tests fake it.
type Env struct {
	GOOS     string
	Getenv   func(string) string
	Exists   func(path string) bool
	LookPath func(name string) (string, error)
}

// Candidates lists installed Chromium-family browsers in preference order.
func Candidates(e Env) []Browser {
	var out []Browser
	add := func(name, path string) { out = append(out, Browser{name, path}) }
	switch e.GOOS {
	case "windows":
		var roots []string
		for _, k := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if v := e.Getenv(k); v != "" {
				roots = append(roots, v)
			}
		}
		try := func(name string, rel string, onlyLocal bool) {
			for _, r := range roots {
				if onlyLocal && r != e.Getenv("LocalAppData") {
					continue
				}
				p := r + `\` + rel
				if e.Exists(p) {
					add(name, p)
					return
				}
			}
		}
		try("Microsoft Edge", `Microsoft\Edge\Application\msedge.exe`, false)
		try("Google Chrome", `Google\Chrome\Application\chrome.exe`, false)
		try("Brave", `BraveSoftware\Brave-Browser\Application\brave.exe`, false)
	case "darwin":
		for _, a := range []string{"Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"} {
			if e.Exists("/Applications/" + a + ".app") {
				add(a, a)
			}
		}
	default:
		for _, c := range []struct{ name, bin string }{
			{"Google Chrome", "google-chrome"}, {"Google Chrome", "google-chrome-stable"},
			{"Chromium", "chromium"}, {"Chromium", "chromium-browser"},
			{"Brave", "brave-browser"}, {"Brave", "brave"},
			{"Microsoft Edge", "microsoft-edge"}, {"Microsoft Edge", "microsoft-edge-stable"},
		} {
			if p, err := e.LookPath(c.bin); err == nil {
				add(c.name, p)
			}
		}
	}
	return out
}

// ChromiumArgs are the flags for a standalone, profile-isolated app window.
func ChromiumArgs(url, profile string, x, y, w, h int) []string {
	return []string{
		"--app=" + url,
		fmt.Sprintf("--window-size=%d,%d", w, h),
		fmt.Sprintf("--window-position=%d,%d", x, y),
		"--user-data-dir=" + profile,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-session-crashed-bubble",
		"--hide-crash-restore-bubble",
		// A widget is not a browser: no sync, and no "we signed you in to
		// Microsoft Edge" sheet over a fresh profile.
		"--disable-sync",
		"--disable-features=msImplicitSignin",
	}
}

// Launch says what to execute.
type Launch struct {
	Kind    string
	Browser string // human name, "" for a popup
	Exe     string
	Args    []string
	X, Y    int
	W, H    int
	Note    string // what to tell the user when this is a fallback
}

// Request is what the caller wants.
type Request struct {
	WidgetURL string // http://127.0.0.1:7878/widget?token=...
	LaunchURL string // .../widget/launch?token=... (popup fallback)
	Profile   string
	Corner    Corner
	Work      Rect
	Saved     *Geometry // remembered placement; nil when --corner was given or nothing is saved
}

// Plan picks the browser and builds the command. It is pure.
func Plan(e Env, r Request) Launch {
	w, h := Width, Height
	x, y := Position(r.Corner, r.Work, w, h, Margin)
	if r.Saved != nil && r.Saved.Valid() && r.Saved.Fits(r.Work) {
		x, y, w, h = r.Saved.X, r.Saved.Y, r.Saved.W, r.Saved.H
	}
	base := Launch{X: x, Y: y, W: w, H: h}
	if bs := Candidates(e); len(bs) > 0 {
		b := bs[0]
		args := ChromiumArgs(r.WidgetURL, r.Profile, x, y, w, h)
		l := base
		l.Browser = b.Name
		if e.GOOS == "darwin" {
			l.Kind, l.Exe = KindMacOpen, "open"
			l.Args = append([]string{"-na", b.Path, "--args"}, args...)
		} else {
			l.Kind, l.Exe, l.Args = KindChromium, b.Path, args
		}
		return l
	}
	l := base
	l.Kind = KindPopup
	l.Args = []string{r.LaunchURL}
	l.Note = "No Chromium-based browser (Edge, Chrome, Brave) was found, so the widget will open as a small popup from your default browser. Click \"Open the widget\" on the page that appears."
	return l
}

// ---- screen size helpers (pure parsers) ----

// ParseXrandr extracts the "current W x H" screen size from `xrandr --current`.
func ParseXrandr(out string) (Rect, bool) {
	i := strings.Index(out, "current ")
	if i < 0 {
		return Rect{}, false
	}
	f := strings.Fields(strings.ReplaceAll(out[i+len("current "):], ",", " "))
	if len(f) < 3 || f[1] != "x" {
		return Rect{}, false
	}
	w, e1 := strconv.Atoi(f[0])
	h, e2 := strconv.Atoi(f[2])
	if e1 != nil || e2 != nil || w < 200 || h < 200 {
		return Rect{}, false
	}
	return Rect{0, 0, w, h}, true
}

// ParseXdpyinfo extracts "dimensions:    1600x900 pixels" from `xdpyinfo`.
func ParseXdpyinfo(out string) (Rect, bool) {
	i := strings.Index(out, "dimensions:")
	if i < 0 {
		return Rect{}, false
	}
	f := strings.Fields(out[i+len("dimensions:"):])
	if len(f) < 1 {
		return Rect{}, false
	}
	wh := strings.SplitN(f[0], "x", 2)
	if len(wh) != 2 {
		return Rect{}, false
	}
	w, e1 := strconv.Atoi(wh[0])
	h, e2 := strconv.Atoi(wh[1])
	if e1 != nil || e2 != nil || w < 200 || h < 200 {
		return Rect{}, false
	}
	return Rect{0, 0, w, h}, true
}

// ParseBounds parses AppleScript's "0, 0, 1440, 900" (left, top, right, bottom).
func ParseBounds(out string) (Rect, bool) {
	parts := strings.Split(strings.TrimSpace(out), ",")
	if len(parts) != 4 {
		return Rect{}, false
	}
	var v [4]int
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return Rect{}, false
		}
		v[i] = n
	}
	r := Rect{v[0], v[1], v[2] - v[0], v[3] - v[1]}
	if r.W < 200 || r.H < 200 {
		return Rect{}, false
	}
	return r, true
}

// DefaultWork is used when the OS cannot say how big the screen is.
var DefaultWork = Rect{0, 0, 1920, 1040}
