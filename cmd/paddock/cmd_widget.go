package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/widget"
)

// widgetOpts are the parsed flags of `paddock widget`.
type widgetOpts struct {
	corner     widget.Corner
	cornerSet  bool // --corner was given: it beats a remembered position
	noTopmost  bool
	noOpen     bool // print the URL, open nothing
	loginStart bool // started by the sign-in task: honour widget_at_login, stay quiet
	browser    bool // skip the native window and use a browser app window
	atLogin    string
}

func parseWidgetArgs(e *env, args []string) (widgetOpts, int, bool) {
	var o widgetOpts
	fs := newFlags(e, "widget")
	corner := fs.String("corner", "", "screen corner: br (default), bl, tr or tl")
	noTop := fs.Bool("no-topmost", false, "do not keep the widget above other windows")
	noOpen := fs.Bool("no-open", false, "just print the widget URL")
	login := fs.Bool("login-start", false, "")
	browser := fs.Bool("browser", false, "use a browser app window instead of the native widget window (Windows)")
	atLogin := fs.String("at-login", "", "on|off: show the widget when you sign in (Windows)")
	if pos, code, ok := parse(fs, args); !ok {
		return o, code, false
	} else if len(pos) > 0 {
		fmt.Fprintf(e.err, "paddock widget: unexpected argument %q\n", pos[0])
		return o, exitUsage, false
	}
	c, err := widget.ParseCorner(*corner)
	if err != nil {
		fmt.Fprintf(e.err, "paddock widget: %v\n", err)
		return o, exitUsage, false
	}
	switch *atLogin {
	case "", "on", "off":
	default:
		fmt.Fprintln(e.err, "paddock widget: --at-login takes on or off")
		return o, exitUsage, false
	}
	o = widgetOpts{corner: c, cornerSet: *corner != "", noTopmost: *noTop, noOpen: *noOpen, loginStart: *login, browser: *browser, atLogin: *atLogin}
	return o, 0, true
}

func cmdWidget(e *env, args []string) int {
	o, code, ok := parseWidgetArgs(e, args)
	if !ok {
		return code
	}
	return runWidget(e, o)
}

func widgetURL(cfg config.Config) string {
	return "http://" + cfg.ListenAddr + "/widget?token=" + cfg.Token
}

func widgetLaunchURL(cfg config.Config) string {
	return "http://" + cfg.ListenAddr + "/widget/launch?token=" + cfg.Token
}

// serving reports whether something already answers on the dashboard address.
func serving(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// dashLink turns a path the widget page asked to open ("/", "/#/settings")
// into a full dashboard URL that carries the token. Only local paths pass.
func dashLink(cfg config.Config, path string) (string, bool) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n ") {
		return "", false
	}
	frag := ""
	if i := strings.Index(path, "#"); i >= 0 {
		path, frag = path[:i], path[i:]
	}
	if strings.Contains(path, "?") {
		return "", false
	}
	return "http://" + cfg.ListenAddr + path + "?token=" + cfg.Token + frag, true
}

// ensureServing makes sure the dashboard (which hosts the widget page) is
// reachable: the guard's own, another `paddock ui`, or, failing both, one we
// serve ourselves (ss is then non-nil and the caller must stay alive). The
// self-served page can run first-time setup; the guard then takes the port.
func ensureServing(e *env, cfg config.Config) (ss *selfServe, code int) {
	if _, running := daemon.Running(); running || serving(cfg.ListenAddr) {
		return nil, 0
	}
	ss = newSelfServe(e, cfg)
	if err := ss.start(); err != nil {
		fmt.Fprintln(e.err, err)
		return nil, exitFail
	}
	fmt.Fprintln(e.out, "No guard is running yet, so I am serving the widget myself: press \"Set up\" in it (or run `paddock arm`). Ctrl-C closes it.")
	return ss, 0
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func widgetEnv() widget.Env {
	return widget.Env{GOOS: runtime.GOOS, Getenv: os.Getenv, Exists: fileExists, LookPath: exec.LookPath}
}

// buildWidgetLaunch turns config + flags into a launch plan. It is the
// seam the tests use: no process is started here.
func buildWidgetLaunch(cfg config.Config, o widgetOpts, we widget.Env, work widget.Rect, saved *widget.Geometry) widget.Launch {
	corner := o.corner
	if !o.cornerSet {
		if c, err := widget.ParseCorner(cfg.WidgetCorner); err == nil {
			corner = c
		}
	}
	req := widget.Request{WidgetURL: widgetURL(cfg), LaunchURL: widgetLaunchURL(cfg),
		Profile: widget.ProfileDir(), Corner: corner, Work: work}
	if !o.cornerSet {
		req.Saved = saved
	}
	return widget.Plan(we, req)
}

// openWidget opens the widget window (or focuses the one that is open). The
// returned func waits for the best-effort always-on-top step; call it when
// nothing else will keep the process alive.
func openWidget(e *env, cfg config.Config, o widgetOpts) (wait func(), ok bool) {
	noop := func() {}
	if o.noOpen {
		fmt.Fprintf(e.out, "Widget: %s\n", widgetURL(cfg))
		return noop, true
	}
	if widget.IsOpen() {
		if widget.Focus() {
			fmt.Fprintln(e.out, "The Paddock widget is already open; brought it to the front.")
		} else {
			fmt.Fprintln(e.out, "The Paddock widget is already open (look for the small \"Paddock\" window).")
		}
		return noop, true
	}
	if err := os.MkdirAll(widget.ProfileDir(), 0o700); err != nil {
		fmt.Fprintf(e.err, "cannot create the widget profile: %v\n", err)
		return noop, false
	}
	work := widget.ScreenWork()
	var saved *widget.Geometry
	if g, found := widget.LoadGeometry(); found {
		saved = &g
	}
	l := buildWidgetLaunch(cfg, o, widgetEnv(), work, saved)
	var err error
	switch l.Kind {
	case widget.KindPopup:
		fmt.Fprintln(e.out, l.Note)
		err = openBrowser(l.Args[0])
	default:
		c := exec.Command(l.Exe, l.Args...)
		detachGUI(c)
		if err = c.Start(); err == nil {
			_ = c.Process.Release()
		}
	}
	if err != nil {
		fmt.Fprintf(e.err, "could not open the widget (%v).\nOpen it yourself: %s\n", err, widgetURL(cfg))
		return noop, false
	}
	if l.Browser != "" {
		fmt.Fprintf(e.out, "Widget opened in %s (app window, own profile).\n", l.Browser)
	}
	if cfg.WidgetTopmost && !o.noTopmost && l.Kind != widget.KindPopup {
		if !widget.TopmostSupported {
			return noop, true
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := widget.KeepOnTop(12 * time.Second); err != nil {
				fmt.Fprintf(e.err, "note: could not keep the widget on top: %v\n", err)
			}
		}()
		return func() { <-done }, true
	}
	return noop, true
}

func setWidgetAtLogin(e *env, cfg config.Config, v string) int {
	cfg.WidgetAtLogin = v == "on"
	if err := cfg.Save(); err != nil {
		fmt.Fprintf(e.err, "could not save: %v\n", err)
		return exitFail
	}
	if cfg.WidgetAtLogin {
		fmt.Fprintln(e.out, "The widget will open at sign-in (Windows: through the \"Paddock Widget\" logon task, registered by `paddock arm`).")
	} else {
		fmt.Fprintln(e.out, "The widget will not open at sign-in.")
	}
	return exitOK
}

func runWidget(e *env, o widgetOpts) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(e.err, "config: %v\n", err)
		return exitFail
	}
	if o.atLogin != "" {
		return setWidgetAtLogin(e, cfg, o.atLogin)
	}
	if o.loginStart {
		if !cfg.WidgetAtLogin {
			return exitOK // the user turned it off; the task just exits
		}
		if _, err := planter.LoadManifest(); err != nil {
			return exitOK // nothing armed, nothing to show
		}
		hideConsole()
		for i := 0; i < 60; i++ { // the guard starts alongside us; give it up to a minute
			if _, running := daemon.Running(); running {
				break
			}
			time.Sleep(time.Second)
		}
		o.noTopmost = o.noTopmost || !cfg.WidgetTopmost
	}
	if !o.noOpen && !widget.IsOpen() && !o.browser && nativeWidgetAvailable() && launchNativeWidget(o) {
		// the native window serves itself when no guard is running
		fmt.Fprintln(e.out, "The Paddock widget is open.")
		return exitOK
	}
	ss, code := ensureServing(e, cfg)
	if code != 0 {
		return code
	}
	if ss != nil {
		defer ss.stop()
	}
	wait, ok := openWidget(e, cfg, o)
	if !ok {
		return exitFail
	}
	if ss != nil && !o.noOpen {
		waitSelfServe(ss)
		return exitOK
	}
	wait()
	return exitOK
}

// waitSelfServe keeps a self-serving widget process alive until it is
// interrupted, a guard takes over the page, or (on Windows, where there may
// be no console to press Ctrl-C in) the widget window has been closed.
func waitSelfServe(ss *selfServe) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	started := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.handed:
			return
		case <-tick.C:
			if runtime.GOOS == "windows" && time.Since(started) > 30*time.Second && !widget.IsOpen() {
				if st, _ := ss.State(); st != "running" {
					return
				}
			}
		}
	}
}
