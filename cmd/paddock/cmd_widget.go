package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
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
	atLogin    string
}

func parseWidgetArgs(e *env, args []string) (widgetOpts, int, bool) {
	var o widgetOpts
	fs := newFlags(e, "widget")
	corner := fs.String("corner", "", "screen corner: br (default), bl, tr or tl")
	noTop := fs.Bool("no-topmost", false, "do not keep the widget above other windows")
	noOpen := fs.Bool("no-open", false, "just print the widget URL")
	login := fs.Bool("login-start", false, "")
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
	o = widgetOpts{corner: c, cornerSet: *corner != "", noTopmost: *noTop, noOpen: *noOpen, loginStart: *login, atLogin: *atLogin}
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

// ensureServing makes sure the dashboard (which hosts the widget page) is
// reachable: the guard's own, another `paddock ui`, or, failing both, one we
// serve ourselves until ctx ends. own=true means the caller must stay alive.
func ensureServing(e *env, cfg config.Config) (ctx context.Context, stop context.CancelFunc, own bool, code int) {
	ctx, stop = context.WithCancel(context.Background())
	if _, running := daemon.Running(); running || serving(cfg.ListenAddr) {
		return ctx, stop, false, 0
	}
	sctx, sstop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	st, ok := openStore(e)
	if !ok {
		sstop()
		return ctx, stop, false, exitFail
	}
	ready := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		errc <- daemon.ServeDashboard(sctx, daemon.DashOptions{Addr: cfg.ListenAddr, Token: cfg.Token, Store: st,
			Config: func() config.Config { c, _ := config.Load(); return c }}, ready)
	}()
	select {
	case <-ready:
	case err := <-errc:
		fmt.Fprintf(e.err, "could not serve the widget on %s: %v\n(Is another Paddock already using that port? Change listen_addr in %s.)\n", cfg.ListenAddr, err, filepath.Join(config.Home(), "config.json"))
		sstop()
		return ctx, stop, false, exitFail
	}
	fmt.Fprintln(e.out, "No background guard is running, so I am serving the widget myself (Test and Disarm need the guard: run `paddock arm`). Press Ctrl-C to close it.")
	cancelBase := stop
	return sctx, func() { sstop(); cancelBase() }, true, 0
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
	ctx, stop, own, code := ensureServing(e, cfg)
	if code != 0 {
		return code
	}
	defer stop()
	wait, ok := openWidget(e, cfg, o)
	if !ok {
		return exitFail
	}
	if own && !o.noOpen {
		<-ctx.Done()
		return exitOK
	}
	wait()
	return exitOK
}

// showWidget is the double-click path: open the widget for an already
// running guard and wait for the always-on-top step.
func showWidget(e *env) {
	cfg, err := config.Load()
	if err != nil {
		return
	}
	if wait, ok := openWidget(quiet(e), cfg, widgetOpts{corner: widget.BottomRight}); ok {
		wait()
	}
}
