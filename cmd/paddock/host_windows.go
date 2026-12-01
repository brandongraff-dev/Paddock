//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/widget"
)

// nativeWidgetAvailable reports whether the borderless native window can be
// used here: the WebView2 runtime is installed, and this version's window has
// not already failed to paint twice on this machine.
func nativeWidgetAvailable() bool {
	if nativeFailures() >= 2 {
		return false
	}
	return widget.NativeAvailable()
}

// The native window keeps a note of the times it came up but never painted
// (~/.paddock/widget-native-failed: "<version> <count>"). Two in a row for
// the running version and Paddock stops trying and uses a browser window.
func nativeMarker() string { return filepath.Join(config.Home(), "widget-native-failed") }

func nativeFailures() int {
	b, err := os.ReadFile(nativeMarker())
	if err != nil {
		return 0
	}
	var v string
	var n int
	if _, err := fmt.Sscanf(string(b), "%s %d", &v, &n); err != nil || v != version {
		return 0
	}
	return n
}

func noteNativeFailure() {
	_ = os.WriteFile(nativeMarker(), []byte(fmt.Sprintf("%s %d\n", version, nativeFailures()+1)), 0o600)
}

// diagnoseJS makes the page say what it is, for widget.log.
const diagnoseJS = `(function(){try{var t=document.getElementById('app')?('widget page, art '+(window.PaddockArt?'loaded':'missing')+', '+document.visibilityState):('not the widget: '+(document.body?document.body.innerText.slice(0,200):'empty'));window.chrome.webview.postMessage('page:'+location.pathname+' '+t)}catch(e){}})()`

// launchNativeWidget starts the native window in its own process and waits
// until it is on screen. false means it could not start (the caller then
// opens the browser app window instead).
func launchNativeWidget(o widgetOpts) bool {
	args := elevateArgs("widget-host")
	if o.cornerSet {
		args = append(args, "--corner", string(o.corner))
	}
	if o.noTopmost {
		args = append(args, "--no-topmost")
	}
	c := exec.Command(guiExe(), args...)
	detachGUI(c)
	if err := c.Start(); err != nil {
		return false
	}
	exited := make(chan struct{})
	go func() { _ = c.Wait(); close(exited) }()
	deadline := time.After(25 * time.Second)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-exited:
			return false
		case <-deadline:
			return true // still starting (a cold first run): do not open a second window
		case <-tick.C:
			if widget.HostReady() {
				return true
			}
		}
	}
}

// hostLog appends to ~/.paddock/widget.log (the host has no console).
func hostLog(format string, a ...any) {
	f, err := os.OpenFile(filepath.Join(config.Home(), "widget.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s "+format+"\n", append([]any{time.Now().Format(time.RFC3339)}, a...)...)
}

// cmdWidgetHost is the native widget process: `paddock widget` starts it.
func cmdWidgetHost(e *env, args []string) int {
	o, code, ok := parseWidgetArgs(e, args)
	if !ok {
		return code
	}
	hideConsole()
	cfg, err := config.Load()
	if err != nil {
		hostLog("config: %v", err)
		return exitFail
	}
	// No guard yet (first run, or it is not running): serve the page from
	// here so the widget can walk the person through setup.
	ss := newSelfServe(quiet(e), cfg)
	if _, running := daemon.Running(); running {
		// A guard that started a moment ago may not be answering yet, and a
		// page loaded too early is a blank window: give it a few seconds.
		for i := 0; i < 40 && !serving(cfg.ListenAddr); i++ {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if !serving(cfg.ListenAddr) {
		if err := ss.start(); err != nil {
			hostLog("%v", err)
			return exitFail
		}
		hostLog("nothing was answering on %s: serving the widget page from this window", cfg.ListenAddr)
	}
	defer ss.stop()
	hostLog("opening the widget window (paddock %s)", version)

	// The page reports "painted" from its first animation frame: proof that
	// it is on screen, not merely loaded. If that never comes, the window is
	// up but blank; try again, then give the person a browser window instead.
	painted := make(chan struct{})
	var paintedOnce sync.Once
	var fallback atomic.Bool
	watch := func(h *widget.Host) {
		wait := func(d time.Duration) bool {
			select {
			case <-painted:
				return true
			case <-time.After(d):
				return false
			}
		}
		if wait(7 * time.Second) {
			_ = os.Remove(nativeMarker())
			return
		}
		for try := 1; try <= 2; try++ {
			hostLog("the widget page has not painted yet (try %d): reloading", try)
			h.Eval(diagnoseJS)
			h.Show()
			h.Navigate(widgetURL(cfg))
			if wait(7 * time.Second) {
				_ = os.Remove(nativeMarker())
				return
			}
		}
		h.Eval(diagnoseJS)
		time.Sleep(300 * time.Millisecond)
		hostLog("the widget page never painted: closing the native window and opening a browser window instead")
		noteNativeFailure()
		fallback.Store(true)
		h.Close()
	}

	corner := o.corner
	var saved *widget.Geometry
	if !o.cornerSet {
		if c, err := widget.ParseCorner(cfg.WidgetCorner); err == nil {
			corner = c
		}
		if g, found := widget.LoadGeometry(); found {
			saved = &g
		}
	}
	err = widget.RunHost(widget.HostOptions{
		URL:     widgetURL(cfg),
		DataDir: filepath.Join(config.Home(), "widget-webview"),
		Corner:  corner,
		Saved:   saved,
		Topmost: cfg.WidgetTopmost && !o.noTopmost,
		Debug:   os.Getenv("PADDOCK_WIDGET_DEBUG") != "",
		Logf:    hostLog,
		OnStart: watch,
		OnCommand: func(h *widget.Host, cmd string) {
			switch {
			case cmd == "painted":
				paintedOnce.Do(func() { close(painted) })
			case cmd == "ready":
				hostLog("the widget page is running")
			case strings.HasPrefix(cmd, "page:"):
				hostLog("%s", safeText(cmd))
			case cmd == "setup" || cmd == "setup-limited":
				ss.mu.Lock()
				ss.onDone = func(err error) {
					if err != nil {
						msg, _ := json.Marshal(setupReason(err))
						h.Eval(`window.paddockSetupFailed&&window.paddockSetupFailed(` + string(msg) + `)`)
					}
				}
				ss.mu.Unlock()
				if err := ss.Setup(cmd == "setup-limited"); err != nil {
					hostLog("setup: %v", err)
				}
			case strings.HasPrefix(cmd, "open:"):
				if u, ok := dashLink(cfg, strings.TrimPrefix(cmd, "open:")); ok {
					_ = openBrowser(u)
				}
			}
		},
	})
	if err != nil {
		hostLog("%v", err)
		return exitFail
	}
	if fallback.Load() {
		ss.stop() // the browser window's launcher serves the page itself if no guard is
		c := exec.Command(guiExe(), elevateArgs("widget", "--browser")...)
		detachGUI(c)
		if err := c.Start(); err != nil {
			hostLog("could not open the browser window: %v", err)
			return exitFail
		}
		_ = c.Process.Release()
	}
	return exitOK
}
