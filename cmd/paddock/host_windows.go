//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/widget"
)

// nativeWidgetAvailable reports whether the borderless native window can be
// used here (the WebView2 runtime is installed).
func nativeWidgetAvailable() bool { return widget.NativeAvailable() }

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
			if widget.HostVisible() {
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
	if _, running := daemon.Running(); !running && !serving(cfg.ListenAddr) {
		if err := ss.start(); err != nil {
			hostLog("%v", err)
			return exitFail
		}
	}
	defer ss.stop()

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
		OnCommand: func(h *widget.Host, cmd string) {
			switch {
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
	return exitOK
}
