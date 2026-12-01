package main

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/planter"
)

const welcome = `Welcome to Paddock.

Paddock plants a few FAKE credentials (an SSH key, cloud keys, a .env file...) in new files on this PC, then watches them. If anything ever touches one, Paddock tells you which program did it.

What happens next:
  1. Windows will ask for permission once. That is so Paddock can name the program that touched a decoy.
  2. Paddock plants the decoys (it only creates new files; it never edits yours).
  3. It starts guarding in the background and runs a harmless fake thief so you can see a first catch.
  4. A little widget opens in the corner of your screen. It shows at a glance whether the paddock is quiet or something bit. (The full dashboard is one click away.)

Undo everything any time with: paddock disarm  (or uninstall Paddock).`

// runApp is the double-click experience (Windows Explorer): the first run
// arms and guards, every later run just shows the little widget.
func runApp() int {
	e := &env{out: os.Stdout, err: os.Stderr}
	if launchedFromExplorer() {
		hideConsole() // no black console behind the welcome dialog
	}
	if _, running := daemon.Running(); running {
		if _, err := planter.LoadManifest(); err == nil {
			hideConsole()
			showWidget(e) // later double-clicks: just the widget (or bring the open one forward)
			return exitOK
		}
	}
	if !msgBox("Paddock", welcome, true) {
		return exitOK
	}
	if !isElevated() {
		hideConsole()
		if err := runElevated(e, "app-run"); err != nil {
			msgBox("Paddock", "Paddock could not get permission ("+err.Error()+").\nTry again from the Start menu and choose Yes at the permission prompt, or open Windows Terminal and run: paddock arm --no-elevate", false)
			return exitFail
		}
		// open the widget from THIS (normal-rights) process, never from the elevated one
		if _, running := daemon.Running(); running {
			showWidget(e)
		}
		return exitOK
	}
	return appRun(e, true)
}

// cmdAppRun is the elevated half of the double-click flow: arm, guard, test.
// It does not open the browser: the non-elevated parent does that.
func cmdAppRun(e *env, args []string) int { return appRun(e, false) }

func appRun(e *env, openDash bool) int {
	hideConsole()
	_, notArmedBefore := planter.LoadManifest()
	if _, err := armCore(quiet(e), true); err != nil {
		msgBox("Paddock", "Could not plant the decoys: "+err.Error(), false)
		return exitFail
	}
	if notArmedBefore != nil && installerWantsWidgetAtLogin() {
		// Setup.exe's "show the widget when I sign in" choice (on by default)
		if cfg, err := config.Load(); err == nil && !cfg.WidgetAtLogin {
			cfg.WidgetAtLogin = true
			_ = cfg.Save()
		}
	}
	if _, err := startGuard(quiet(e), false, true); err != nil {
		msgBox("Paddock", "The decoys are planted but the guard did not start: "+err.Error()+"\nDetails: "+daemon.LogFile(), false)
		return exitFail
	}
	time.Sleep(500 * time.Millisecond)
	q := quiet(e)
	c, ok := runTest(q, 20*time.Second)
	msg := "Paddock is guarding this PC."
	if ok {
		msg += "\n\nFirst catch (a harmless drill):\n" + c.Summary
	} else {
		msg += "\n\nThe test thief was not noticed within 20 seconds. Run `paddock doctor` for hints."
	}
	msg += "\n\nFor the first 24 hours Paddock logs routine reads quietly (high-severity ones still alert) so your normal tools do not cry wolf."
	msg += "\nThe Paddock widget will open in the corner of your screen now. Remove everything any time with: paddock disarm"
	if openDash {
		if cfg, err := config.Load(); err == nil {
			if wait, ok := openWidget(q, cfg, widgetOpts{corner: "br"}); ok {
				go wait()
			}
		}
	}
	msgBox("Paddock", msg, false)
	_ = runtime.GOOS
	return exitOK
}

// quiet returns an env that discards console output (there may be no console).
func quiet(e *env) *env {
	if runtime.GOOS != "windows" {
		return e
	}
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return e
	}
	return &env{out: f, err: f}
}

var _ = fmt.Sprint
