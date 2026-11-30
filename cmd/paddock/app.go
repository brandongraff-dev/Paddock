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
  4. Your dashboard opens in the browser.

Undo everything any time with: paddock disarm  (or uninstall Paddock).`

// runApp is the double-click experience (Windows Explorer).
func runApp() int {
	e := &env{out: os.Stdout, err: os.Stderr}
	if launchedFromExplorer() {
		hideConsole() // no black console behind the welcome dialog
	}
	if _, running := daemon.Running(); running {
		if _, err := planter.LoadManifest(); err == nil {
			hideConsole()
			cfg, _ := config.Load()
			_ = openBrowser(dashURL(cfg))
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
		// open the dashboard from THIS (normal-rights) process, never from the elevated one
		if cfg, err := config.Load(); err == nil {
			if _, running := daemon.Running(); running {
				_ = openBrowser(dashURL(cfg))
			}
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
	if _, err := armCore(quiet(e), true); err != nil {
		msgBox("Paddock", "Could not plant the decoys: "+err.Error(), false)
		return exitFail
	}
	if _, err := startGuard(quiet(e), false, true); err != nil {
		msgBox("Paddock", "The decoys are planted but the guard did not start: "+err.Error()+"\nDetails: "+daemon.LogFile(), false)
		return exitFail
	}
	time.Sleep(500 * time.Millisecond)
	q := quiet(e)
	c, ok := runTest(q, 20*time.Second)
	cfg, _ := config.Load()
	msg := "Paddock is guarding this PC."
	if ok {
		msg += "\n\nFirst catch (a harmless drill):\n" + c.Summary
	} else {
		msg += "\n\nThe test thief was not noticed within 20 seconds. Open the dashboard and run `paddock doctor` for hints."
	}
	msg += "\n\nFor the first 24 hours Paddock logs routine reads quietly (high-severity ones still alert) so your normal tools do not cry wolf."
	msg += "\nThe dashboard will open now. Remove everything any time with: paddock disarm"
	if openDash {
		_ = openBrowser(dashURL(cfg))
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
