package main

import (
	"os"
	"runtime"

	"github.com/brandongraff-dev/paddock/internal/widget"
)

// runApp is the double-click experience (Windows Explorer, the Start menu):
// it opens the widget, and nothing else. If Paddock is not set up yet the
// widget itself explains what it does and asks once; there are no dialog
// boxes and no console window.
func runApp() int {
	e := &env{out: os.Stdout, err: os.Stderr}
	hideConsole()
	return runWidget(quiet(e), widgetOpts{corner: widget.BottomRight})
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
