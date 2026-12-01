//go:build !windows

package main

import "fmt"

// The native widget window is Windows-only (WebView2). Elsewhere the widget
// is a Chromium app window.
func nativeWidgetAvailable() bool { return false }

func launchNativeWidget(widgetOpts) bool { return false }

func cmdWidgetHost(e *env, args []string) int {
	fmt.Fprintln(e.err, "paddock widget-host is only available on Windows; use `paddock widget`.")
	return exitFail
}
