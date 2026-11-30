// Package notify tells a human that a decoy was touched: desktop toasts,
// webhooks, and the terminal alert.
package notify

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/hidewin"
)

// ErrRateLimited is returned by Desktop when called again within 3 seconds.
var ErrRateLimited = errors.New("notify: desktop notification rate-limited (1 per 3s)")

const (
	desktopTimeout = 3 * time.Second
	desktopGap     = 3 * time.Second
)

var (
	rateMu   sync.Mutex
	lastShow time.Time

	// runCmd is swapped out in tests.
	runCmd = func(ctx context.Context, name string, args ...string) error {
		path, err := exec.LookPath(name)
		if err != nil {
			return fmt.Errorf("notify: %s not found: %w", name, err)
		}
		c := exec.CommandContext(ctx, path, args...)
		hidewin.Hide(c)
		return c.Run()
	}
)

// Desktop shows a native desktop notification. It never blocks longer than
// about 3 seconds, never panics, and returns a descriptive error when the
// platform's notifier is missing. At most one notification per 3 seconds is
// shown; extras return ErrRateLimited.
func Desktop(title, body string) error { return DesktopLevel(title, body, true) }

// DesktopLevel is Desktop with a choice of urgency: critical toasts stay on
// screen until dismissed (Linux), normal ones fade like any other.
func DesktopLevel(title, body string, critical bool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("notify: desktop notification panicked: %v", r)
		}
	}()
	rateMu.Lock()
	if !lastShow.IsZero() && time.Since(lastShow) < desktopGap {
		rateMu.Unlock()
		return ErrRateLimited
	}
	lastShow = time.Now()
	rateMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), desktopTimeout)
	defer cancel()
	return desktopOnU(ctx, runtime.GOOS, title, body, critical)
}

func desktopOn(ctx context.Context, goos, title, body string) error {
	return desktopOnU(ctx, goos, title, body, true)
}

func desktopOnU(ctx context.Context, goos, title, body string, critical bool) error {
	title, body = clean(title, 100), clean(body, 400)
	switch goos {
	case "linux", "freebsd", "openbsd", "netbsd":
		name, args := linuxArgs(title, body)
		if !critical {
			args[1] = "--urgency=normal"
		}
		return runCmd(ctx, name, args...)
	case "darwin":
		name, args := macArgs(title, body)
		return runCmd(ctx, name, args...)
	case "windows":
		name, args := winToastArgs(title, body)
		if err := runCmd(ctx, name, args...); err != nil {
			name, args = winMsgArgs(title, body)
			if err2 := runCmd(ctx, name, args...); err2 != nil {
				return fmt.Errorf("notify: toast failed (%v); msg.exe failed (%v)", err, err2)
			}
		}
		return nil
	}
	return fmt.Errorf("notify: no desktop notifier for %s", goos)
}

// clean flattens control characters (including newlines) to spaces and
// truncates to max runes. Everything user-influenced passes through here.
func clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		if isBidi(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func linuxArgs(title, body string) (string, []string) {
	return "notify-send", []string{"--app-name=Paddock", "--urgency=critical", "--", title, body}
}

// appleEscape makes s safe inside an AppleScript double-quoted string.
func appleEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func macScript(title, body string) string {
	return fmt.Sprintf(`display notification "%s" with title "%s"`, appleEscape(body), appleEscape(title))
}

func macArgs(title, body string) (string, []string) {
	return "osascript", []string{"-e", macScript(title, body)}
}

// psQuote returns s as a PowerShell single-quoted literal. PowerShell treats
// the typographic single quotes as quote characters too, so all are doubled.
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '‘', '’', '‚', '‛':
			b.WriteRune(r)
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func winToastScript(title, body string) string {
	return strings.Join([]string{
		`$ErrorActionPreference='Stop'`,
		`[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null`,
		`[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null`,
		`$t=` + psQuote(title),
		`$b=` + psQuote(body),
		`$x=New-Object Windows.Data.Xml.Dom.XmlDocument`,
		`$x.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')`,
		`$n=$x.GetElementsByTagName('text')`,
		`$n.Item(0).AppendChild($x.CreateTextNode($t)) | Out-Null`,
		`$n.Item(1).AppendChild($x.CreateTextNode($b)) | Out-Null`,
		`$toast=New-Object Windows.UI.Notifications.ToastNotification $x`,
		`[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Paddock').Show($toast)`,
	}, "; ")
}

func winToastArgs(title, body string) (string, []string) {
	return "powershell.exe", []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", winToastScript(title, body)}
}

func winMsgArgs(title, body string) (string, []string) {
	return "msg.exe", []string{"*", "/TIME:10", title + ": " + body}
}

// isBidi reports Unicode bidirectional formatting characters, which let a
// process name or command line render reversed and spoof what a card says.
func isBidi(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}
