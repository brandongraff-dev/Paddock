// Package svc installs and removes Paddock's background service on each OS.
//
//	Linux    a systemd unit in /etc/systemd/system (needs root)
//	macOS    a launchd daemon in /Library/LaunchDaemons (needs root for eslogger)
//	Windows  a scheduled task "Paddock", run at logon with highest rights
//
// Everything is expressed as a Plan (files to write, commands to run) so the
// --dry-run output and the tests do not need the real OS.
package svc

import (
	"errors"
	"fmt"
	"github.com/brandongraff-dev/paddock/internal/hidewin"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Spec says what to install.
type Spec struct {
	Exe      string // absolute path to the paddock binary
	Home     string // PADDOCK_HOME to hand the daemon ("" = its default)
	UserHome string // PADDOCK_USERHOME
	DryRun   bool
	Out      io.Writer // dry-run and progress output
}

// Step is one thing the installer does.
type Step struct {
	Desc    string
	Cmd     []string // command to run, or
	File    string   // file to write
	Content string
	Mode    os.FileMode
	Remove  string // file to remove
	// Optional steps may fail without failing the install.
	Optional bool
}

// ErrNoManager means this machine has no service manager we can use
// (for instance a container without systemd). Callers fall back to a
// detached daemon.
var ErrNoManager = errors.New("no supported service manager found")

const (
	UnitPath  = "/etc/systemd/system/paddock.service"
	PlistPath = "/Library/LaunchDaemons/dev.openpaddock.paddock.plist"
	PlistName = "dev.openpaddock.paddock"
	TaskName  = "Paddock"
	// WidgetTaskName is the second logon task: it runs `paddock widget
	// --login-start` as the signed-in user (never elevated) so the widget can
	// appear in the corner at sign-in. The command itself checks widget_at_login.
	WidgetTaskName = "Paddock Widget"
)

// ---- rendering (pure, testable anywhere) ----

// quoteSystemd quotes a unit-file word. systemd also expands %specifiers and
// $VARIABLES inside ExecStart and Environment, so those are doubled.
func quoteSystemd(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
}

// RenderUnit renders the systemd unit.
func RenderUnit(s Spec) string {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=Paddock: decoy credentials that name the thief\nAfter=network.target\n\n[Service]\n")
	b.WriteString("ExecStart=" + quoteSystemd(s.Exe) + " daemon\n")
	if s.Home != "" {
		b.WriteString("Environment=" + quoteSystemd("PADDOCK_HOME="+s.Home) + "\n")
	}
	if s.UserHome != "" {
		b.WriteString("Environment=" + quoteSystemd("PADDOCK_USERHOME="+s.UserHome) + "\n")
	}
	// The daemon parses hostile network input in-process (fake world), so it
	// gets only the capabilities it uses and a read-only view of the system.
	b.WriteString("Restart=on-failure\nRestartSec=3\nNoNewPrivileges=yes\n")
	b.WriteString("CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_SYS_PTRACE\n")
	b.WriteString("ProtectSystem=strict\nProtectHome=read-only\nPrivateTmp=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n")
	if s.Home != "" {
		b.WriteString("ReadWritePaths=" + quoteSystemd(s.Home) + "\n")
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// RenderPlist renders the launchd daemon plist.
func RenderPlist(s Spec, logPath string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + PlistName + `</string>
  <key>ProgramArguments</key>
  <array><string>` + xmlEsc(s.Exe) + `</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>` + xmlEsc(logPath) + `</string>
  <key>StandardOutPath</key><string>` + xmlEsc(logPath) + `</string>
`)
	if s.Home != "" || s.UserHome != "" {
		b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
		if s.Home != "" {
			b.WriteString("    <key>PADDOCK_HOME</key><string>" + xmlEsc(s.Home) + "</string>\n")
		}
		if s.UserHome != "" {
			b.WriteString("    <key>PADDOCK_USERHOME</key><string>" + xmlEsc(s.UserHome) + "</string>\n")
		}
		b.WriteString("  </dict>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// winTaskArgs is the daemon's argument string (everything after the exe).
func winTaskArgs(s Spec) string {
	var c string
	if s.Home != "" {
		c += `--paddock-home "` + s.Home + `" `
	}
	if s.UserHome != "" {
		c += `--paddock-userhome "` + s.UserHome + `" `
	}
	return c + "daemon"
}

func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// winTaskScript registers the logon task with the settings a never-ending
// guard needs. schtasks /Create defaults would kill it after 72 hours and
// refuse to run it on battery, silently leaving the machine unguarded.
func winTaskScript(s Spec) string {
	return strings.Join([]string{
		`$ErrorActionPreference='Stop'`,
		`$me=[Security.Principal.WindowsIdentity]::GetCurrent().Name`,
		`$a=New-ScheduledTaskAction -Execute ` + psq(s.Exe) + ` -Argument ` + psq(winTaskArgs(s)),
		`$t=New-ScheduledTaskTrigger -AtLogOn -User $me`,
		`$set=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -Hidden`,
		`$p=New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Highest`,
		`Register-ScheduledTask -TaskName ` + psq(TaskName) + ` -Action $a -Trigger $t -Settings $set -Principal $p -Force | Out-Null`,
	}, "; ")
}

// winWidgetTaskScript registers the non-elevated sign-in task for the widget.
// It is delayed 20 seconds so the guard's own task has time to start first.
func winWidgetTaskScript(s Spec) string {
	return strings.Join([]string{
		`$ErrorActionPreference='Stop'`,
		`$me=[Security.Principal.WindowsIdentity]::GetCurrent().Name`,
		`$a=New-ScheduledTaskAction -Execute ` + psq(s.Exe) + ` -Argument ` + psq(winWidgetArgs(s)),
		`$t=New-ScheduledTaskTrigger -AtLogOn -User $me; $t.Delay='PT20S'`,
		`$set=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew`,
		`$p=New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited`,
		`Register-ScheduledTask -TaskName ` + psq(WidgetTaskName) + ` -Action $a -Trigger $t -Settings $set -Principal $p -Force | Out-Null`,
	}, "; ")
}

// winWidgetArgs is the widget task's argument string.
func winWidgetArgs(s Spec) string {
	var c string
	if s.Home != "" {
		c += `--paddock-home "` + s.Home + `" `
	}
	if s.UserHome != "" {
		c += `--paddock-userhome "` + s.UserHome + `" `
	}
	return c + "widget --login-start"
}

// PlanInstall returns the install steps for goos.
func PlanInstall(goos string, s Spec) ([]Step, error) {
	switch goos {
	case "linux":
		return []Step{
			{Desc: "write the systemd unit", File: UnitPath, Content: RenderUnit(s), Mode: 0o644},
			{Desc: "reload systemd", Cmd: []string{"systemctl", "daemon-reload"}},
			{Desc: "start Paddock now and at every boot", Cmd: []string{"systemctl", "enable", "--now", "paddock.service"}},
		}, nil
	case "darwin":
		// the root daemon logs to a root-owned file, never into the user's directory
		logp := "/var/log/paddock.log"
		return []Step{
			{Desc: "write the launchd daemon", File: PlistPath, Content: RenderPlist(s, logp), Mode: 0o644},
			{Desc: "unload an older copy, if any", Cmd: []string{"launchctl", "bootout", "system/" + PlistName}, Optional: true},
			{Desc: "load it", Cmd: []string{"launchctl", "bootstrap", "system", PlistPath}},
			{Desc: "make sure it is running", Cmd: []string{"launchctl", "kickstart", "-k", "system/" + PlistName}, Optional: true},
		}, nil
	case "windows":
		return []Step{
			{Desc: "create the logon task (highest rights, no time limit, runs on battery)", Cmd: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", winTaskScript(s)}},
			{Desc: "start it now", Cmd: []string{"schtasks", "/Run", "/TN", TaskName}},
			{Desc: "create the widget's sign-in task (runs as you, not elevated; shows the widget only if widget_at_login is on)", Cmd: []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", winWidgetTaskScript(s)}, Optional: true},
		}, nil
	}
	return nil, ErrNoManager
}

// PlanUninstall is the symmetric removal.
func PlanUninstall(goos string, s Spec) ([]Step, error) {
	switch goos {
	case "linux":
		return []Step{
			{Desc: "stop and disable the service", Cmd: []string{"systemctl", "disable", "--now", "paddock.service"}, Optional: true},
			{Desc: "remove the systemd unit", Remove: UnitPath},
			{Desc: "reload systemd", Cmd: []string{"systemctl", "daemon-reload"}, Optional: true},
		}, nil
	case "darwin":
		return []Step{
			{Desc: "unload the launchd daemon", Cmd: []string{"launchctl", "bootout", "system/" + PlistName}, Optional: true},
			{Desc: "remove the launchd plist", Remove: PlistPath},
		}, nil
	case "windows":
		return []Step{
			{Desc: "stop the task", Cmd: []string{"schtasks", "/End", "/TN", TaskName}, Optional: true},
			{Desc: "delete the logon task", Cmd: []string{"schtasks", "/Delete", "/F", "/TN", TaskName}, Optional: true},
			{Desc: "delete the widget's sign-in task", Cmd: []string{"schtasks", "/Delete", "/F", "/TN", WidgetTaskName}, Optional: true},
		}, nil
	}
	return nil, ErrNoManager
}

// ---- execution ----

func describe(w io.Writer, st Step) {
	switch {
	case st.File != "":
		fmt.Fprintf(w, "  - %s: write %s\n", st.Desc, st.File)
		for _, l := range strings.Split(strings.TrimRight(st.Content, "\n"), "\n") {
			fmt.Fprintf(w, "      | %s\n", l)
		}
	case st.Remove != "":
		fmt.Fprintf(w, "  - %s: remove %s\n", st.Desc, st.Remove)
	default:
		fmt.Fprintf(w, "  - %s: %s\n", st.Desc, strings.Join(st.Cmd, " "))
	}
}

func run(steps []Step, s Spec) error {
	w := s.Out
	if w == nil {
		w = io.Discard
	}
	if s.DryRun {
		fmt.Fprintln(w, "dry run, nothing will be changed:")
	}
	for _, st := range steps {
		if s.DryRun {
			describe(w, st)
			continue
		}
		var err error
		switch {
		case st.File != "":
			err = os.WriteFile(st.File, []byte(st.Content), st.Mode)
		case st.Remove != "":
			if err = os.Remove(st.Remove); errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		default:
			var out []byte
			c := exec.Command(st.Cmd[0], st.Cmd[1:]...)
			hidewin.Hide(c)
			out, err = c.CombinedOutput()
			if err != nil {
				err = fmt.Errorf("%s: %w (%s)", strings.Join(st.Cmd, " "), err, strings.TrimSpace(string(out)))
			}
		}
		if err != nil && !st.Optional {
			return fmt.Errorf("%s: %w", st.Desc, err)
		}
	}
	return nil
}

func usable() bool {
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("systemctl"); err != nil {
			return false
		}
		st, err := os.Stat("/run/systemd/system")
		return err == nil && st.IsDir()
	case "darwin", "windows":
		return true
	}
	return false
}

// Install registers and starts the service. With DryRun it only prints the plan.
func Install(s Spec) error {
	goos := runtime.GOOS
	if !s.DryRun && !usable() {
		return ErrNoManager
	}
	if !s.DryRun {
		exe, err := SecureExe(s.Exe)
		if err != nil {
			return err
		}
		s.Exe = exe
	}
	steps, err := PlanInstall(goos, s)
	if err != nil {
		return err
	}
	return run(steps, s)
}

// Uninstall stops and removes the service registration. It is safe to call
// when nothing is installed.
func Uninstall(s Spec) error {
	goos := runtime.GOOS
	if !s.DryRun && !usable() {
		return nil
	}
	steps, err := PlanUninstall(goos, s)
	if err != nil {
		return err
	}
	return run(steps, s)
}

// Installed reports whether a Paddock service registration exists.
func Installed() bool {
	switch runtime.GOOS {
	case "linux":
		_, err := os.Stat(UnitPath)
		return err == nil
	case "darwin":
		_, err := os.Stat(PlistPath)
		return err == nil
	case "windows":
		c := exec.Command("schtasks", "/Query", "/TN", TaskName)
		hidewin.Hide(c)
		return c.Run() == nil
	}
	return false
}
