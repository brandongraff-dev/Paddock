package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/svc"
)

const whyElevate = `Paddock needs administrator rights ONCE, for one reason: to name the
process that touches a decoy. The operating system only tells a watcher which
program opened a file if the watcher is privileged. Without it Paddock still
notices reads, but can only say "something read it".`

// elevateArgs is the full argument list for re-running ourselves elevated,
// carrying the invoking user's directories (root's HOME would be wrong).
func elevateArgs(sub ...string) []string {
	a := []string{"--paddock-home", config.Home(), "--paddock-userhome", config.UserHome()}
	return append(a, sub...)
}

// elevateCommand builds the command that runs exe with args as an
// administrator on macOS and Linux. (Windows needs no helper program: see
// runElevatedWindows.)
func elevateCommand(goos, exe string, args []string, tty bool, have func(string) bool) (string, []string) {
	switch goos {
	case "darwin":
		if !tty && have("osascript") {
			parts := []string{shQuote(exe)}
			for _, a := range args {
				parts = append(parts, shQuote(a))
			}
			cmd := strings.Join(parts, " ")
			cmd = strings.ReplaceAll(strings.ReplaceAll(cmd, `\`, `\\`), `"`, `\"`)
			return "osascript", []string{"-e", `do shell script "` + cmd + `" with administrator privileges`}
		}
	default:
		if !tty && have("pkexec") && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
			return "pkexec", append([]string{exe}, args...)
		}
	}
	return "sudo", append([]string{exe}, args...)
}

// winEscapeArg quotes one argument so CommandLineToArgvW (and Go's runtime)
// reads it back unchanged.
func winEscapeArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n\v\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	bs := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			bs++
			continue
		case '"':
			b.WriteString(strings.Repeat(`\`, bs*2+1))
			b.WriteByte('"')
		default:
			b.WriteString(strings.Repeat(`\`, bs))
			b.WriteByte(c)
		}
		bs = 0
	}
	b.WriteString(strings.Repeat(`\`, bs*2))
	b.WriteByte('"')
	return b.String()
}

// winCommandLine joins args into one command line that CommandLineToArgvW
// (and Go's runtime) reads back unchanged.
func winCommandLine(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = winEscapeArg(a)
	}
	return strings.Join(q, " ")
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func have(name string) bool { _, err := exec.LookPath(name); return err == nil }

// runElevated re-runs paddock with sub as an administrator and waits.
func runElevated(e *env, sub ...string) error {
	return runElevatedFrom(isTerminal(os.Stdin), sub...)
}

// errNoPrompt means there is no way to ask for rights from where we are (no
// terminal and no graphical prompt helper).
var errNoPrompt = errors.New("no way to ask for administrator rights here: open a terminal and run `paddock arm`")

// runElevatedFrom is runElevated with the terminal question answered by the
// caller: the widget passes tty=false so the graphical prompt is used even
// when `paddock widget` was started from a terminal.
func runElevatedFrom(tty bool, sub ...string) error {
	if runtime.GOOS == "windows" {
		return runElevatedWindows(guiExe(), elevateArgs(sub...))
	}
	name, argv := elevateCommand(runtime.GOOS, self(), elevateArgs(sub...), tty, have)
	if !have(name) {
		return fmt.Errorf("%s not found, so Paddock cannot ask for rights", name)
	}
	if name == "sudo" && !isTerminal(os.Stdin) {
		return errNoPrompt
	}
	c := exec.Command(name, argv...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func svcSpec(dry bool, e *env) svc.Spec {
	s := svc.Spec{Exe: guiExe(), DryRun: dry, Out: e.out}
	if os.Getenv("PADDOCK_HOME") != "" {
		s.Home = config.Home()
	}
	if os.Getenv("PADDOCK_USERHOME") != "" {
		s.UserHome = config.UserHome()
	}
	if runtime.GOOS != "windows" {
		// the daemon runs as root and must use the user's directories
		s.Home, s.UserHome = config.Home(), config.UserHome()
	}
	return s
}

// startDetached launches `paddock daemon` in the background as the current user.
func startDetached() error {
	c := exec.Command(self(), "daemon")
	detach(c)
	if err := c.Start(); err != nil {
		return err
	}
	_ = c.Process.Release()
	return nil
}

func waitDaemon(max time.Duration) bool {
	end := time.Now().Add(max)
	for time.Now().Before(end) {
		if _, ok := daemon.Running(); ok {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// startGuard gets the daemon running, elevating when allowed. It returns a
// human sentence describing how it ended up running.
func startGuard(e *env, noElevate, yes bool) (string, error) {
	if pid, ok := daemon.Running(); ok {
		// A limited guard (started without rights, so not the service) is
		// upgraded in place when rights are on offer; anything else stays.
		i, _ := daemon.ReadInfo()
		if i.Degraded == "" || noElevate || svc.Installed() {
			return fmt.Sprintf("already guarding (pid %d)", pid), nil
		}
		if isElevated() {
			replaceLimitedGuard()
		} else {
			fmt.Fprintln(e.out, "\n"+whyElevate)
			if !yes && !confirm(e, "The guard is running without those rights. Upgrade it now?", false) {
				return fmt.Sprintf("already guarding in limited mode (pid %d)", pid), nil
			}
			if err := runElevated(e, "svc-install", "--replace"); err != nil || !waitDaemon(10*time.Second) {
				return fmt.Sprintf("still guarding in limited mode (pid %d): the upgrade did not succeed", pid), nil
			}
			return "running with full rights", nil
		}
	}
	degraded := func(why string) (string, error) {
		fmt.Fprintf(e.out, "\nHeads up: %s\nPaddock will run WITHOUT administrator rights. It will still notice that a decoy was read,\nbut it may not be able to say which process did it. Run `paddock arm` again later to upgrade.\n", why)
		if err := startDetached(); err != nil {
			return "", err
		}
		if !waitDaemon(8 * time.Second) {
			return "", fmt.Errorf("the guard did not start; see %s", daemon.LogFile())
		}
		return "running in degraded mode (no admin rights)", nil
	}
	if isElevated() {
		err := svc.Install(svcSpec(false, e))
		if err == svc.ErrNoManager {
			if err := startDetached(); err != nil {
				return "", err
			}
		} else if err != nil {
			return "", err
		}
		if !waitDaemon(10 * time.Second) {
			return "", fmt.Errorf("the guard did not start; see %s", daemon.LogFile())
		}
		return "running with full rights", nil
	}
	if noElevate {
		return degraded("you chose --no-elevate.")
	}
	fmt.Fprintln(e.out, "\n"+whyElevate)
	if !yes && !confirm(e, "Ask for those rights now?", false) {
		return degraded("no rights were granted.")
	}
	if err := runElevated(e, "svc-install"); err != nil {
		return degraded("the permission prompt did not succeed (" + err.Error() + ").")
	}
	if !waitDaemon(10 * time.Second) {
		return degraded("the elevated service did not come up.")
	}
	return "running with full rights", nil
}
