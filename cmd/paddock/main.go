// Command paddock plants fake credentials and catches whatever touches them.
package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/sim"
)

// Set by -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "0.2.1-dev"
	commit  = "none"
)

// Exit codes.
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// env carries the streams so commands are testable.
type env struct {
	out, err io.Writer
	color    bool
}

type command struct {
	name, args, help string
	hidden           bool
	run              func(e *env, args []string) int
}

var commands []command

func init() {
	commands = []command{
		{"arm", "[--no-fake-world] [--no-elevate] [--yes]", "plant decoys and start guarding", false, cmdArm},
		{"status", "[--json]", "what is armed, who is watching, what was caught", false, cmdStatus},
		{"test", "", "run a harmless fake thief and watch Paddock catch it", false, cmdTest},
		{"ui", "[--no-open] [--widget]", "open the full dashboard", false, cmdUI},
		{"widget", "[--corner br|bl|tr|tl] [--no-topmost]", "open the little desktop widget", false, cmdWidget},
		{"allow", "<process> | --list | --remove <process>", "stop alerting on a process you trust", false, cmdAllow},
		{"card", "[<catch-id>] [--out file.svg] [--no-redact]", "make a shareable CAUGHT card", false, cmdCard},
		{"export", "<catch-id> [--out file]", "evidence bundle for one catch (JSON)", false, cmdExport},
		{"replay", "<session-id> [--cast out.cast] [--fast]", "replay a recorded fake-world session", false, cmdReplay},
		{"demo", "[--fast]", "a 20-second tour in a throwaway sandbox", false, cmdDemo},
		{"doctor", "[--json]", "check that this machine can run Paddock well", false, cmdDoctor},
		{"disarm", "[--purge]", "remove every decoy and the service; leave no trace", false, cmdDisarm},
		{"daemon", "", "the background guard (usually started for you)", false, cmdDaemon},
		{"version", "[--json]", "print the version", false, cmdVersion},
		{"neigh", "", "", true, cmdNeigh},
		{"svc-install", "[--dry-run]", "", true, cmdSvcInstall},
		{"svc-uninstall", "[--dry-run]", "", true, cmdSvcUninstall},
		{"widget-host", "", "", true, cmdWidgetHost},
		{"setup-arm", "", "", true, cmdSetupArm},
	}
}

func main() {
	args := os.Args[1:]
	// The fake thief used by `paddock test`: a tiny, read-only entry point.
	if len(args) == 2 && args[0] == sim.Marker {
		os.Exit(sim.Thief(args[1]))
	}
	args = applyGlobals(args)
	if len(args) == 0 && launchedFromExplorer() {
		os.Exit(runApp())
	}
	os.Exit(run(&env{out: os.Stdout, err: os.Stderr, color: wantColor(os.Stdout)}, args))
}

// applyGlobals handles the hidden --paddock-home/--paddock-userhome flags
// (used when we re-launch ourselves elevated) and the sudo-home fix.
func applyGlobals(args []string) []string {
	for len(args) >= 2 && (args[0] == "--paddock-home" || args[0] == "--paddock-userhome") {
		if args[0] == "--paddock-home" {
			os.Setenv("PADDOCK_HOME", args[1])
		} else {
			os.Setenv("PADDOCK_USERHOME", args[1])
		}
		args = args[2:]
	}
	// `sudo paddock arm` must plant in the invoking user's home, not root's.
	if su := os.Getenv("SUDO_USER"); su != "" && os.Geteuid() == 0 && os.Getenv("PADDOCK_USERHOME") == "" {
		if u, err := user.Lookup(su); err == nil && u.HomeDir != "" {
			os.Setenv("PADDOCK_USERHOME", u.HomeDir)
			if os.Getenv("PADDOCK_HOME") == "" {
				os.Setenv("PADDOCK_HOME", filepath.Join(u.HomeDir, ".paddock"))
			}
		}
	}
	return args
}

// setHomes points Paddock at home (decoys) and home/.paddock (state) unless
// the caller already said where they are.
func setHomes(home string) {
	if os.Getenv("PADDOCK_USERHOME") == "" {
		os.Setenv("PADDOCK_USERHOME", home)
	}
	if os.Getenv("PADDOCK_HOME") == "" {
		os.Setenv("PADDOCK_HOME", filepath.Join(home, ".paddock"))
	}
}

func run(e *env, args []string) int {
	if len(args) == 0 {
		help(e)
		fmt.Fprintln(e.out, "\ntry: paddock arm")
		return exitOK
	}
	switch args[0] {
	case "help", "-h", "--help", "-help":
		help(e)
		return exitOK
	case "-v", "--version":
		return cmdVersion(e, nil)
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c.run(e, args[1:])
		}
	}
	fmt.Fprintf(e.err, "paddock: %q is not a command.\n", args[0])
	if s := suggest(args[0]); s != "" {
		fmt.Fprintf(e.err, "did you mean: paddock %s ?\n", s)
	}
	fmt.Fprintln(e.err, "run `paddock help` for the list.")
	return exitUsage
}

func suggest(s string) string {
	var names []string
	for _, c := range commands {
		if !c.hidden {
			names = append(names, c.name)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.HasPrefix(n, s) || strings.HasPrefix(s, n) {
			return n
		}
	}
	return ""
}

func help(e *env) {
	notify.Horse(e.out, "calm")
	fmt.Fprintf(e.out, "\nPaddock %s - plant bait, catch thieves.\n", version)
	fmt.Fprintln(e.out, "Fake credentials nobody should touch, and a guard that names whoever does.")
	fmt.Fprint(e.out, "\nUsage: paddock <command> [flags]\n\n")
	for _, c := range commands {
		if c.hidden {
			continue
		}
		fmt.Fprintf(e.out, "  %-8s %s\n", c.name, c.help)
		if c.args != "" {
			fmt.Fprintf(e.out, "  %-8s   %s\n", "", c.args)
		}
	}
	fmt.Fprintln(e.out, "\nExit codes: 0 ok, 1 failed, 2 bad usage.")
	fmt.Fprintln(e.out, "Everything stays on this machine. No telemetry. https://openpaddock.dev")
}
