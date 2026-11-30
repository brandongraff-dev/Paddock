package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/store"
	"github.com/brandongraff-dev/paddock/internal/watch"
)

// Check is one doctor finding.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

func runChecks() []Check {
	var cs []Check
	add := func(name, status, detail, fix string) { cs = append(cs, Check{name, status, detail, fix}) }

	add("system", "ok", runtime.GOOS+"/"+runtime.GOARCH+", paddock "+version, "")

	if isElevated() {
		add("rights", "ok", "running with admin/root rights: can name processes", "")
	} else {
		add("rights", "warn", "not elevated: Paddock can see reads but cannot name the process", "run `paddock arm` and accept the one-time prompt")
	}

	name, needs, hint := watch.Describe()
	if needs {
		add("watcher", "warn", name+": "+hint, "run `paddock arm` and accept the prompt")
	} else {
		add("watcher", "ok", name+": "+hint, "")
	}

	cfg, cerr := config.Load()
	if cerr != nil {
		add("config", "fail", cerr.Error(), "fix or delete "+config.Home()+"/config.json")
	} else {
		add("config", "ok", "loaded from "+config.Home(), "")
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(config.Home()); err == nil && st.Mode().Perm()&0o077 != 0 {
				add("config perms", "warn", fmt.Sprintf("%s is %o; it holds your dashboard token", config.Home(), st.Mode().Perm()), "chmod 700 "+config.Home())
			}
		}
		addrs := []string{cfg.ListenAddr}
		if cfg.FakeWorld {
			addrs = append(addrs, config.DefaultSSHAddr, config.DefaultHTTPAddr, config.DefaultDBAddr)
		}
		_, running := daemon.Running()
		for _, a := range addrs {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				if running {
					add("port "+a, "ok", "in use (presumably by the guard)", "")
				} else {
					add("port "+a, "warn", "already in use by something else", "stop that program, or change listen_addr in config.json")
				}
				continue
			}
			ln.Close()
			add("port "+a, "ok", "free", "")
		}
	}

	if m, err := planter.LoadManifest(); err != nil {
		add("decoys", "warn", "not armed", "run `paddock arm`")
	} else {
		done := daemon.QuietSelf()
		bad, _ := planter.Verify()
		done()
		if len(bad) > 0 {
			add("decoys", "fail", fmt.Sprintf("%d of %d decoys are missing or changed", len(bad), len(m.Decoys)), "disarm and arm again: `paddock disarm && paddock arm`")
		} else {
			add("decoys", "ok", fmt.Sprintf("%d decoys intact", len(m.Decoys)), "")
		}
	}

	if pid, ok := daemon.Running(); ok {
		add("guard", "ok", fmt.Sprintf("running (pid %d)", pid), "")
	} else {
		add("guard", "warn", "not running", "run `paddock arm`")
	}
	if st, err := store.Open(config.Home()); err == nil {
		if n, verr := st.Verify(); verr != nil {
			add("catch log", "fail", "hash chain broken: "+verr.Error(), "keep the file as evidence; `paddock export` still works for earlier entries")
		} else {
			add("catch log", "ok", fmt.Sprintf("%d entries, chain intact", n), "")
		}
	}
	return cs
}

func renderChecks(w io.Writer, cs []Check) (bad int) {
	icon := map[string]string{"ok": "[ ok ]", "warn": "[warn]", "fail": "[FAIL]"}
	for _, c := range cs {
		fmt.Fprintf(w, "%s %-14s %s\n", icon[c.Status], c.Name, c.Detail)
		if c.Fix != "" && c.Status != "ok" {
			fmt.Fprintf(w, "       fix: %s\n", c.Fix)
		}
		if c.Status == "fail" {
			bad++
		}
	}
	return bad
}

func cmdDoctor(e *env, args []string) int {
	fs := newFlags(e, "doctor")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	cs := runChecks()
	if *asJSON {
		printJSON(e.out, cs)
	} else {
		fmt.Fprintln(e.out, "Paddock doctor: a quick look at the horse.")
		if renderChecks(e.out, cs) == 0 {
			fmt.Fprintln(e.out, "\nNo failures.")
		}
	}
	for _, c := range cs {
		if c.Status == "fail" {
			return exitFail
		}
	}
	return exitOK
}

var _ = time.Second
