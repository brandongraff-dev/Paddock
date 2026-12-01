package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/svc"
	"github.com/brandongraff-dev/paddock/internal/watch"
	"github.com/brandongraff-dev/paddock/internal/widget"
)

func cmdArm(e *env, args []string) int {
	fs := newFlags(e, "arm")
	noFake := fs.Bool("no-fake-world", false, "do not run the fake localhost world")
	noElev := fs.Bool("no-elevate", false, "never ask for admin rights (degraded: cannot name processes)")
	yes := fs.Bool("yes", false, "do not ask before requesting admin rights")
	fs.BoolVar(yes, "y", false, "alias for --yes")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	m, err := armCore(e, !*noFake)
	if err != nil {
		fmt.Fprintf(e.err, "arm failed: %v\n", err)
		return exitFail
	}
	how, err := startGuard(e, *noElev, *yes)
	if err != nil {
		fmt.Fprintf(e.err, "\nThe decoys are planted but the guard could not start: %v\nFix it, then run `paddock arm` again (it is safe to repeat).\n", err)
		return exitFail
	}
	fmt.Fprintf(e.out, "\nThe gate is shut. %d decoys planted, guard %s.\n", len(m.Decoys), how)
	fmt.Fprintln(e.out, "Next: `paddock test` to watch it catch a (harmless) thief, `paddock ui` for the dashboard.")
	return exitOK
}

// armCore plants decoys (as the current user) and saves the config.
func armCore(e *env, fakeWorld bool) (event.Manifest, error) {
	cfg, err := config.Load()
	if err != nil {
		return event.Manifest{}, err
	}
	if _, err := planter.LoadManifest(); err != nil {
		cfg.FakeWorld = fakeWorld // first arm decides; later arms keep the planted breadcrumbs
	}
	if err := cfg.Save(); err != nil {
		return event.Manifest{}, err
	}
	m, err := planter.Arm(planter.Options{UserHome: config.UserHome(), Breadcrumbs: cfg.FakeWorld})
	if err != nil {
		return m, err
	}
	fmt.Fprintln(e.out, "Decoys in the paddock (only new files; nothing of yours was touched):")
	for _, d := range m.Decoys {
		fmt.Fprintf(e.out, "  %-9s %s\n", d.Kind, shorten(d.Path))
	}
	if cfg.FakeWorld {
		fmt.Fprintln(e.out, "Fake world: on (a make-believe server on localhost for thieves to rob).")
	}
	if !cfg.LearningUntil.IsZero() && cfg.LearningUntil.After(timeNow()) {
		fmt.Fprintf(e.out, "Learning mode: %s of quiet logging first, so normal tools do not cry wolf. Routine reads are logged without alerts; a high-severity read (a package install, an odd location) still alerts.\n", humanDur(cfg.LearningUntil.Sub(timeNow())))
	}
	return m, nil
}

func shorten(p string) string {
	h := config.UserHome()
	if rel, err := filepath.Rel(h, p); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return filepath.Join("~", rel)
	}
	return p
}

func cmdSvcInstall(e *env, args []string) int {
	fs := newFlags(e, "svc-install")
	dry := fs.Bool("dry-run", false, "print what would happen")
	replace := fs.Bool("replace", false, "first stop a guard that runs without the service (a limited one)")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	if *replace && !*dry {
		replaceLimitedGuard()
	}
	err := svc.Install(svcSpec(*dry, e))
	if err == svc.ErrNoManager {
		fmt.Fprintln(e.out, "No service manager here; starting the guard directly.")
		err = startDetached()
	}
	if err != nil {
		fmt.Fprintf(e.err, "service install failed: %v\n", err)
		return exitFail
	}
	return exitOK
}

func cmdSvcUninstall(e *env, args []string) int {
	fs := newFlags(e, "svc-uninstall")
	dry := fs.Bool("dry-run", false, "print what would happen")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	if err := svc.Uninstall(svcSpec(*dry, e)); err != nil {
		fmt.Fprintf(e.err, "service removal failed: %v\n", err)
		return exitFail
	}
	if !*dry {
		_ = daemon.Stop()
	}
	return exitOK
}

func cmdDisarm(e *env, args []string) int {
	fs := newFlags(e, "disarm")
	purge := fs.Bool("purge", false, "also delete Paddock's own config, log and catches")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	var report []string
	fail := false
	widget.Quit() // a widget window left open would keep showing a paddock that is gone

	// 1. stop the guard (service first; it needs rights if it was installed as root)
	if svc.Installed() || func() bool { _, ok := daemon.Running(); return ok }() {
		if err := daemon.Stop(); err != nil || svc.Installed() {
			if isElevated() {
				_ = svc.Uninstall(svcSpec(false, e))
				_ = daemon.Stop()
			} else {
				fmt.Fprintln(e.out, "The guard runs with admin rights, so removing it needs them once more.")
				if err := runElevated(e, "svc-uninstall"); err != nil {
					fmt.Fprintf(e.err, "could not stop the service: %v\nRun `sudo paddock svc-uninstall` (or as Administrator) and try again.\n", err)
					fail = true
				}
			}
		}
		if _, ok := daemon.Running(); !ok && !svc.Installed() {
			report = append(report, "stopped the guard and removed the service registration")
		}
	}

	// 2. decoys
	m, merr := planter.LoadManifest()
	if merr == nil {
		if err := watch.Cleanup(planter.Paths(m)); err != nil {
			fmt.Fprintf(e.err, "note: could not clear audit entries (%v); harmless\n", err)
		}
		removed, kept, err := planter.DisarmDetail()
		for _, p := range removed {
			report = append(report, "removed "+shorten(p))
		}
		for _, p := range kept {
			report = append(report, "left "+shorten(p)+" in place: it changed since Paddock planted it (it may now hold your real data)")
		}
		if err != nil {
			fmt.Fprintf(e.err, "disarm problem: %v\nNothing is lost: the manifest is kept, so re-running `paddock disarm` retries.\n", err)
			fail = true
		}
	} else {
		report = append(report, "no decoys were planted")
	}

	// 3. optional purge of our own state
	if *purge && !fail {
		// the widget's own leftovers: where it sat, its log, and the two browser data folders
		for _, d := range []string{"widget-webview", "widget-profile"} {
			if dir := filepath.Join(config.Home(), d); fileExists(dir) && os.RemoveAll(dir) == nil {
				report = append(report, "deleted "+d)
			}
		}
		for _, n := range []string{"config.json", "catches.jsonl", "daemon.log", "daemon.pid", "daemon.json", "test-window", "self-read", "fakeworld_host_key", "widget.json", "widget.log", "widget-native-failed"} {
			if os.Remove(filepath.Join(config.Home(), n)) == nil {
				report = append(report, "deleted "+n)
			}
		}
		if es, _ := os.ReadDir(filepath.Join(config.Home(), "sessions")); es != nil {
			for _, f := range es {
				_ = os.Remove(filepath.Join(config.Home(), "sessions", f.Name()))
			}
		}
		_ = os.Remove(filepath.Join(config.Home(), "sessions"))
		_ = os.Remove(config.Home()) // only succeeds if empty
	}

	fmt.Fprintln(e.out, "Clean exit report:")
	for _, r := range report {
		fmt.Fprintln(e.out, "  -", r)
	}
	if !*purge {
		fmt.Fprintf(e.out, "Kept your catches and settings in %s (use --purge to delete them too).\n", shorten(config.Home()))
	}
	if fail {
		return exitFail
	}
	fmt.Fprintln(e.out, "The horse is back in the stable. Neigh.")
	return exitOK
}
