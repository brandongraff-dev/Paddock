package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/brandongraff-dev/paddock/internal/attrib"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/store"
)

// cmdDemo is a ~20 second scripted tour for recording a GIF. It works in a
// throwaway sandbox and never touches the real home, the real decoys or the
// real catch log. The "thief" is scripted, so it needs no admin rights.
func cmdDemo(e *env, args []string) int {
	fs := newFlags(e, "demo")
	fast := fs.Bool("fast", false, "skip the pauses")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	pause := func(d time.Duration) {
		if !*fast {
			time.Sleep(d)
		}
	}
	dir, err := os.MkdirTemp("", "paddock-demo-*")
	if err != nil {
		fmt.Fprintf(e.err, "no sandbox: %v\n", err)
		return exitFail
	}
	defer os.RemoveAll(dir)
	oldH, oldU := os.Getenv("PADDOCK_HOME"), os.Getenv("PADDOCK_USERHOME")
	defer func() { os.Setenv("PADDOCK_HOME", oldH); os.Setenv("PADDOCK_USERHOME", oldU) }()
	os.Setenv("PADDOCK_HOME", filepath.Join(dir, "paddock"))
	os.Setenv("PADDOCK_USERHOME", filepath.Join(dir, "home"))
	_ = os.MkdirAll(config.UserHome(), 0o700)

	type_ := func(s string) {
		fmt.Fprint(e.out, "$ ")
		for _, r := range s {
			fmt.Fprint(e.out, string(r))
			if !*fast {
				time.Sleep(35 * time.Millisecond)
			}
		}
		fmt.Fprintln(e.out)
	}
	notify.Horse(e.out, "calm")
	fmt.Fprint(e.out, "\n(demo: a throwaway sandbox. Nothing real is touched, and the thief below is a script, not a real package.)\n\n")
	pause(1500 * time.Millisecond)

	type_("paddock arm")
	m, err := planter.Arm(planter.Options{UserHome: config.UserHome(), Breadcrumbs: true})
	if err != nil {
		fmt.Fprintf(e.err, "demo arm failed: %v\n", err)
		return exitFail
	}
	for _, d := range m.Decoys {
		if d.Kind == event.KindSSH || d.Kind == event.KindAWS || d.Kind == event.KindEnv {
			fmt.Fprintf(e.out, "  planted %-5s %s\n", d.Kind, shorten(d.Path))
			pause(250 * time.Millisecond)
		}
	}
	fmt.Fprintf(e.out, "The gate is shut. %d decoys planted.\n\n", len(m.Decoys))
	pause(2 * time.Second)

	type_("npm install left-padd")
	fmt.Fprintln(e.out, "added 1 package in 0.4s")
	pause(1500 * time.Millisecond)
	fmt.Fprintln(e.out, "  ...meanwhile, inside that package's postinstall script...")
	pause(1500 * time.Millisecond)

	var decoy event.Decoy
	for _, d := range m.Decoys {
		if d.Kind == event.KindSSH {
			decoy = d
		}
	}
	_, _ = os.ReadFile(decoy.Path) // the "theft", inside the sandbox
	now := time.Now()
	chain := []event.Proc{
		{PID: 4242, PPID: 4200, Name: "node", Cmdline: []string{"node", "postinstall.js"}, User: "you", Start: now},
		{PID: 4200, PPID: 4100, Name: "npm", Cmdline: []string{"npm", "install", "left-padd"}, User: "you", Start: now},
		{PID: 4100, PPID: 1, Name: "zsh", Cmdline: []string{"-zsh"}, User: "you", Start: now},
	}
	sev, pkg := attrib.Classify(chain)
	c := event.Catch{Time: now, DecoyID: decoy.ID, DecoyPath: decoy.Path, DecoyKind: decoy.Kind, Severity: sev, Chain: chain,
		Summary: attrib.Summarize(decoy.Kind, chain), Package: pkg, Simulated: true}
	if st, err := store.Open(config.Home()); err == nil {
		if sc, err := st.Append(c); err == nil {
			c = sc
		}
	}
	notify.Terminal(e.out, c, e.color)
	pause(3 * time.Second)
	fmt.Fprintln(e.out, "\nThat is the whole idea: bait nobody should touch, and a name for whoever does.")
	fmt.Fprintln(e.out, "Try it for real: paddock arm   then   paddock test")
	pause(1 * time.Second)
	return exitOK
}
