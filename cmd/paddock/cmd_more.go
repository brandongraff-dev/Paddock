package main

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/brandongraff-dev/paddock/internal/card"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/fakeworld"
	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/store"
)

func cmdVersion(e *env, args []string) int {
	fs := newFlags(e, "version")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	if *asJSON {
		printJSON(e.out, map[string]string{"version": version, "commit": commit})
		return exitOK
	}
	fmt.Fprintf(e.out, "paddock %s (%s)\n", version, commit)
	return exitOK
}

var jokes = []string{
	"Why did the credential stay in the stable? It had too much hay-fever to leak.",
	"I'd tell you a joke about the stable door, but you've already bolted.",
	"Paddock never gets lost. It always finds the way back to its roots, and its parent process.",
	"A thief walked into a paddock. He was a little horse. Neigh, hoarse.",
	"What do you call a horse that watches your .env? A stable-isher of trust.",
}

func cmdNeigh(e *env, args []string) int {
	notify.Horse(e.out, "neigh")
	fmt.Fprintln(e.out, "\n"+jokes[rand.Intn(len(jokes))])
	return exitOK
}

func cmdDaemon(e *env, args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := daemon.Options{Version: version}
	if isTerminal(os.Stderr) {
		o.Stderr = os.Stderr
	}
	if err := daemon.Run(ctx, o); err != nil {
		fmt.Fprintf(e.err, "paddock daemon: %v\n", err)
		return exitFail
	}
	return exitOK
}

func cmdAllow(e *env, args []string) int {
	fs := newFlags(e, "allow")
	list := fs.Bool("list", false, "show the allow list")
	remove := fs.Bool("remove", false, "remove the named process from the allow list")
	asJSON := fs.Bool("json", false, "machine-readable --list")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(e.err, "config: %v\n", err)
		return exitFail
	}
	if *list {
		if *asJSON {
			printJSON(e.out, map[string]any{"allowed": cfg.Ignore, "builtin": daemon.Builtin})
			return exitOK
		}
		fmt.Fprintln(e.out, "Allowed by you:")
		for _, n := range cfg.Ignore {
			fmt.Fprintln(e.out, "  "+n)
		}
		if len(cfg.Ignore) == 0 {
			fmt.Fprintln(e.out, "  (nothing yet)")
		}
		fmt.Fprintf(e.out, "Always ignored (indexers, antivirus, backup agents): %d names, e.g. %s\n", len(daemon.Builtin), strings.Join(daemon.Builtin[:4], ", "))
		return exitOK
	}
	if len(pos) != 1 {
		fmt.Fprintln(e.err, "usage: paddock allow <process> | --list | --remove <process>")
		return exitUsage
	}
	name := strings.TrimSpace(pos[0])
	var out []string
	found := false
	for _, n := range cfg.Ignore {
		if strings.EqualFold(n, name) {
			found = true
			continue
		}
		out = append(out, n)
	}
	if *remove {
		if !found {
			fmt.Fprintf(e.err, "%s was not on the allow list.\n", name)
			return exitFail
		}
	} else {
		if found {
			fmt.Fprintf(e.out, "%s is already allowed.\n", name)
			return exitOK
		}
		out = append(out, name)
		sort.Strings(out)
	}
	cfg.Ignore = out
	if err := cfg.Save(); err != nil {
		fmt.Fprintf(e.err, "could not save: %v\n", err)
		return exitFail
	}
	if *remove {
		fmt.Fprintf(e.out, "%s will raise alerts again.\n", name)
	} else {
		fmt.Fprintf(e.out, "OK, reads by %q will no longer alert (the running guard picks this up on its own).\n", name)
	}
	return exitOK
}

func openStore(e *env) (*store.Store, bool) {
	st, err := store.Open(config.Home())
	if err != nil {
		fmt.Fprintf(e.err, "cannot open the catch log: %v\n", err)
		return nil, false
	}
	return st, true
}

func pickCatch(e *env, st *store.Store, pos []string) (event.Catch, bool) {
	if len(pos) > 0 {
		c, ok, err := st.Get(pos[0])
		if err != nil || !ok {
			fmt.Fprintf(e.err, "no catch with id %q. List them with: paddock ui\n", pos[0])
			return c, false
		}
		return c, true
	}
	all, _ := st.List(1)
	if len(all) == 0 {
		fmt.Fprintln(e.err, "Nothing caught yet. Try: paddock test")
		return event.Catch{}, false
	}
	return all[0], true
}

func cmdCard(e *env, args []string) int {
	fs := newFlags(e, "card")
	out := fs.String("out", "", "write the SVG here (default ./paddock-<id>.svg)")
	noRedact := fs.Bool("no-redact", false, "keep username, home path and hostname (default: redacted)")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	st, ok := openStore(e)
	if !ok {
		return exitFail
	}
	c, ok := pickCatch(e, st, pos)
	if !ok {
		return exitFail
	}
	cfg, _ := config.Load()
	o := card.Options{Redact: cfg.Redact && !*noRedact, Home: config.UserHome()}
	if u, err := user.Current(); err == nil {
		o.Username = u.Username
	}
	o.Hostname, _ = os.Hostname()
	if *out == "" {
		*out = "paddock-" + c.ID + ".svg"
	}
	if err := os.WriteFile(*out, []byte(card.SVG(c, o)), 0o644); err != nil {
		fmt.Fprintf(e.err, "could not write card: %v\n", err)
		return exitFail
	}
	fmt.Fprintf(e.out, "Card saved: %s", *out)
	if o.Redact {
		fmt.Fprint(e.out, " (username, home path and hostname are redacted)")
	}
	fmt.Fprintln(e.out, "\nTip: confirm a package really is guilty before you name it publicly.")
	return exitOK
}

func cmdExport(e *env, args []string) int {
	fs := newFlags(e, "export")
	out := fs.String("out", "", "write here instead of stdout")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(e.err, "usage: paddock export <catch-id> [--out file]")
		return exitUsage
	}
	st, ok := openStore(e)
	if !ok {
		return exitFail
	}
	w := e.out
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			fmt.Fprintf(e.err, "%v\n", err)
			return exitFail
		}
		defer f.Close()
		w = f
	}
	if err := st.Export(pos[0], w); err != nil {
		fmt.Fprintf(e.err, "export failed: %v\n", err)
		return exitFail
	}
	if *out != "" {
		fmt.Fprintf(e.out, "Evidence bundle saved: %s\n", *out)
	}
	return exitOK
}

// safeText strips terminal control characters from thief-controlled text.
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return r
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func cmdReplay(e *env, args []string) int {
	fs := newFlags(e, "replay")
	cast := fs.String("cast", "", "export an asciinema .cast file instead of playing")
	fast := fs.Bool("fast", false, "no waiting between frames")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(e.err, "usage: paddock replay <session-id> [--cast out.cast]")
		return exitUsage
	}
	st, ok := openStore(e)
	if !ok {
		return exitFail
	}
	se, found, _ := st.GetSession(pos[0])
	if !found {
		fmt.Fprintf(e.err, "no session %q. Sessions appear after a thief pokes the fake world.\n", pos[0])
		return exitFail
	}
	if *cast != "" {
		f, err := os.Create(*cast)
		if err != nil {
			fmt.Fprintf(e.err, "%v\n", err)
			return exitFail
		}
		defer f.Close()
		if err := fakeworld.ExportCast(se, f); err != nil {
			fmt.Fprintf(e.err, "%v\n", err)
			return exitFail
		}
		fmt.Fprintf(e.out, "Saved %s (play it with: asciinema play %s)\n", *cast, *cast)
		return exitOK
	}
	fmt.Fprintf(e.out, "-- replaying %s session from %s (%d frames) --\n", se.Service, se.Remote, len(se.Frames))
	var last float64
	for _, f := range se.Frames {
		if !*fast {
			d := time.Duration((f.T - last) * float64(time.Second))
			if d > 1500*time.Millisecond {
				d = 1500 * time.Millisecond
			}
			if d > 0 {
				time.Sleep(d)
			}
		}
		last = f.T
		fmt.Fprint(e.out, safeText(f.Data))
	}
	fmt.Fprintln(e.out, "\n-- end of session --")
	return exitOK
}

func cmdUI(e *env, args []string) int {
	fs := newFlags(e, "ui")
	noOpen := fs.Bool("no-open", false, "just print the URL")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(e.err, "config: %v\n", err)
		return exitFail
	}
	url := dashURL(cfg)
	_, running := daemon.Running()
	if running {
		fmt.Fprintf(e.out, "Dashboard: %s\n", url)
		if !*noOpen {
			_ = openBrowser(url)
		}
		return exitOK
	}
	st, ok := openStore(e)
	if !ok {
		return exitFail
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		errc <- daemon.ServeDashboard(ctx, daemon.DashOptions{Addr: cfg.ListenAddr, Token: cfg.Token, Store: st,
			Config: func() config.Config { c, _ := config.Load(); return c }}, ready)
	}()
	select {
	case <-ready:
	case err := <-errc:
		fmt.Fprintf(e.err, "could not serve the dashboard on %s: %v\n(Is another Paddock already using that port? Change listen_addr in %s.)\n", cfg.ListenAddr, err, filepath.Join(config.Home(), "config.json"))
		return exitFail
	}
	fmt.Fprintf(e.out, "No background guard is running, so I am serving the dashboard myself.\nDashboard: %s\nPress Ctrl-C to close it.\n", url)
	if !*noOpen {
		_ = openBrowser(url)
	}
	<-ctx.Done()
	return exitOK
}

func dashURL(cfg config.Config) string {
	return "http://" + cfg.ListenAddr + "/?token=" + cfg.Token
}
