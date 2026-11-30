package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/brandongraff-dev/paddock/internal/attrib"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/sim"
	"github.com/brandongraff-dev/paddock/internal/store"
	"github.com/brandongraff-dev/paddock/internal/svc"
	"github.com/brandongraff-dev/paddock/internal/watch"
)

type statusReport struct {
	Armed          bool                `json:"armed"`
	Decoys         int                 `json:"decoys"`
	Tampered       []string            `json:"missing_or_changed,omitempty"`
	DaemonRunning  bool                `json:"daemon_running"`
	DaemonPID      int                 `json:"daemon_pid,omitempty"`
	ServiceInstall bool                `json:"service_installed"`
	Watcher        string              `json:"watcher,omitempty"`
	Degraded       string              `json:"degraded,omitempty"`
	LearningLeft   string              `json:"learning_left,omitempty"`
	Catches        int                 `json:"catches"`
	Real           int                 `json:"real_catches"`
	Simulated      int                 `json:"simulated_catches"`
	Learning       int                 `json:"learning_catches"`
	LastCatch      *time.Time          `json:"last_catch,omitempty"`
	ChainOK        bool                `json:"chain_ok"`
	ChainError     string              `json:"chain_error,omitempty"`
	Suggestions    []daemon.Suggestion `json:"allow_suggestions,omitempty"`
	Dashboard      string              `json:"dashboard"`
}

func gatherStatus() (statusReport, error) {
	var r statusReport
	cfg, err := config.Load()
	if err != nil {
		return r, err
	}
	if m, err := planter.LoadManifest(); err == nil {
		r.Armed, r.Decoys = true, len(m.Decoys)
		done := daemon.QuietSelf()
		r.Tampered, _ = planter.Verify()
		done()
	}
	r.DaemonPID, r.DaemonRunning = daemon.Running()
	r.ServiceInstall = svc.Installed()
	if i, err := daemon.ReadInfo(); err == nil && r.DaemonRunning {
		r.Watcher, r.Degraded = i.Watcher, i.Degraded
	}
	if left := time.Until(cfg.LearningUntil); left > 0 {
		r.LearningLeft = humanDur(left)
	}
	st, err := store.Open(config.Home())
	if err != nil {
		return r, err
	}
	stats, _ := st.Stats()
	r.Catches, r.Simulated, r.Learning = stats.Total, stats.Simulated, stats.Learning
	r.Real = stats.Total - stats.Simulated - stats.Learning
	// simulated learning-mode catches are counted under Simulated by the store only if not learning; keep real >= 0
	if r.Real < 0 {
		r.Real = 0
	}
	if !stats.LastCatch.IsZero() {
		t := stats.LastCatch
		r.LastCatch = &t
	}
	if _, verr := st.Verify(); verr != nil {
		r.ChainError = verr.Error()
	} else {
		r.ChainOK = true
	}
	all, _ := st.List(0)
	r.Suggestions = daemon.Suggestions(all, daemon.NewIgnore(cfg.Ignore))
	r.Dashboard = "http://" + cfg.ListenAddr + "/"
	return r, nil
}

func cmdStatus(e *env, args []string) int {
	fs := newFlags(e, "status")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	r, err := gatherStatus()
	if err != nil {
		fmt.Fprintf(e.err, "status: %v\n", err)
		return exitFail
	}
	if *asJSON {
		printJSON(e.out, r)
		return exitOK
	}
	w := e.out
	if !r.Armed {
		fmt.Fprintln(w, "Not armed. The stable door is open. Run: paddock arm")
		return exitOK
	}
	fmt.Fprintf(w, "Decoys:     %d planted", r.Decoys)
	if len(r.Tampered) > 0 {
		fmt.Fprintf(w, " (%d missing or changed! run `paddock doctor`)", len(r.Tampered))
	}
	fmt.Fprintln(w)
	switch {
	case !r.DaemonRunning:
		fmt.Fprintln(w, "Guard:      NOT running. Run `paddock arm` to start it.")
	case r.Degraded != "":
		fmt.Fprintf(w, "Guard:      running (pid %d), watcher %s, degraded: %s\n", r.DaemonPID, r.Watcher, r.Degraded)
		fmt.Fprintln(w, "            Hint: `paddock arm` again and accept the admin prompt to name processes.")
	default:
		fmt.Fprintf(w, "Guard:      running (pid %d), watcher %s\n", r.DaemonPID, r.Watcher)
	}
	fmt.Fprintf(w, "Service:    %s\n", map[bool]string{true: "installed (starts on its own)", false: "not installed"}[r.ServiceInstall])
	if r.LearningLeft != "" {
		fmt.Fprintf(w, "Learning:   %s left; routine reads are logged quietly; high-severity reads (package installs, odd locations) still alert\n", r.LearningLeft)
	} else {
		fmt.Fprintln(w, "Learning:   done; every read now raises an alert")
	}
	fmt.Fprintf(w, "Catches:    %d real, %d drills, %d learning", r.Real, r.Simulated, r.Learning)
	if r.LastCatch != nil {
		fmt.Fprintf(w, " (last %s ago)", humanDur(time.Since(*r.LastCatch)))
	}
	fmt.Fprintln(w)
	if r.ChainOK {
		fmt.Fprintln(w, "Log:        hash chain intact")
	} else {
		fmt.Fprintf(w, "Log:        TAMPERING DETECTED: %s\n", r.ChainError)
	}
	if len(r.Suggestions) > 0 {
		fmt.Fprintln(w, "Maybe allow (read decoys while learning):")
		for _, s := range r.Suggestions {
			fmt.Fprintf(w, "            paddock allow %s   (%d reads)\n", s.Name, s.Count)
		}
	}
	fmt.Fprintf(w, "Dashboard:  paddock ui  (%s)\n", r.Dashboard)
	return exitOK
}

// ---- test ----

func cmdTest(e *env, args []string) int {
	fs := newFlags(e, "test")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	_, ok := runTest(e, 5*time.Second)
	if !ok {
		return exitFail
	}
	return exitOK
}

// runTest releases the fake thief and shows the resulting catch.
func runTest(e *env, wait time.Duration) (event.Catch, bool) {
	m, err := planter.LoadManifest()
	if err != nil {
		fmt.Fprintln(e.err, "Nothing is armed yet, so there is nothing to steal. Run: paddock arm")
		return event.Catch{}, false
	}
	st, err := store.Open(config.Home())
	if err != nil {
		fmt.Fprintf(e.err, "cannot open the catch log: %v\n", err)
		return event.Catch{}, false
	}
	seen := map[string]bool{}
	if all, _ := st.List(0); all != nil {
		for _, c := range all {
			seen[c.ID] = true
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	daemon.MarkTest(30 * time.Second)
	defer daemon.ClearTest()

	var wname, degraded string
	if _, running := daemon.Running(); running {
		if i, err := daemon.ReadInfo(); err == nil {
			wname, degraded = i.Watcher, i.Degraded
		}
	} else {
		fmt.Fprintln(e.out, "(No background guard is running, so I will watch for the length of this test.)")
		w := watch.New()
		pl := &daemon.Pipeline{Manifest: m, Attr: attrib.New(ctx), Store: st, OwnPID: os.Getpid(),
			Config: func() config.Config { c, _ := config.Load(); return c }, SimWindow: daemon.TestActive}
		bites := make(chan event.Bite, 16)
		go w.Run(ctx, planterPaths(m), bites)
		go pl.Run(ctx, bites)
		time.Sleep(400 * time.Millisecond) // let the watcher attach
		wname = w.Name()
		if d, ok := w.(watch.Degrader); ok {
			degraded = d.Degraded()
		}
	}
	if err := sim.Run(ctx, m, e.out); err != nil {
		fmt.Fprintf(e.err, "the test thief tripped over its own feet: %v\n", err)
		return event.Catch{}, false
	}
	start := time.Now()
	deadline := start.Add(wait)
	for time.Now().Before(deadline) {
		if all, _ := st.List(20); all != nil {
			for _, c := range all {
				if !seen[c.ID] && (c.Simulated || time.Since(start) > wait/2) {
					fmt.Fprintln(e.out)
					notify.Terminal(e.out, c, e.color)
					if len(c.Chain) == 0 {
						fmt.Fprintf(e.out, "\nHonest note: the %s watcher saw the decoy being read but cannot name the process.\n", orStr(wname, "current"))
						if degraded != "" {
							fmt.Fprintf(e.out, "Why: %s\n", degraded)
						}
						fmt.Fprintln(e.out, "Run `paddock arm` and accept the admin prompt to get names.")
					}
					return c, true
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Fprintf(e.err, "\nThe thief read a decoy, but no catch appeared within %s.\n", wait)
	if wname != "" {
		fmt.Fprintf(e.err, "Watcher: %s", wname)
		if degraded != "" {
			fmt.Fprintf(e.err, " (%s)", degraded)
		}
		fmt.Fprintln(e.err)
	}
	fmt.Fprintln(e.err, "Some filesystems never update access times, which blinds the fallback watcher. Run `paddock doctor` for fixes.")
	return event.Catch{}, false
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func planterPaths(m event.Manifest) []string {
	var p []string
	for _, d := range m.Decoys {
		p = append(p, d.Path)
	}
	return p
}

var _ = filepath.Join
