// Package daemon is Paddock's long-running guard: it turns raw bites into
// attributed, stored, alerted catches.
package daemon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/attrib"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/sim"
)

// Attributor names the process chain behind a PID (attrib.Attributor).
type Attributor interface {
	Chain(pid int) []event.Proc
}

// CatchStore is the slice of store.Store the pipeline needs.
type CatchStore interface {
	Append(c event.Catch) (event.Catch, error)
	SaveSession(se event.Session) error
}

// SessionLinkWindow is how recent a real catch must be to own a fake-world session.
const SessionLinkWindow = 10 * time.Minute

// Pipeline is the testable heart of the daemon.
type Pipeline struct {
	Manifest event.Manifest
	Attr     Attributor
	Store    CatchStore
	Config   func() config.Config             // called per bite so edits hot-reload
	Alert    func(event.Catch, config.Config) // nil = no alerts
	OwnPID   int
	Now      func() time.Time
	Logf     func(format string, args ...any)
	// SimWindow reports whether a `paddock test` is in progress. It is only
	// used for bites that cannot be attributed (PID 0, poll backend).
	SimWindow func() bool
	// SelfExe is this binary's path (default os.Executable). Reads by other
	// paddock processes (status, doctor and disarm hash the decoys) are not
	// thefts, unless they carry the simulation marker.
	SelfExe string

	ign *Ignore

	mu       sync.Mutex
	lastReal struct {
		id string
		t  time.Time
	}
}

func (p *Pipeline) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Pipeline) logf(f string, a ...any) {
	if p.Logf != nil {
		p.Logf(f, a...)
	}
}

func (p *Pipeline) decoyFor(path string) (event.Decoy, bool) {
	want := filepath.Clean(path)
	fold := runtime.GOOS == "windows" || runtime.GOOS == "darwin"
	for _, d := range p.Manifest.Decoys {
		got := filepath.Clean(d.Path)
		if got == want || (fold && strings.EqualFold(got, want)) {
			return d, true
		}
	}
	return event.Decoy{}, false
}

// Handle processes one bite. It returns the stored catch and true, or false
// when the bite was dropped (own process, ignore list, unknown path).
func (p *Pipeline) Handle(b event.Bite) (event.Catch, bool) {
	if b.PID != 0 && p.OwnPID != 0 && b.PID == p.OwnPID {
		return event.Catch{}, false
	}
	if b.PID != 0 && b.PID == quietPID() {
		return event.Catch{}, false
	}
	d, ok := p.decoyFor(b.Path)
	if !ok {
		return event.Catch{}, false
	}
	cfg := config.Default()
	if p.Config != nil {
		cfg = p.Config()
	}
	if p.ign == nil {
		p.ign = NewIgnore(nil)
	}
	p.ign.Set(cfg.Ignore)

	var chain []event.Proc
	if p.Attr != nil && b.PID > 0 {
		chain = p.Attr.Chain(b.PID)
	}
	simulated := isSimulated(chain)
	if !simulated && len(chain) == 0 && p.SimWindow != nil && p.SimWindow() {
		simulated = true
	}
	if !simulated && len(chain) > 0 {
		if chain[0].PID == p.OwnPID && p.OwnPID != 0 {
			return event.Catch{}, false
		}
		if p.SelfExe == "" {
			p.SelfExe, _ = os.Executable()
		}
		if p.SelfExe != "" && chain[0].Exe == p.SelfExe {
			return event.Catch{}, false
		}
		if p.ign.Match(chain[0].Name) {
			return event.Catch{}, false
		}
	}

	sev, pkg := attrib.Classify(chain)
	t := b.Time
	if t.IsZero() {
		t = p.now()
	}
	c := event.Catch{
		Time: t, DecoyID: d.ID, DecoyPath: d.Path, DecoyKind: d.Kind,
		Severity: sev, Chain: chain, Summary: attrib.Summarize(d.Kind, chain),
		Package: pkg, Simulated: simulated,
		Learning: !simulated && p.now().Before(cfg.LearningUntil),
	}
	stored, err := p.Store.Append(c)
	if err != nil {
		p.logf("could not store catch: %v", err)
		return event.Catch{}, false
	}
	if !stored.Simulated {
		p.mu.Lock()
		p.lastReal.id, p.lastReal.t = stored.ID, stored.Time
		p.mu.Unlock()
	}
	p.logf("catch %s: %s", stored.ID, stored.Summary)
	if p.Alert != nil && (!stored.Learning || stored.Simulated) {
		p.Alert(stored, cfg)
	}
	return stored, true
}

// Run consumes bites until ctx ends or in closes.
func (p *Pipeline) Run(ctx context.Context, in <-chan event.Bite) {
	for {
		select {
		case <-ctx.Done():
			return
		case b, ok := <-in:
			if !ok {
				return
			}
			p.Handle(b)
		}
	}
}

// LinkSession attaches a fake-world session to the most recent real catch
// (within SessionLinkWindow) and stores it.
func (p *Pipeline) LinkSession(se event.Session) {
	if se.CatchID == "" {
		p.mu.Lock()
		id, t := p.lastReal.id, p.lastReal.t
		p.mu.Unlock()
		if id != "" && se.Started.Sub(t) <= SessionLinkWindow && se.Started.After(t.Add(-time.Minute)) {
			se.CatchID = id
		}
	}
	if err := p.Store.SaveSession(se); err != nil {
		p.logf("could not save session: %v", err)
	}
}

// isSimulated extends sim.IsSimulated: the fake thief is a very short-lived
// process, so its own command line is often gone before it can be read. Its
// `sh -c "... __paddock-sim ..."` parent still carries the marker.
func isSimulated(chain []event.Proc) bool {
	if sim.IsSimulated(chain) {
		return true
	}
	for _, p := range chain {
		for _, a := range p.Cmdline {
			if strings.Contains(a, sim.Marker) {
				return true
			}
		}
	}
	return false
}
