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
	"sync/atomic"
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

	// LearningCap bounds how long learning mode may last, whatever config.json
	// says (the file is user-writable). Zero = no cap.
	LearningCap time.Time

	ign *Ignore

	paused atomic.Bool // the widget's Disarm: bites are dropped until Resume (in memory, so a restart re-arms)

	mu       sync.Mutex
	lastReal struct {
		id string
		t  time.Time
	}
	linked    map[string]string // session id -> catch id, so a session links once
	lastAlert struct {
		pid int
		t   time.Time
	}
	window struct {
		start time.Time
		n     int
		warn  bool
	}
}

// Storage ceiling: more catches than this per minute are dropped (and said so
// once), so a process that forks per read cannot grow the log without bound.
const maxCatchesPerMinute = 120

// alertCoalesce folds alerts from one reading process into a single alert.
const alertCoalesce = 5 * time.Second

func (p *Pipeline) admit(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Sub(p.window.start) >= time.Minute {
		p.window.start, p.window.n, p.window.warn = now, 0, false
	}
	p.window.n++
	if p.window.n > maxCatchesPerMinute {
		if !p.window.warn {
			p.window.warn = true
			p.logf("more than %d catches in a minute: dropping the rest of this minute", maxCatchesPerMinute)
		}
		return false
	}
	return true
}

func (p *Pipeline) shouldAlert(pid int, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastAlert.pid == pid && !p.lastAlert.t.IsZero() && now.Sub(p.lastAlert.t) < alertCoalesce {
		return false
	}
	p.lastAlert.pid, p.lastAlert.t = pid, now
	return true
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
	if p.paused.Load() {
		return event.Catch{}, false
	}
	if b.PID != 0 && p.OwnPID != 0 && b.PID == p.OwnPID {
		return event.Catch{}, false
	}
	// status, doctor and disarm read the decoys to check them; they announce it
	// in the self-read file. Backends that cannot name the reader (inotify,
	// poll) report PID 0, so any bite inside the announced window is theirs.
	if qp, active := quietPID(); active && (b.PID == 0 || b.PID == qp) {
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
	simActive := p.SimWindow != nil && p.SimWindow()
	simulated := isSimulated(chain, simActive)
	if !simulated && len(chain) == 0 && simActive {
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
		if p.ign.MatchProc(chain[0]) {
			p.logf("ignored a read of %s by %s (allow list)", d.Kind, chain[0].Name)
			return event.Catch{}, false
		}
	}
	if !p.admit(p.now()) {
		return event.Catch{}, false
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
		Learning: !simulated && p.now().Before(p.learningUntil(cfg)),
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
	// Learning mode quiets routine reads, never a high-severity read by a
	// known process chain (installer parentage, odd location): a thief in the
	// first day must not go unannounced.
	loud := !stored.Learning || stored.Simulated || (stored.Severity == event.SevHigh && len(stored.Chain) > 0)
	if p.Alert != nil && loud {
		apid := 0
		if len(stored.Chain) > 0 {
			apid = stored.Chain[0].PID
		}
		if p.shouldAlert(apid, p.now()) {
			p.Alert(stored, cfg)
		}
	}
	return stored, true
}

// SetPaused stops (true) or resumes (false) recording catches. Decoys stay
// planted; this is the widget's Disarm/Arm toggle. It is deliberately not
// persisted: restarting the guard always re-arms it.
func (p *Pipeline) SetPaused(v bool) { p.paused.Store(v) }

// Paused reports whether catches are currently being dropped.
func (p *Pipeline) Paused() bool { return p.paused.Load() }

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
	p.mu.Lock()
	if id, ok := p.linked[se.ID]; ok && se.ID != "" {
		se.CatchID = id // linked once, at the session's start
	}
	p.mu.Unlock()
	if se.CatchID == "" {
		p.mu.Lock()
		id, t := p.lastReal.id, p.lastReal.t
		p.mu.Unlock()
		if id != "" && se.Started.Sub(t) <= SessionLinkWindow && se.Started.After(t.Add(-time.Minute)) {
			se.CatchID = id
		}
	}
	if se.ID != "" {
		p.mu.Lock()
		if p.linked == nil || len(p.linked) > 2000 {
			p.linked = map[string]string{}
		}
		p.linked[se.ID] = se.CatchID
		p.mu.Unlock()
	}
	if err := p.Store.SaveSession(se); err != nil {
		p.logf("could not save session: %v", err)
	}
}

func (p *Pipeline) learningUntil(cfg config.Config) time.Time {
	t := cfg.LearningUntil
	if !p.LearningCap.IsZero() && t.After(p.LearningCap) {
		t = p.LearningCap
	}
	return t
}

// isSimulated extends sim.IsSimulated: the fake thief is a very short-lived
// process, so its own command line is often gone before it can be read. Its
// `sh -c "... __paddock-sim ..."` parent still carries the marker, but that
// looser match is only trusted while a `paddock test` window is open, so a
// thief cannot hide by merely mentioning the marker in its arguments.
func isSimulated(chain []event.Proc, testWindow bool) bool {
	if sim.IsSimulated(chain) {
		return testWindow
	}
	if !testWindow {
		return false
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
