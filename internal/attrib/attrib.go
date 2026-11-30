// Package attrib turns a PID into the full story: who read the decoy, who
// launched them, and how worried to be.
package attrib

import (
	"context"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const (
	keepFor  = 60 * time.Second // how long exited processes stay resolvable
	maxDepth = 32
)

type entry struct {
	proc event.Proc
	seen time.Time
}

// Attributor resolves PIDs to parent chains, backed by a rolling process
// table so fast-exiting thieves can still be named.
type Attributor struct {
	mu    sync.RWMutex
	table map[int]entry
}

// New starts the rolling process table; it stops when ctx ends.
func New(ctx context.Context) *Attributor {
	a := &Attributor{table: map[int]entry{}}
	a.refresh()
	go func() {
		t := time.NewTicker(snapshotInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.refresh()
			}
		}
	}()
	return a
}

func (a *Attributor) refresh() {
	now := time.Now()
	procs := osSnapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range procs {
		a.put(p, now)
	}
	for pid, e := range a.table {
		if now.Sub(e.seen) > keepFor {
			delete(a.table, pid)
		}
	}
}

// put stores p, keeping richer info when the same process is already known.
func (a *Attributor) put(p event.Proc, now time.Time) {
	if old, ok := a.table[p.PID]; ok && sameProc(old.proc, p) {
		if len(p.Cmdline) == 0 {
			p.Cmdline = old.proc.Cmdline
		}
		if p.Exe == "" {
			p.Exe = old.proc.Exe
		}
		if p.User == "" {
			p.User = old.proc.User
		}
	}
	a.table[p.PID] = entry{p, now}
}

// sameProc guards against PID reuse.
func sameProc(a, b event.Proc) bool {
	if a.Start.IsZero() || b.Start.IsZero() {
		return a.PPID == b.PPID
	}
	d := a.Start.Sub(b.Start)
	return d > -2*time.Second && d < 2*time.Second
}

// tableFresh, when non-zero, makes lookups trust a rolling-table entry seen
// that recently instead of asking the OS again (Windows: asking is slow).
var tableFresh time.Duration

func (a *Attributor) lookup(pid int) (event.Proc, bool) {
	if tableFresh > 0 {
		a.mu.RLock()
		e, ok := a.table[pid]
		a.mu.RUnlock()
		if ok && time.Since(e.seen) < tableFresh {
			return e.proc, true
		}
	}
	if p, ok := osLookup(pid); ok {
		a.mu.Lock()
		a.put(p, time.Now())
		a.mu.Unlock()
		return p, true
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	e, ok := a.table[pid]
	return e.proc, ok
}

// Chain returns the reader (index 0) followed by each parent up to the root.
// An unknown pid (<= 0) yields an empty chain.
func (a *Attributor) Chain(pid int) []event.Proc {
	var chain []event.Proc
	seen := map[int]bool{}
	for pid > 0 && len(chain) < maxDepth && !seen[pid] {
		seen[pid] = true
		p, ok := a.lookup(pid)
		if !ok {
			break
		}
		// A parent that started after its child is a recycled PID, not a parent.
		if n := len(chain); n > 0 && !p.Start.IsZero() && !chain[n-1].Start.IsZero() &&
			p.Start.After(chain[n-1].Start.Add(2*time.Second)) {
			break
		}
		chain = append(chain, trimProc(p))
		pid = p.PPID
	}
	return chain
}

// Command lines can be enormous (a shell running a whole script). Everything
// downstream stores and prints them, so keep the head, which is what matters.
const (
	maxArgs     = 64
	maxCmdBytes = 512
)

func trimProc(p event.Proc) event.Proc {
	if len(p.Cmdline) == 0 {
		return p
	}
	args := p.Cmdline
	if len(args) > maxArgs {
		args = args[:maxArgs]
	}
	out := make([]string, 0, len(args))
	left := maxCmdBytes
	for _, a := range args {
		if left <= 0 {
			break
		}
		if len(a) > left {
			a = a[:left]
			for len(a) > 0 && !utf8.ValidString(a) {
				a = a[:len(a)-1]
			}
		}
		out = append(out, a)
		left -= len(a) + 1
	}
	p.Cmdline = out
	return p
}
