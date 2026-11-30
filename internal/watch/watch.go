// Package watch answers "which process just touched this decoy?" on each OS.
//
// Backends (all emit event.Bite):
//
//	linux   fanotify (root) -> inotify (no PID) -> poll
//	darwin  eslogger (root + Full Disk Access) -> poll
//	windows Security log 4663 + SACL audit (Administrator) -> poll
//
// Every backend is wrapped by the same dedupe: duplicate bites for the same
// (path, pid) within 200ms are coalesced, and events caused by Paddock's own
// PID are dropped. No backend ever reads decoy contents.
package watch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const dedupeWindow = 200 * time.Millisecond

// New returns the best backend for this OS. If the best backend cannot start
// (not root, tool missing...) it degrades by itself, ending at the poll
// backend. Use Degraded() on the result (if it implements it) to see why.
func New() event.Watcher { return newPlatform() }

// Degrader is implemented by watchers that can fall back to a weaker backend.
type Degrader interface {
	// Degraded returns "" when the best backend is running, else a human reason.
	Degraded() string
}

// deduper drops our own PID and coalesces repeats of the same (path,pid).
type deduper struct {
	mu   sync.Mutex
	seen map[dedupeKey]time.Time
	self int
}

type dedupeKey struct {
	path string
	pid  int
}

func newDeduper() *deduper {
	return &deduper{seen: map[dedupeKey]time.Time{}, self: os.Getpid()}
}

func (d *deduper) allow(b event.Bite) bool {
	if b.PID != 0 && b.PID == d.self {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := dedupeKey{b.Path, b.PID}
	if t, ok := d.seen[k]; ok && b.Time.Sub(t) < dedupeWindow {
		return false
	}
	if len(d.seen) > 1024 {
		for kk, t := range d.seen {
			if b.Time.Sub(t) > dedupeWindow {
				delete(d.seen, kk)
			}
		}
	}
	d.seen[k] = b.Time
	return true
}

// send filters through the deduper and delivers to out (or gives up on ctx end).
func (d *deduper) send(ctx context.Context, out chan<- event.Bite, b event.Bite) {
	if b.Time.IsZero() {
		b.Time = time.Now()
	}
	if !d.allow(b) {
		return
	}
	select {
	case out <- b:
	case <-ctx.Done():
	}
}

// pathSet maps whatever path form an OS reports back to the path the caller
// registered (symlinks resolved, case folded where the OS is case-insensitive).
type pathSet struct{ m map[string]string }

func newPathSet(paths []string) *pathSet {
	s := &pathSet{m: map[string]string{}}
	for _, p := range paths {
		s.m[norm(p)] = p
		if r, err := filepath.EvalSymlinks(p); err == nil {
			s.m[norm(r)] = p
		}
	}
	return s
}

func norm(p string) string {
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		p = strings.ToLower(p)
	}
	return p
}

// lookup returns the registered path for a reported one.
func (s *pathSet) lookup(p string) (string, bool) {
	o, ok := s.m[norm(p)]
	return o, ok
}
