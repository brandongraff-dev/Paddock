package watch

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// macOS backend: the built-in `eslogger open` (macOS 13+) streams Endpoint
// Security open events as JSON lines, with the opening process. It needs root
// and Full Disk Access for the terminal/app running it. If eslogger is
// missing or keeps dying immediately (denied), we fall back to polling.

type darwinWatcher struct {
	mu       sync.Mutex
	name     string
	degraded string
}

func newPlatform() event.Watcher { return &darwinWatcher{name: "eslogger"} }

func (w *darwinWatcher) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

// Degraded returns why polling is in use ("" if eslogger works).
func (w *darwinWatcher) Degraded() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.degraded
}

// Describe reports what the backend can do for `paddock doctor`.
func Describe() (string, bool, string) {
	if _, err := exec.LookPath("eslogger"); err != nil {
		return "poll", true, "eslogger not found (needs macOS 13+); falling back to access-time polling with no process names"
	}
	if os.Geteuid() != 0 {
		return "eslogger", true, "run with sudo and grant your terminal Full Disk Access (System Settings > Privacy & Security) for process attribution"
	}
	return "eslogger", false, "eslogger available; the terminal needs Full Disk Access"
}

func (w *darwinWatcher) Run(ctx context.Context, paths []string, out chan<- event.Bite) error {
	d := newDeduper()
	set := newPathSet(paths)
	if _, err := exec.LookPath("eslogger"); err != nil {
		return w.fallback(ctx, paths, out, "eslogger not found")
	}
	backoff, quick := time.Second, 0
	for ctx.Err() == nil {
		started := time.Now()
		err := runESLogger(ctx, set, d, out)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(started) < 3*time.Second {
			quick++
		} else {
			quick, backoff = 0, time.Second
		}
		if quick >= 3 {
			why := "eslogger keeps exiting (needs root + Full Disk Access)"
			if err != nil {
				why += ": " + err.Error()
			}
			return w.fallback(ctx, paths, out, why)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
	return nil
}

func (w *darwinWatcher) fallback(ctx context.Context, paths []string, out chan<- event.Bite, why string) error {
	w.mu.Lock()
	w.name, w.degraded = "poll", why+"; polling atime, no PID attribution"
	w.mu.Unlock()
	return NewPoll(500*time.Millisecond).Run(ctx, paths, out)
}

func runESLogger(ctx context.Context, set *pathSet, d *deduper, out chan<- event.Bite) error {
	cmd := exec.CommandContext(ctx, "eslogger", "open")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		p, pid, ok := parseESLoggerLine(sc.Bytes())
		if !ok {
			continue
		}
		orig, ok := set.lookup(p)
		if !ok {
			continue
		}
		d.send(ctx, out, event.Bite{Time: time.Now(), Path: orig, PID: pid, Op: "open"})
	}
	return cmd.Wait()
}
