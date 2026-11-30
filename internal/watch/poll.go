package watch

import (
	"context"
	"os"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// NewPoll returns the portable backend: it stat()s every decoy each interval
// and reports when atime moves ("read") or mtime/size changes ("modify").
// It cannot know who did it, so PID is always 0.
//
// Honesty about limits: reads only show up where the filesystem updates atime.
// With the Linux default "relatime" atime is updated on a read only if the old
// atime is not newer than mtime/ctime (or is over 24h old) - fine for decoys,
// which nobody reads, so atime stays <= mtime until the first read. With
// "noatime" (or Windows with last-access updates disabled, a common default)
// reads are invisible to this backend; writes are still caught. We never hash
// or read content: that would touch atime ourselves.
func NewPoll(interval time.Duration) event.Watcher {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	return &pollWatcher{interval: interval}
}

type pollWatcher struct{ interval time.Duration }

func (*pollWatcher) Name() string { return "poll" }

type snap struct {
	atime, mtime time.Time
	size         int64
}

func take(p string) (snap, bool) {
	fi, err := os.Stat(p)
	if err != nil {
		return snap{}, false
	}
	return snap{atime: atimeOf(fi), mtime: fi.ModTime(), size: fi.Size()}, true
}

func (w *pollWatcher) Run(ctx context.Context, paths []string, out chan<- event.Bite) error {
	d := newDeduper()
	last := map[string]snap{}
	for _, p := range paths {
		if s, ok := take(p); ok {
			last[p] = s
		}
	}
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		for _, p := range paths {
			cur, ok := take(p)
			if !ok {
				delete(last, p)
				continue
			}
			prev, had := last[p]
			last[p] = cur
			if !had {
				continue
			}
			op := ""
			switch {
			case !cur.mtime.Equal(prev.mtime) || cur.size != prev.size:
				op = "modify"
			case !cur.atime.Equal(prev.atime):
				op = "read"
			}
			if op != "" {
				d.send(ctx, out, event.Bite{Time: time.Now(), Path: p, Op: op})
			}
		}
	}
}
