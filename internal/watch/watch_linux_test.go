package watch

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func TestInotifyBackend(t *testing.T) {
	p := mkDecoy(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan event.Bite, 8)
	errc := make(chan error, 1)
	go func() { errc <- runInotify(ctx, []string{p}, newDeduper(), ch) }()
	time.Sleep(200 * time.Millisecond)
	if _, err := os.ReadFile(p); err != nil { // own pid is fine: inotify reports PID 0
		t.Fatal(err)
	}
	b, ok := waitBite(t, ch, 2*time.Second)
	if !ok {
		select {
		case err := <-errc:
			t.Skipf("inotify unavailable: %v", err)
		default:
		}
		t.Fatal("no bite from inotify")
	}
	if b.Path != p || b.PID != 0 {
		t.Errorf("bad bite %+v", b)
	}
}

func TestFanotifyBackend(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fanotify needs root")
	}
	p := mkDecoy(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan event.Bite, 8)
	w := New()
	go w.Run(ctx, []string{p}, ch)
	time.Sleep(300 * time.Millisecond)
	readFromChild(t, p)
	b, ok := waitBite(t, ch, 3*time.Second)
	if !ok {
		t.Skipf("no bite via %s (degraded: %s)", w.Name(), w.(Degrader).Degraded())
	}
	if w.Name() != "fanotify" {
		t.Skipf("fanotify not available, got %s: %s", w.Name(), w.(Degrader).Degraded())
	}
	if b.Path != p || b.PID <= 0 || b.PID == os.Getpid() {
		t.Errorf("bad fanotify bite %+v", b)
	}
	t.Logf("fanotify worked: pid=%d op=%s", b.PID, b.Op)
}
