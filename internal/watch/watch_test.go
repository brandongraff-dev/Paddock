package watch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func mkDecoy(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(p, []byte("[default]\naws_access_key_id = AKIAFAKE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Age atime+mtime so relatime will update atime on the first read.
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	return p
}

// readFromChild reads the file in a separate process so our own-PID filter
// does not hide the event.
func readFromChild(t *testing.T, p string) {
	t.Helper()
	if err := exec.Command("cat", p).Run(); err != nil {
		t.Skipf("cat unavailable: %v", err)
	}
}

func waitBite(t *testing.T, ch <-chan event.Bite, d time.Duration) (event.Bite, bool) {
	select {
	case b := <-ch:
		return b, true
	case <-time.After(d):
		return event.Bite{}, false
	}
}

func TestPollDetectsRead(t *testing.T) {
	p := mkDecoy(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan event.Bite, 8)
	w := NewPoll(50 * time.Millisecond)
	go w.Run(ctx, []string{p}, ch)
	time.Sleep(150 * time.Millisecond)
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	b, ok := waitBite(t, ch, 2*time.Second)
	if !ok {
		t.Skip("filesystem does not update atime on read (noatime?)")
	}
	if b.Path != p || b.PID != 0 {
		t.Errorf("bad bite %+v", b)
	}
	if w.Name() != "poll" {
		t.Errorf("name %q", w.Name())
	}
}

func TestPollDetectsModify(t *testing.T) {
	p := mkDecoy(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan event.Bite, 8)
	go NewPoll(50*time.Millisecond).Run(ctx, []string{p}, ch)
	time.Sleep(150 * time.Millisecond)
	if err := os.WriteFile(p, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, ok := waitBite(t, ch, 2*time.Second)
	if !ok || b.Op != "modify" {
		t.Fatalf("want modify bite, got %+v ok=%v", b, ok)
	}
}

func TestPollNoEventWhenIdle(t *testing.T) {
	p := mkDecoy(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan event.Bite, 8)
	go NewPoll(30*time.Millisecond).Run(ctx, []string{p}, ch)
	if b, ok := waitBite(t, ch, 300*time.Millisecond); ok {
		t.Fatalf("unexpected bite %+v", b)
	}
}

func TestPollStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- NewPoll(10*time.Millisecond).Run(ctx, []string{"/nonexistent"}, make(chan event.Bite)) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestDescribe(t *testing.T) {
	n, _, h := Describe()
	if n == "" || h == "" {
		t.Errorf("empty describe: %q %q", n, h)
	}
}

func TestCleanupNoop(t *testing.T) {
	if err := Cleanup(nil); err != nil {
		t.Fatal(err)
	}
}
