package daemon

import (
	"os"
	"sync"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/sim"
)

type fakeAttr map[int][]event.Proc

func (f fakeAttr) Chain(pid int) []event.Proc { return f[pid] }

type memStore struct {
	mu       sync.Mutex
	catches  []event.Catch
	sessions []event.Session
}

func (m *memStore) Append(c event.Catch) (event.Catch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c.ID = "c_" + string(rune('a'+len(m.catches)))
	m.catches = append(m.catches, c)
	return c, nil
}
func (m *memStore) SaveSession(s event.Session) error {
	m.sessions = append(m.sessions, s)
	return nil
}

var decoy = event.Decoy{ID: "d1", Kind: event.KindSSH, Path: "/h/.ssh/id_ed25519_backup"}

func setup(cfg config.Config) (*Pipeline, *memStore, *[]event.Catch) {
	ms := &memStore{}
	var alerts []event.Catch
	p := &Pipeline{
		Manifest: event.Manifest{Decoys: []event.Decoy{decoy}},
		Attr: fakeAttr{
			100: {{PID: 100, Name: "node", Cmdline: []string{"node", "x.js"}}, {PID: 90, Name: "npm", Cmdline: []string{"npm", "install", "evil"}}, {PID: 80, Name: "zsh"}},
			101: {{PID: 101, Name: "mds"}, {PID: 1, Name: "launchd"}},
			102: {{PID: 102, Name: "paddock", Cmdline: []string{"paddock", sim.Marker, "/x"}}, {PID: 80, Name: "sh"}},
			103: {{PID: 103, Name: "rsync"}, {PID: 80, Name: "zsh"}},
		},
		Store:  ms,
		Config: func() config.Config { return cfg },
		Alert:  func(c event.Catch, _ config.Config) { alerts = append(alerts, c) },
		OwnPID: 7,
	}
	return p, ms, &alerts
}

func bite(pid int) event.Bite {
	return event.Bite{Time: time.Now(), Path: decoy.Path, PID: pid, Op: "read"}
}

func TestHandleRealCatch(t *testing.T) {
	p, ms, alerts := setup(config.Config{})
	c, ok := p.Handle(bite(100))
	if !ok || len(ms.catches) != 1 || len(*alerts) != 1 {
		t.Fatalf("ok=%v catches=%d alerts=%d", ok, len(ms.catches), len(*alerts))
	}
	if c.Severity != event.SevHigh || c.Package == "" || c.Simulated || c.Learning || c.DecoyKind != "ssh" {
		t.Fatalf("%+v", c)
	}
}

func TestOwnPIDDropped(t *testing.T) {
	p, ms, _ := setup(config.Config{})
	if _, ok := p.Handle(bite(7)); ok || len(ms.catches) != 0 {
		t.Fatal("own pid must be dropped")
	}
}

func TestUnknownPathDropped(t *testing.T) {
	p, ms, _ := setup(config.Config{})
	b := bite(100)
	b.Path = "/somewhere/else"
	if _, ok := p.Handle(b); ok || len(ms.catches) != 0 {
		t.Fatal("unknown path must be dropped")
	}
}

func TestIgnoreListBuiltinAndUser(t *testing.T) {
	p, ms, _ := setup(config.Config{})
	if _, ok := p.Handle(bite(101)); ok {
		t.Fatal("mds is built in")
	}
	if _, ok := p.Handle(bite(103)); !ok {
		t.Fatal("rsync is not ignored by default")
	}
	p.Config = func() config.Config { return config.Config{Ignore: []string{"RSYNC"}} } // hot reload
	n := len(ms.catches)
	if _, ok := p.Handle(bite(103)); ok || len(ms.catches) != n {
		t.Fatal("user allow list should now drop rsync")
	}
}

func TestLearningMode(t *testing.T) {
	cfg := config.Config{LearningUntil: time.Now().Add(time.Hour)}
	p, ms, alerts := setup(cfg)
	c, ok := p.Handle(bite(100))
	if !ok || !c.Learning || len(*alerts) != 0 || len(ms.catches) != 1 {
		t.Fatalf("learning catch must be stored quietly: %+v alerts=%d", c, len(*alerts))
	}
	s := Suggestions(ms.catches, NewIgnore(nil))
	if len(s) != 1 || s[0].Name != "node" {
		t.Fatalf("suggestions: %+v", s)
	}
}

func TestSimulatedAlwaysAlerts(t *testing.T) {
	cfg := config.Config{LearningUntil: time.Now().Add(time.Hour)}
	p, _, alerts := setup(cfg)
	c, ok := p.Handle(bite(102))
	if !ok || !c.Simulated || c.Learning || len(*alerts) != 1 {
		t.Fatalf("%+v alerts=%d", c, len(*alerts))
	}
	if got := Suggestions([]event.Catch{c}, nil); len(got) != 0 {
		t.Fatal("simulated catches are never suggestions")
	}
}

func TestSimWindowForUnattributed(t *testing.T) {
	p, _, _ := setup(config.Config{})
	if c, _ := p.Handle(bite(0)); c.Simulated {
		t.Fatal("no test running: not simulated")
	}
	p.SimWindow = func() bool { return true }
	if c, _ := p.Handle(bite(0)); !c.Simulated {
		t.Fatal("during a test, unattributed reads are the drill")
	}
}

func TestLinkSession(t *testing.T) {
	p, ms, _ := setup(config.Config{})
	p.LinkSession(event.Session{ID: "s1", Started: time.Now()})
	if ms.sessions[0].CatchID != "" {
		t.Fatal("no catch yet")
	}
	c, _ := p.Handle(bite(100))
	p.LinkSession(event.Session{ID: "s2", Started: time.Now().Add(time.Minute)})
	if ms.sessions[1].CatchID != c.ID {
		t.Fatalf("want link to %s, got %q", c.ID, ms.sessions[1].CatchID)
	}
	p.LinkSession(event.Session{ID: "s3", Started: time.Now().Add(time.Hour)})
	if ms.sessions[2].CatchID != "" {
		t.Fatal("too old to link")
	}
	// simulated catches never own sessions
	p2, ms2, _ := setup(config.Config{})
	p2.Handle(bite(102))
	p2.LinkSession(event.Session{ID: "s", Started: time.Now()})
	if ms2.sessions[0].CatchID != "" {
		t.Fatal("simulated catch must not link")
	}
}

func TestIgnoreNames(t *testing.T) {
	i := NewIgnore([]string{"MyTool.exe"})
	for _, n := range []string{"MsMpEng.exe", "mdworker_shared", "SearchIndexer", "TRACKER-MINER-FS", "updatedb", "baloo_file", "clamd", "backupd", "mytool"} {
		if !i.Match(n) {
			t.Errorf("%s should be ignored", n)
		}
	}
	for _, n := range []string{"node", "python", "rsync", "", "curl"} {
		if i.Match(n) {
			t.Errorf("%s must not be ignored", n)
		}
	}
}

func TestPIDFileAndTestWindow(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	if _, ok := Running(); ok {
		t.Fatal("nothing running")
	}
	os.WriteFile(PIDFile(), []byte("999999999"), 0o600)
	if _, ok := Running(); ok {
		t.Fatal("bogus pid is not running")
	}
	if TestActive() {
		t.Fatal("no window")
	}
	MarkTest(time.Minute)
	if !TestActive() {
		t.Fatal("window open")
	}
	ClearTest()
	if TestActive() {
		t.Fatal("window closed")
	}
}

func TestSelfReadsDropped(t *testing.T) {
	p, ms, _ := setup(config.Config{})
	self, _ := os.Executable()
	p.SelfExe = self
	p.Attr = fakeAttr{200: {{PID: 200, Name: "paddock", Exe: self}, {PID: 80, Name: "zsh"}}}
	if _, ok := p.Handle(bite(200)); ok || len(ms.catches) != 0 {
		t.Fatal("paddock status/doctor reading decoys is not a theft")
	}
	p.Attr = fakeAttr{201: {{PID: 201, Name: "paddock", Exe: self, Cmdline: []string{"paddock", sim.Marker, "/x"}}}}
	if _, ok := p.Handle(bite(201)); !ok {
		t.Fatal("the simulated thief is the same binary and must be caught")
	}
}

func TestSimulatedViaShellParent(t *testing.T) {
	p, _, _ := setup(config.Config{})
	p.Attr = fakeAttr{300: {{PID: 300, Name: "paddock"}, {PID: 299, Name: "sh", Cmdline: []string{"sh", "-c", "'/x/paddock' " + sim.Marker + " '/p'"}}}}
	if c, ok := p.Handle(bite(300)); !ok || !c.Simulated {
		t.Fatalf("%+v", c)
	}
}

func TestQuietSelf(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	p, ms, _ := setup(config.Config{})
	done := QuietSelf()
	if _, ok := p.Handle(bite(os.Getpid())); ok || len(ms.catches) != 0 {
		t.Fatal("bites from the quiet pid must be dropped")
	}
	if _, ok := p.Handle(bite(100)); !ok {
		t.Fatal("other pids still count")
	}
	done()
	if quietPID() != 0 {
		t.Fatal("window should be closed")
	}
}
