package daemon

import (
	"fmt"
	"os"
	"path/filepath"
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
			104: {{PID: 104, Name: "grep", Cmdline: []string{"grep", "-r", "x"}}, {PID: 80, Name: "zsh"}},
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
	c, ok := p.Handle(bite(104))
	if !ok || !c.Learning || len(*alerts) != 0 || len(ms.catches) != 1 {
		t.Fatalf("learning catch must be stored quietly: %+v alerts=%d", c, len(*alerts))
	}
	s := Suggestions(ms.catches, NewIgnore(nil))
	if len(s) != 1 || s[0].Name != "grep" {
		t.Fatalf("suggestions: %+v", s)
	}
}

func TestSimulatedAlwaysAlerts(t *testing.T) {
	cfg := config.Config{LearningUntil: time.Now().Add(time.Hour)}
	p, _, alerts := setup(cfg)
	p.SimWindow = func() bool { return true }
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
	p2.SimWindow = func() bool { return true }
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
	p.SimWindow = func() bool { return true }
	p.Attr = fakeAttr{201: {{PID: 201, Name: "paddock", Exe: self, Cmdline: []string{"paddock", sim.Marker, "/x"}}}}
	if _, ok := p.Handle(bite(201)); !ok {
		t.Fatal("the simulated thief is the same binary and must be caught")
	}
}

func TestSimulatedViaShellParent(t *testing.T) {
	p, _, _ := setup(config.Config{})
	p.SimWindow = func() bool { return true }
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
	if _, active := quietPID(); active {
		t.Fatal("window should be closed")
	}
}

func TestQuietSelfCoversPIDZeroBitesAndIsCapped(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	p, ms, _ := setup(config.Config{})
	done := QuietSelf()
	if _, ok := p.Handle(bite(0)); ok || len(ms.catches) != 0 {
		t.Fatal("a PID-less bite inside the self-read window is paddock reading its own decoys")
	}
	done()
	// a hostile process writes a far-future expiry; the file's age still caps it
	f := filepath.Join(os.Getenv("PADDOCK_HOME"), selfName)
	os.WriteFile(f, []byte(fmt.Sprintf("%d %d", os.Getpid(), time.Now().Add(100*time.Hour).UnixNano())), 0o600)
	old := time.Now().Add(-time.Minute)
	os.Chtimes(f, old, old)
	if _, active := quietPID(); active {
		t.Fatal("a stale self-read file must not silence bites")
	}
	if _, ok := p.Handle(bite(0)); !ok {
		t.Fatal("bite should count once the window is stale")
	}
}

func TestMarkerSubstringNeedsTestWindow(t *testing.T) {
	p, _, _ := setup(config.Config{})
	p.Attr = fakeAttr{400: {{PID: 400, Name: "sh", Cmdline: []string{"sh", "-c", "x=" + sim.Marker + "; cat ~/.ssh/id"}}, {PID: 80, Name: "zsh"}}}
	c, ok := p.Handle(bite(400))
	if !ok || c.Simulated {
		t.Fatalf("a thief mentioning the marker must stay a real catch: %+v", c)
	}
}

func TestStalePIDFileNeverKillsStranger(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	os.WriteFile(PIDFile(), []byte(fmt.Sprint(os.Getppid())), 0o600) // a live, unrelated process
	if _, ok := Running(); ok {
		t.Fatal("no daemon holds the lock, so nothing is running")
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestLearningStillAlertsOnHighWithChain(t *testing.T) {
	p, ms, alerts := setup(config.Config{LearningUntil: time.Now().Add(time.Hour)})
	if _, ok := p.Handle(bite(100)); !ok || len(*alerts) != 1 || !ms.catches[0].Learning {
		t.Fatalf("a high-severity read during learning must alert (alerts=%d)", len(*alerts))
	}
	if _, ok := p.Handle(bite(0)); !ok || len(*alerts) != 1 {
		t.Fatal("an unnamed read during learning stays quiet")
	}
}

func TestLearningCapBeatsEditedConfig(t *testing.T) {
	p, ms, _ := setup(config.Config{LearningUntil: time.Now().Add(1000 * time.Hour)})
	p.LearningCap = time.Now().Add(-time.Minute)
	p.Handle(bite(100))
	if ms.catches[0].Learning {
		t.Fatal("learning must not outlive the daemon's own cap")
	}
}

func TestAlertsCoalescePerProcess(t *testing.T) {
	p, ms, alerts := setup(config.Config{})
	for i := 0; i < 3; i++ {
		p.Handle(bite(100))
	}
	if len(ms.catches) != 3 || len(*alerts) != 1 {
		t.Fatalf("catches=%d alerts=%d", len(ms.catches), len(*alerts))
	}
}

func TestIgnoreNeedsTrustedPath(t *testing.T) {
	i := NewIgnore(nil)
	if !i.MatchProc(event.Proc{Name: "updatedb", Exe: "/usr/bin/updatedb"}) {
		t.Fatal("the real updatedb is ignored")
	}
	if i.MatchProc(event.Proc{Name: "updatedb", Exe: "/home/bob/.cache/updatedb"}) {
		t.Fatal("a renamed binary in a user dir is not updatedb")
	}
	if !IsInterpreter("node") || !IsInterpreter("python3.11") || IsInterpreter("clamscan") {
		t.Fatal("interpreter detection")
	}
}

func TestKeyEnvAndWebhookBudget(t *testing.T) {
	if !validKeyEnv("ANTHROPIC_API_KEY") || validKeyEnv("AWS_SECRET_ACCESS_KEY") || validKeyEnv("HOME") || validKeyEnv("") {
		t.Fatal("key env allow-list")
	}
	now := time.Now().Add(1000 * time.Hour)
	n := 0
	for i := 0; i < 30; i++ {
		if hookSlot(now) {
			n++
		}
	}
	if n != maxWebhooksPerMinute {
		t.Fatalf("webhook slots = %d", n)
	}
}

func TestPausedDropsBitesUntilResumed(t *testing.T) {
	p, ms, alerts := setup(config.Config{})
	p.SetPaused(true)
	if !p.Paused() {
		t.Fatal("not paused")
	}
	if _, ok := p.Handle(bite(100)); ok || len(ms.catches) != 0 || len(*alerts) != 0 {
		t.Fatal("a paused guard must record nothing")
	}
	p.SetPaused(false)
	if _, ok := p.Handle(bite(100)); !ok || len(ms.catches) != 1 {
		t.Fatal("a resumed guard must record again")
	}
}
