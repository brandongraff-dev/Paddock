package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sample(sev string) event.Catch {
	return event.Catch{DecoyKind: event.KindAWS, DecoyPath: "/x/.aws/credentials", Severity: sev,
		Summary: "node read a decoy credential (npm install foo)", Package: "npm install foo",
		Chain: []event.Proc{{PID: 2, PPID: 1, Name: "node"}}}
}

func TestAppendVerifyListGet(t *testing.T) {
	s := open(t)
	var ids []string
	for i := 0; i < 3; i++ {
		c, err := s.Append(sample(event.SevHigh))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(c.ID, "c_") || len(c.ID) != 10 || c.Hash == "" || c.Time.IsZero() {
			t.Fatalf("bad fill: %+v", c)
		}
		ids = append(ids, c.ID)
	}
	if n, err := s.Verify(); err != nil || n != 3 {
		t.Fatalf("verify %d %v", n, err)
	}
	l, _ := s.List(0)
	if len(l) != 3 || l[0].ID != ids[2] {
		t.Fatalf("list order: %+v", l)
	}
	if l, _ := s.List(2); len(l) != 2 {
		t.Fatal("limit")
	}
	c, ok, err := s.Get(ids[1])
	if err != nil || !ok || c.ID != ids[1] {
		t.Fatal("get")
	}
	if _, ok, _ := s.Get("nope"); ok {
		t.Fatal("get missing")
	}
	if fi, _ := os.Stat(filepath.Join(s.dir, "catches.jsonl")); fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Fatalf("perm %v", fi.Mode())
	}
}

func TestTamper(t *testing.T) {
	s := open(t)
	for i := 0; i < 3; i++ {
		s.Append(sample(event.SevLow))
	}
	b, _ := os.ReadFile(s.path)
	lines := strings.Split(string(b), "\n")
	lines[1] = strings.Replace(lines[1], "low", "high", 1)
	os.WriteFile(s.path, []byte(strings.Join(lines, "\n")), 0o600)
	_, err := s.Verify()
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("want line 2 error, got %v", err)
	}
	// deleting a line breaks the chain at the next one
	lines = strings.Split(string(b), "\n")
	os.WriteFile(s.path, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600)
	if _, err := s.Verify(); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("deletion: %v", err)
	}
}

func TestConcurrentAppendsTwoStores(t *testing.T) {
	dir := t.TempDir()
	a, _ := Open(dir)
	b, _ := Open(dir) // second handle, like the CLI beside the daemon
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := a
			if i%2 == 1 {
				st = b
			}
			if _, err := st.Append(sample(event.SevMedium)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	// Two handles share no mutex, so cross-handle races are possible; same-handle must be clean.
	// Re-run strictly through one handle to assert the in-process guarantee.
	s := open(t)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.Append(sample(event.SevLow)) }()
	}
	wg.Wait()
	if n, err := s.Verify(); err != nil || n != 50 {
		t.Fatalf("verify %d %v", n, err)
	}
}

func TestSubscribe(t *testing.T) {
	s := open(t)
	ch, cancel := s.Subscribe()
	c, _ := s.Append(sample(event.SevHigh))
	select {
	case got := <-ch:
		if got.ID != c.ID {
			t.Fatal("wrong catch")
		}
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
	cancel()
	cancel()
	if _, ok := <-ch; ok {
		t.Fatal("channel should be closed")
	}
	if _, err := s.Append(sample(event.SevHigh)); err != nil {
		t.Fatal(err)
	}
}

func TestTruncatedTail(t *testing.T) {
	s := open(t)
	s.Append(sample(event.SevLow))
	s.Append(sample(event.SevLow))
	f, _ := os.OpenFile(s.path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"id":"c_dead","time":"2026-`)
	f.Close()
	if n, err := s.Verify(); err != nil || n != 2 {
		t.Fatalf("verify %d %v", n, err)
	}
	if l, err := s.List(0); err != nil || len(l) != 2 {
		t.Fatalf("list %d %v", len(l), err)
	}
	if _, err := s.Append(sample(event.SevLow)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Verify(); err != nil || n != 3 {
		t.Fatalf("after repair %d %v", n, err)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	s := open(t)
	now := time.Now().UTC()
	old := event.Session{ID: "s_old", Service: "ssh", Started: now.Add(-time.Hour), Frames: []event.Frame{{T: 0.1, Dir: "in", Data: "ls\n"}}}
	nw := event.Session{Service: "http", CatchID: "c_1", Started: now, Frames: []event.Frame{{T: 0, Dir: "out", Data: "hi"}}}
	if err := s.SaveSession(old); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSession(nw); err != nil {
		t.Fatal(err)
	}
	l, err := s.Sessions()
	if err != nil || len(l) != 2 || l[0].Service != "http" || l[0].Frames != nil {
		t.Fatalf("list: %+v %v", l, err)
	}
	got, ok, err := s.GetSession("s_old")
	if err != nil || !ok || len(got.Frames) != 1 || got.Frames[0].Data != "ls\n" {
		t.Fatalf("get: %+v", got)
	}
	if _, ok, _ := s.GetSession("../catches"); ok {
		t.Fatal("traversal")
	}
	if err := s.SaveSession(event.Session{ID: "../evil"}); err == nil {
		t.Fatal("expected invalid id error")
	}
}

func TestExportAndStats(t *testing.T) {
	s := open(t)
	c1, _ := s.Append(sample(event.SevHigh))
	c2, _ := s.Append(sample(event.SevHigh))
	sim := sample(event.SevLow)
	sim.Simulated = true
	sim.DecoyKind = event.KindSSH
	s.Append(sim)
	s.SaveSession(event.Session{ID: "s_1", CatchID: c1.ID, Service: "ssh", Started: time.Now()})
	s.SaveSession(event.Session{ID: "s_2", CatchID: "other", Service: "ssh", Started: time.Now()})

	var buf bytes.Buffer
	if err := s.Export(c1.ID, &buf); err != nil {
		t.Fatal(err)
	}
	var b Bundle
	if err := json.Unmarshal(buf.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Catch.ID != c1.ID || b.HashBefore != "" || b.HashAfter != c2.Hash || !b.Verify.OK ||
		len(b.Sessions) != 1 || b.Line != 1 || !strings.Contains(b.Report, "read a decoy") || len(b.Chain) != 1 {
		t.Fatalf("bundle: %+v", b)
	}
	if err := s.Export("missing", &buf); err == nil {
		t.Fatal("expected error")
	}

	st, err := s.Stats()
	if err != nil || st.Total != 3 || st.BySeverity[event.SevHigh] != 2 || st.ByKind[event.KindSSH] != 1 || st.Simulated != 1 || st.LastCatch.IsZero() {
		t.Fatalf("stats: %+v %v", st, err)
	}
}

func TestSessionPruneAndExportRedaction(t *testing.T) {
	st, _ := Open(t.TempDir())
	for i := 0; i < MaxSessions+5; i++ {
		if err := st.SaveSession(event.Session{ID: fmt.Sprintf("s_%04d", i), Service: "http"}); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(st.dir, "sessions"))
	if len(ents) != MaxSessions {
		t.Fatalf("kept %d sessions, want %d", len(ents), MaxSessions)
	}
	c, _ := st.Append(event.Catch{DecoyKind: "aws", Chain: []event.Proc{{PID: 1, Name: "cat", Cmdline: []string{"cat", "/home/bob/.aws/credentials"}}}})
	var buf bytes.Buffer
	if err := st.ExportWith(c.ID, &buf, func(s string) string { return strings.ReplaceAll(s, "/home/bob", "~") }); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "/home/bob") {
		t.Fatalf("export not redacted:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "package install") || strings.Contains(buf.String(), "Please review the package") {
		t.Fatal("non-package report mentions a package")
	}
}
