package watch

import (
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func TestParseESLoggerLine(t *testing.T) {
	cases := []struct {
		name string
		line string
		path string
		pid  int
		ok   bool
	}{
		{"modern", `{"event":{"open":{"file":{"path":"/Users/a/.ssh/id_rsa","path_truncated":false},"fflag":1}},"process":{"audit_token":{"pid":4242,"pidversion":9},"executable":{"path":"/bin/cat"}}}`, "/Users/a/.ssh/id_rsa", 4242, true},
		{"flat pid", `{"event":{"open":{"file":{"path":"/x"}}},"process":{"pid":7}}`, "/x", 7, true},
		{"string pid", `{"event":{"open":{"file":{"path":"/x"}}},"process":{"audit_token":{"pid":"8"}}}`, "/x", 8, true},
		{"target path", `{"event":{"open":{"target":{"path":"/y"}}},"process":{"pid":1}}`, "/y", 1, true},
		{"no process", `{"event":{"open":{"file":{"path":"/z"}}}}`, "/z", 0, true},
		{"other event", `{"event":{"exec":{"target":{}}},"process":{"pid":1}}`, "", 0, false},
		{"garbage", `not json`, "", 0, false},
		{"empty", ``, "", 0, false},
	}
	for _, c := range cases {
		p, pid, ok := parseESLoggerLine([]byte(c.line))
		if p != c.path || pid != c.pid || ok != c.ok {
			t.Errorf("%s: got (%q,%d,%v) want (%q,%d,%v)", c.name, p, pid, ok, c.path, c.pid, c.ok)
		}
	}
}

const fixture4663 = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4663</EventID><TimeCreated SystemTime="2026-01-02T03:04:05.123456700Z"/><EventRecordID>1234</EventRecordID></System><EventData><Data Name="SubjectUserName">bob</Data><Data Name="ObjectType">File</Data><Data Name="ObjectName">C:\Users\bob\.aws\credentials</Data><Data Name="ProcessId">0x1a4</Data><Data Name="AccessMask">0x1</Data><Data Name="ProcessName">C:\Windows\System32\cmd.exe</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4663</EventID><EventRecordID>1235</EventRecordID></System><EventData><Data Name="ObjectName">C:\x</Data><Data Name="ProcessId">99</Data><Data Name="AccessMask">0x2</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID><EventRecordID>1236</EventRecordID></System><EventData><Data Name="ObjectName">ignored</Data></EventData></Event>`

func TestParseEvent4663(t *testing.T) {
	recs, err := parseEvent4663(fixture4663)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records", len(recs))
	}
	r := recs[0]
	if r.RecordID != 1234 || r.PID != 0x1a4 || r.Mask != 1 || r.Path != `C:\Users\bob\.aws\credentials` {
		t.Errorf("bad record: %+v", r)
	}
	if r.Time.Year() != 2026 {
		t.Errorf("bad time %v", r.Time)
	}
	if recs[1].PID != 99 || recs[1].Mask != 2 {
		t.Errorf("bad decimal record: %+v", recs[1])
	}
	if id, _ := parseAnyRecordID(fixture4663); id != 1236 {
		t.Errorf("max id = %d", id)
	}
	if recs, err := parseEvent4663(""); err != nil || len(recs) != 0 {
		t.Errorf("empty: %v %v", recs, err)
	}
	if _, err := parseEvent4663("<Event>"); err == nil {
		t.Error("want error on malformed xml")
	}
}

func TestDeduper(t *testing.T) {
	d := newDeduper()
	now := time.Now()
	b := event.Bite{Time: now, Path: "/a", PID: 5}
	if !d.allow(b) {
		t.Fatal("first should pass")
	}
	b.Time = now.Add(50 * time.Millisecond)
	if d.allow(b) {
		t.Error("duplicate within 200ms should be dropped")
	}
	b2 := b
	b2.PID = 6
	if !d.allow(b2) {
		t.Error("different pid should pass")
	}
	b.Time = now.Add(300 * time.Millisecond)
	if !d.allow(b) {
		t.Error("after window should pass")
	}
	if d.allow(event.Bite{Time: now, Path: "/a", PID: d.self}) {
		t.Error("own pid must be ignored")
	}
}

func TestPathSet(t *testing.T) {
	s := newPathSet([]string{"/tmp/a/../b"})
	if p, ok := s.lookup("/tmp/b"); !ok || p != "/tmp/a/../b" {
		t.Errorf("lookup = %q %v", p, ok)
	}
	if _, ok := s.lookup("/tmp/c"); ok {
		t.Error("unexpected hit")
	}
}
