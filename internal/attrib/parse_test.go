package attrib

import (
	"testing"
	"time"
)

func TestParseLinuxStat(t *testing.T) {
	s := "1234 (my (weird) proc) S 99 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 5000 1000 100 18446744073709551615"
	name, ppid, st, ok := parseLinuxStat(s)
	if !ok || name != "my (weird) proc" || ppid != 99 || st != 5000 {
		t.Fatalf("got %q %d %d %v", name, ppid, st, ok)
	}
	if _, _, _, ok := parseLinuxStat("garbage"); ok {
		t.Fatal("garbage parsed")
	}
}

func TestParseStatusAndBtime(t *testing.T) {
	if u := parseUID("Name:\tx\nUid:\t1000\t1000\t1000\t1000\n"); u != "1000" {
		t.Errorf("uid %q", u)
	}
	if b := parseBtime("cpu 1 2\nbtime 1700000000\n"); b != 1700000000 {
		t.Errorf("btime %d", b)
	}
	got := splitNUL([]byte("sh\x00-c\x00echo hi\x00"))
	if len(got) != 3 || got[2] != "echo hi" {
		t.Errorf("nul %q", got)
	}
}

func TestParsePS(t *testing.T) {
	line := "  501   400 alice    Mon Jan  2 15:04:05 2023 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	p, ok := parsePSLine(line, time.UTC)
	if !ok || p.PID != 501 || p.PPID != 400 || p.User != "alice" || p.Name != "Google Chrome" {
		t.Fatalf("%+v %v", p, ok)
	}
	if p.Start.Year() != 2023 || p.Start.Hour() != 15 {
		t.Errorf("start %v", p.Start)
	}
	p, _ = parsePSLine("1 0 root Tue Mar 5 01:02:03 2024 -zsh", time.UTC)
	if p.Name != "zsh" {
		t.Errorf("login shell name %q", p.Name)
	}
	if _, ok := parsePSLine("short line", time.UTC); ok {
		t.Fatal("short parsed")
	}
	m := parsePSArgs(" 501 /usr/bin/node server.js --port 3\n  7 -zsh\n")
	if len(m[501]) != 4 || m[7][0] != "-zsh" {
		t.Errorf("args %v", m)
	}
}

func TestParseCIM(t *testing.T) {
	arr := `[{"ProcessId":4,"ParentProcessId":0,"Name":"System","ExecutablePath":null,"CommandLine":null,"Start":1700000000000,"User":null},
	{"ProcessId":88,"ParentProcessId":4,"Name":"node.exe","ExecutablePath":"C:\\Program Files\\nodejs\\node.exe","CommandLine":"\"C:\\Program Files\\nodejs\\node.exe\" npm-cli.js install \"a b\"","Start":1700000001000,"User":"bob"}]`
	ps := parseCIM([]byte("\ufeff" + arr))
	if len(ps) != 2 || ps[1].PID != 88 || ps[1].User != "bob" || len(ps[1].Cmdline) != 4 ||
		ps[1].Cmdline[3] != "a b" || ps[1].Start.UnixMilli() != 1700000001000 {
		t.Fatalf("%+v", ps)
	}
	one := parseCIM([]byte(`{"ProcessId":9,"ParentProcessId":1,"Name":"x.exe"}`))
	if len(one) != 1 || one[0].PID != 9 {
		t.Fatalf("single object: %+v", one)
	}
	if parseCIM([]byte("")) != nil || parseCIM([]byte("{bad")) != nil {
		t.Fatal("bad input should be nil")
	}
}
