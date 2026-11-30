package attrib

import (
	"testing"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func pr(pid, ppid int, name, exe string, cmd ...string) event.Proc {
	return event.Proc{PID: pid, PPID: ppid, Name: name, Exe: exe, Cmdline: cmd}
}

func TestClassify(t *testing.T) {
	shell := pr(10, 1, "zsh", "/bin/zsh", "zsh")
	init := pr(1, 0, "systemd", "/usr/lib/systemd/systemd")
	cases := []struct {
		name  string
		chain []event.Proc
		sev   string
		pkg   string
	}{
		{"empty", nil, event.SevHigh, ""},
		{"interactive cat", []event.Proc{pr(30, 10, "cat", "/bin/cat", "cat", "x"), shell, init}, event.SevLow, ""},
		{"npm install", []event.Proc{
			pr(30, 20, "node", "/usr/bin/node", "node", "postinstall.js"),
			pr(20, 10, "node", "/usr/bin/node", "node", "/usr/bin/npm", "install", "some-package"), shell, init},
			event.SevHigh, "npm install some-package"},
		{"npm run dev is not an install", []event.Proc{
			pr(30, 20, "node", "/usr/bin/node", "node", "server.js"),
			pr(20, 10, "npm", "/usr/bin/npm", "npm", "run", "dev"), shell, init}, event.SevLow, ""},
		{"pip3.11", []event.Proc{
			pr(30, 20, "python3", "/usr/bin/python3", "python3", "setup.py"),
			pr(20, 10, "pip3.11", "/usr/bin/pip3.11", "pip3.11", "install", "evil"), shell, init}, event.SevHigh, "pip install evil"},
		{"python -m pip", []event.Proc{
			pr(20, 10, "python3", "/usr/bin/python3", "python3", "-m", "pip", "install", "x"), shell, init}, event.SevHigh, "pip install x"},
		{"go install", []event.Proc{
			pr(20, 10, "go", "/usr/bin/go", "go", "install", "x@latest"), shell, init}, event.SevHigh, "go install x@latest"},
		{"go build is fine", []event.Proc{
			pr(20, 10, "go", "/usr/bin/go", "go", "build"), shell, init}, event.SevLow, ""},
		{"tmp binary", []event.Proc{pr(20, 10, "x", "/tmp/x"), shell, init}, event.SevHigh, ""},
		{"windows temp", []event.Proc{pr(20, 10, "x.exe", `C:\Users\a\AppData\Local\Temp\x.exe`), shell, init}, event.SevHigh, ""},
		{"no parent", []event.Proc{pr(20, 0, "mystery", "/usr/bin/mystery")}, event.SevHigh, ""},
		{"claude agent", []event.Proc{pr(30, 20, "cat", "/bin/cat", "cat"), pr(20, 10, "claude", "/usr/bin/claude", "claude"), shell, init}, event.SevMedium, ""},
		{"mcp server", []event.Proc{pr(20, 10, "node", "/usr/bin/node", "node", "mcp-server.js"), shell, init}, event.SevMedium, ""},
		{"node_modules postinstall", []event.Proc{
			pr(20, 10, "sh", "/bin/sh", "sh", "-c", "node node_modules/foo/scripts/install.js"), shell, init}, event.SevHigh, ""},
	}
	for _, c := range cases {
		sev, pkg := Classify(c.chain)
		if sev != c.sev || pkg != c.pkg {
			t.Errorf("%s: got (%s, %q) want (%s, %q)", c.name, sev, pkg, c.sev, c.pkg)
		}
	}
}

func TestSummarize(t *testing.T) {
	chain := []event.Proc{
		pr(30, 20, "node", "/usr/bin/node", "node", "postinstall.js"),
		pr(20, 10, "npm", "/usr/bin/npm", "npm", "install", "some-package"),
		pr(10, 1, "zsh", "/bin/zsh", "zsh"),
	}
	got := Summarize(event.KindEnv, chain)
	want := "node read a decoy .env file via npm install some-package (zsh > npm > node)"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := Summarize(event.KindSSH, nil); got != "an unknown process read a decoy SSH key" {
		t.Errorf("empty: %q", got)
	}
	if got := Summarize("zzz", chain[2:]); got != "zsh read a decoy credential" {
		t.Errorf("single: %q", got)
	}
}
