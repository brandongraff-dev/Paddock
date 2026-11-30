package card

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func sample() event.Catch {
	return event.Catch{
		ID: "c_123", Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		DecoyKind: event.KindSSH, DecoyPath: "/home/alice/.ssh/id_backup", Severity: event.SevHigh,
		Chain: []event.Proc{
			{PID: 10, Name: "node", Cmdline: []string{"node", "/home/alice/x.js"}},
			{PID: 9, Name: "npm", Cmdline: []string{"npm", "install", "foo"}},
			{PID: 8, Name: "bash"},
		},
		Summary: "node read a decoy credential (npm install foo)", Package: "npm install foo",
		Hash: "abcdef0123456789",
	}
}

func wellFormed(t *testing.T, s string) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(s))
	for {
		_, err := d.Token()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatalf("invalid XML: %v", err)
		}
	}
}

func TestSVGValid(t *testing.T) {
	s := SVG(sample(), Options{Redact: true, Username: "alice", Home: "/home/alice"})
	wellFormed(t, s)
	for _, w := range []string{"CAUGHT", "openpaddock.dev", "SSH private key", "abcdef01", "HIGH", `width="1200"`} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(s, "alice") {
		t.Error("username leaked")
	}
	if strings.Contains(s, "/home/alice/.ssh") {
		t.Error("full decoy path shown")
	}
}

func TestSimulatedBadge(t *testing.T) {
	c := sample()
	if strings.Contains(SVG(c, Options{}), "SIMULATED") {
		t.Error("badge on real catch")
	}
	c.Simulated = true
	if !strings.Contains(SVG(c, Options{}), "SIMULATED") {
		t.Error("badge missing")
	}
}

func TestInjection(t *testing.T) {
	c := sample()
	evil := `</text><script>alert(1)</script><text x="&" "'>`
	c.Chain[0].Name = evil
	c.Chain[0].Cmdline = []string{evil}
	c.Summary = evil
	c.Package = evil
	c.ID = evil
	for _, s := range []string{SVG(c, Options{}), HTML(c, Options{})} {
		if strings.Contains(s, "<script>") {
			t.Fatal("script injected")
		}
	}
	wellFormed(t, SVG(c, Options{}))
	wellFormed(t, SVG(c, Options{Redact: true}))
}

func TestRedact(t *testing.T) {
	o := Options{Redact: true, Username: "alice", Home: "/home/alice", Hostname: "devbox"}
	cases := map[string]string{
		"cat /home/alice/.ssh/id":       "cat ~/.ssh/id",
		"/home/alice/":                  "~/",
		"curl -u ALICE:pw":              "curl -u user:pw",
		"ssh devbox":                    "ssh host",
		"DEVBOX":                        "host",
		"key AKIAIOSFODNN7EXAMPLE end":  "key [redacted] end",
		"tok ghp_abcdefghijklmnop1234":  "tok [redacted]",
		"x sk-abcdefghijklmnopqrstuv":   "x [redacted]",
		"b " + strings.Repeat("a1", 20): "b [redacted]",
	}
	for in, want := range cases {
		if got := Redact(in, o); got != want {
			t.Errorf("Redact(%q)=%q want %q", in, got, want)
		}
	}
	w := Options{Home: `C:\Users\Bob`, Username: "Bob"}
	for _, in := range []string{`C:\Users\Bob\.aws\x`, `C:/Users/Bob/.aws/x`, `C:\\Users\\Bob\\.aws\\x`} {
		got := Redact(in, w)
		if strings.Contains(strings.ToLower(got), "bob") || !strings.HasPrefix(got, "~") {
			t.Errorf("Redact(%q)=%q", in, got)
		}
	}
}

func TestHorse(t *testing.T) {
	for i, r := range horseGrid {
		if len(r) != 16 {
			t.Fatalf("row %d len %d", i, len(r))
		}
	}
	if len(HorseRects()) < 50 {
		t.Error("too few pixels")
	}
	s := HorseSVG(8)
	wellFormed(t, s)
	if !strings.Contains(s, `width="128"`) {
		t.Error("size")
	}
}

func TestHTML(t *testing.T) {
	h := HTML(sample(), Options{Redact: true})
	if !strings.Contains(h, "confirm before naming a package publicly") || !strings.Contains(h, "<svg") {
		t.Error("html incomplete")
	}
}
