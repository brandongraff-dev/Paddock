package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
)

func sandbox(t *testing.T) *env {
	t.Helper()
	t.Setenv("PADDOCK_HOME", t.TempDir())
	t.Setenv("PADDOCK_USERHOME", t.TempDir())
	return &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}}
}

func out(e *env) string  { return e.out.(*bytes.Buffer).String() }
func errs(e *env) string { return e.err.(*bytes.Buffer).String() }

func TestDispatch(t *testing.T) {
	e := sandbox(t)
	if c := run(e, nil); c != exitOK || !strings.Contains(out(e), "paddock arm") {
		t.Fatalf("no-arg help: %d %q", c, out(e))
	}
	e = sandbox(t)
	if c := run(e, []string{"help"}); c != exitOK {
		t.Fatal(c)
	}
	for _, name := range []string{"arm", "status", "test", "ui", "allow", "card", "export", "replay", "demo", "doctor", "disarm", "daemon", "version"} {
		if !strings.Contains(out(e), name) {
			t.Errorf("help is missing %s", name)
		}
	}
	e = sandbox(t)
	if c := run(e, []string{"stat"}); c != exitUsage || !strings.Contains(errs(e), "did you mean: paddock status") {
		t.Fatalf("%d %q", c, errs(e))
	}
	e = sandbox(t)
	if c := run(e, []string{"version", "--json"}); c != exitOK {
		t.Fatal(c)
	}
	var v map[string]string
	if json.Unmarshal(e.out.(*bytes.Buffer).Bytes(), &v) != nil || v["version"] == "" {
		t.Fatalf("version json: %q", out(e))
	}
	e = sandbox(t)
	if c := run(e, []string{"neigh"}); c != exitOK || out(e) == "" {
		t.Fatal(c)
	}
}

func TestBadFlagsExitUsage(t *testing.T) {
	e := sandbox(t)
	if c := run(e, []string{"arm", "--bogus"}); c != exitUsage {
		t.Fatalf("got %d", c)
	}
	e = sandbox(t)
	if c := run(e, []string{"allow"}); c != exitUsage {
		t.Fatalf("got %d", c)
	}
}

func TestAllow(t *testing.T) {
	e := sandbox(t)
	if c := run(e, []string{"allow", "rsync"}); c != exitOK {
		t.Fatal(c, errs(e))
	}
	cfg, _ := config.Load()
	if len(cfg.Ignore) != 1 || cfg.Ignore[0] != "rsync" {
		t.Fatalf("%v", cfg.Ignore)
	}
	e2 := &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	run(e2, []string{"allow", "--list"})
	if !strings.Contains(out(e2), "rsync") {
		t.Fatal(out(e2))
	}
	if c := run(e2, []string{"allow", "--remove", "rsync"}); c != exitOK {
		t.Fatal(c)
	}
	cfg, _ = config.Load()
	if len(cfg.Ignore) != 0 {
		t.Fatalf("%v", cfg.Ignore)
	}
	if c := run(e2, []string{"allow", "--remove", "rsync"}); c != exitFail {
		t.Fatal("removing an absent entry should fail")
	}
}

func TestStatusNotArmedAndJSON(t *testing.T) {
	e := sandbox(t)
	if c := run(e, []string{"status"}); c != exitOK || !strings.Contains(out(e), "Not armed") {
		t.Fatalf("%d %q", c, out(e))
	}
	e = sandbox(t)
	run(e, []string{"status", "--json"})
	var r statusReport
	if err := json.Unmarshal(e.out.(*bytes.Buffer).Bytes(), &r); err != nil || r.Armed || !r.ChainOK {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestArmStatusDisarmNoElevate(t *testing.T) {
	e := sandbox(t)
	if c := armExit(e); c != exitOK {
		t.Fatalf("arm: %d\n%s%s", c, out(e), errs(e))
	}
	e2 := &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	run(e2, []string{"status"})
	if !strings.Contains(out(e2), "planted") {
		t.Fatal(out(e2))
	}
	e3 := &env{out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	if c := run(e3, []string{"disarm"}); c != exitOK || !strings.Contains(out(e3), "Clean exit report") {
		t.Fatalf("%d %s %s", c, out(e3), errs(e3))
	}
	ents, _ := os.ReadDir(config.UserHome())
	if len(ents) != 0 {
		t.Fatalf("user home not clean: %v", ents)
	}
}

// armExit plants without starting a real guard (tests must not spawn daemons).
func armExit(e *env) int {
	_, err := armCore(e, true)
	if err != nil {
		return exitFail
	}
	return exitOK
}

func TestDemoFastTouchesNothingReal(t *testing.T) {
	e := sandbox(t)
	home, uh := os.Getenv("PADDOCK_HOME"), os.Getenv("PADDOCK_USERHOME")
	if c := run(e, []string{"demo", "--fast"}); c != exitOK {
		t.Fatalf("%d %s", c, errs(e))
	}
	if !strings.Contains(out(e), "CAUGHT") {
		t.Fatal(out(e))
	}
	if os.Getenv("PADDOCK_HOME") != home || os.Getenv("PADDOCK_USERHOME") != uh {
		t.Fatal("env not restored")
	}
	for _, d := range []string{home, uh} {
		if ents, _ := os.ReadDir(d); len(ents) != 0 {
			t.Fatalf("demo touched %s: %v", d, ents)
		}
	}
}

func TestDoctorOutput(t *testing.T) {
	e := sandbox(t)
	c := run(e, []string{"doctor"})
	if c != exitOK {
		t.Fatalf("%d %s", c, out(e))
	}
	for _, w := range []string{"watcher", "rights", "decoys", "fix:"} {
		if !strings.Contains(out(e), w) {
			t.Errorf("doctor output missing %q:\n%s", w, out(e))
		}
	}
	var b bytes.Buffer
	if bad := renderChecks(&b, []Check{{"x", "fail", "broken", "do it"}, {"y", "ok", "fine", ""}}); bad != 1 || !strings.Contains(b.String(), "[FAIL]") || !strings.Contains(b.String(), "fix: do it") {
		t.Fatal(b.String())
	}
}

func TestElevateCommand(t *testing.T) {
	none := func(string) bool { return false }
	all := func(string) bool { return true }
	n, a := elevateCommand("linux", "/bin/paddock", []string{"--paddock-home", "/h", "svc-install"}, true, all)
	if n != "sudo" || a[0] != "/bin/paddock" || a[len(a)-1] != "svc-install" {
		t.Fatal(n, a)
	}
	t.Setenv("DISPLAY", ":0")
	if n, _ := elevateCommand("linux", "/bin/paddock", nil, false, all); n != "pkexec" {
		t.Fatal(n)
	}
	if n, _ := elevateCommand("linux", "/bin/paddock", nil, false, none); n != "sudo" {
		t.Fatal(n)
	}
	n, a = elevateCommand("darwin", "/bin/pad dock", []string{"svc-install"}, false, all)
	if n != "osascript" || !strings.Contains(a[1], "with administrator privileges") || !strings.Contains(a[1], "'/bin/pad dock'") {
		t.Fatal(n, a)
	}
	n, a = elevateCommand("windows", `C:\Program Files\Paddock\paddock.exe`, []string{"--paddock-home", `C:\Users\o'neil\.paddock`, "app-run"}, true, all)
	if n != "powershell" || !strings.Contains(a[3], "-Verb RunAs") || !strings.Contains(a[3], "o''neil") {
		t.Fatal(n, a)
	}
}

func TestSafeText(t *testing.T) {
	if got := safeText("ok\x1b[31mred\x07\n"); strings.ContainsAny(got, "\x1b\x07") || !strings.Contains(got, "\n") {
		t.Fatalf("%q", got)
	}
}

func TestHumanDur(t *testing.T) {
	if humanDur(90*time.Minute) != "1h 30m" || humanDur(5*time.Second) != "under a minute" {
		t.Fatal("humanDur")
	}
}

func TestApplyGlobals(t *testing.T) {
	t.Setenv("PADDOCK_HOME", "")
	t.Setenv("PADDOCK_USERHOME", "")
	rest := applyGlobals([]string{"--paddock-home", "/a", "--paddock-userhome", "/b", "arm"})
	if len(rest) != 1 || rest[0] != "arm" || os.Getenv("PADDOCK_HOME") != "/a" || os.Getenv("PADDOCK_USERHOME") != "/b" {
		t.Fatal(rest)
	}
}

func TestWindowsElevationQuotesSpaces(t *testing.T) {
	cases := map[string]string{
		`C:\Users\John Smith\.paddock`: `"C:\Users\John Smith\.paddock"`,
		`C:\plain\path`:                `C:\plain\path`,
		`dir with\`:                    `"dir with\\"`,
		`say "hi"`:                     `"say \"hi\""`,
		``:                             `""`,
	}
	for in, want := range cases {
		if got := winEscapeArg(in); got != want {
			t.Errorf("winEscapeArg(%q) = %s, want %s", in, got, want)
		}
	}
	_, a := elevateCommand("windows", `C:\Program Files\Paddock\paddock.exe`,
		[]string{"--paddock-home", `C:\Users\John Smith\.paddock`, "app-run"}, true, func(string) bool { return true })
	if !strings.Contains(a[3], `-ArgumentList '--paddock-home "C:\Users\John Smith\.paddock" app-run'`) {
		t.Fatal(a[3])
	}
}
