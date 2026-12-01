package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/widget"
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
	// Windows elevation is ShellExecute "runas" with one parameter string
	if got := winCommandLine([]string{"--paddock-home", `C:\Users\John Smith\.paddock`, "svc-install", "--replace"}); got != `--paddock-home "C:\Users\John Smith\.paddock" svc-install --replace` {
		t.Fatal(got)
	}
}

func TestWidgetCommandParsing(t *testing.T) {
	e := sandbox(t)
	o, code, ok := parseWidgetArgs(e, nil)
	if !ok || code != 0 || o.cornerSet || o.corner != "br" || o.noTopmost {
		t.Fatalf("defaults: %+v %d %v", o, code, ok)
	}
	o, _, ok = parseWidgetArgs(e, []string{"--corner", "tl", "--no-topmost", "--no-open"})
	if !ok || o.corner != "tl" || !o.cornerSet || !o.noTopmost || !o.noOpen {
		t.Fatalf("flags: %+v", o)
	}
	o, _, ok = parseWidgetArgs(e, []string{"--corner=BL"})
	if !ok || o.corner != "bl" {
		t.Fatalf("%+v", o)
	}
	for _, bad := range [][]string{{"--corner", "middle"}, {"--at-login", "maybe"}, {"extra"}, {"--bogus"}} {
		e = sandbox(t)
		if _, code, ok := parseWidgetArgs(e, bad); ok || code != exitUsage {
			t.Errorf("%v: ok=%v code=%d", bad, ok, code)
		}
	}
	// reachable through run(), and listed in help
	e = sandbox(t)
	if c := run(e, []string{"widget", "--corner", "x"}); c != exitUsage {
		t.Errorf("run widget bad corner: %d", c)
	}
	e = sandbox(t)
	run(e, []string{"help"})
	if !strings.Contains(out(e), "widget") {
		t.Error("help should list widget")
	}
}

func TestWidgetAtLoginFlag(t *testing.T) {
	e := sandbox(t)
	if c := run(e, []string{"widget", "--at-login", "on"}); c != exitOK {
		t.Fatal(c, errs(e))
	}
	if cfg, _ := config.Load(); !cfg.WidgetAtLogin {
		t.Error("not saved")
	}
	if c := run(e, []string{"widget", "--at-login", "off"}); c != exitOK {
		t.Fatal(c)
	}
	if cfg, _ := config.Load(); cfg.WidgetAtLogin {
		t.Error("not cleared")
	}
	// the sign-in task exits quietly when the user turned the widget off
	if c := run(e, []string{"widget", "--login-start"}); c != exitOK {
		t.Errorf("login-start when off: %d", c)
	}
}

func TestWidgetLaunchPlanUsesConfigAndFlags(t *testing.T) {
	sandbox(t)
	cfg := config.Default()
	cfg.Token, cfg.ListenAddr, cfg.WidgetCorner = "TOK", "127.0.0.1:7878", "tr"
	we := widget.Env{GOOS: "linux", Getenv: func(string) string { return "" }, Exists: func(string) bool { return false },
		LookPath: func(n string) (string, error) {
			if n == "chromium" {
				return "/usr/bin/chromium", nil
			}
			return "", os.ErrNotExist
		}}
	work := widget.Rect{W: 1920, H: 1080}
	l := buildWidgetLaunch(cfg, widgetOpts{}, we, work, nil)
	if l.Exe != "/usr/bin/chromium" || l.X != 1920-340-16 || l.Y != 16 {
		t.Errorf("config corner tr: %+v", l)
	}
	if !strings.HasPrefix(l.Args[0], "--app=http://127.0.0.1:7878/widget?token=TOK") {
		t.Errorf("url: %v", l.Args)
	}
	l = buildWidgetLaunch(cfg, widgetOpts{corner: widget.BottomLeft, cornerSet: true}, we, work, &widget.Geometry{X: 300, Y: 300, W: 340, H: 460})
	if l.X != 16 || l.Y != 1080-460-16 {
		t.Errorf("--corner must beat the saved spot: %+v", l)
	}
	l = buildWidgetLaunch(cfg, widgetOpts{}, we, work, &widget.Geometry{X: 300, Y: 300, W: 340, H: 460})
	if l.X != 300 || l.Y != 300 {
		t.Errorf("saved spot ignored: %+v", l)
	}
}

func TestUIWidgetAliasNoOpen(t *testing.T) {
	e := sandbox(t)
	if c := run(e, []string{"ui", "--widget", "--no-open"}); c != exitOK && !strings.Contains(out(e)+errs(e), "widget") {
		t.Fatalf("%d %q %q", c, out(e), errs(e))
	}
}

func TestDashLinkOnlyLocalPaths(t *testing.T) {
	cfg := config.Default()
	cfg.Token, cfg.ListenAddr = "TOK", "127.0.0.1:7878"
	if u, ok := dashLink(cfg, "/#/settings"); !ok || u != "http://127.0.0.1:7878/?token=TOK#/settings" {
		t.Fatalf("%q %v", u, ok)
	}
	if u, ok := dashLink(cfg, "/"); !ok || u != "http://127.0.0.1:7878/?token=TOK" {
		t.Fatalf("%q %v", u, ok)
	}
	for _, bad := range []string{"", "//evil.example/", "http://evil.example/", "/a?b=c", "/a b", `/a\b`} {
		if u, ok := dashLink(cfg, bad); ok {
			t.Errorf("dashLink(%q) = %q, want refused", bad, u)
		}
	}
}

// A widget page with no guard behind it must be able to run setup, and a
// failed run must leave the page reachable with the reason on show.
func TestSelfServeStateAndBusy(t *testing.T) {
	e := sandbox(t)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ss := newSelfServe(e, cfg)
	if st, why := ss.State(); st != "" || why != "" {
		t.Fatalf("fresh state: %q %q", st, why)
	}
	ss.state = "running"
	if err := ss.Setup(false); err == nil {
		t.Fatal("a second setup must be refused while one runs")
	}
	if got := setupReason(errElevationDeclined); !strings.Contains(got, "Permission") {
		t.Fatal(got)
	}
	if got := setupReason(errNoPrompt); !strings.Contains(got, "paddock arm") {
		t.Fatal(got)
	}
}
