package widget

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseCorner(t *testing.T) {
	for in, want := range map[string]Corner{"": BottomRight, "br": BottomRight, "BL": BottomLeft, "tr": TopRight, "tl": TopLeft,
		"bottom-right": BottomRight, "top_left": TopLeft} {
		if got, err := ParseCorner(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := ParseCorner("middle"); err == nil {
		t.Error("middle should be refused")
	}
}

func TestPositionEachCorner(t *testing.T) {
	// a 1920x1080 screen with a 40px taskbar on the bottom
	work := Rect{0, 0, 1920, 1040}
	cases := map[Corner][2]int{
		BottomRight: {1920 - 340 - 16, 1040 - 460 - 16},
		BottomLeft:  {16, 1040 - 460 - 16},
		TopRight:    {1920 - 340 - 16, 16},
		TopLeft:     {16, 16},
	}
	for c, want := range cases {
		x, y := Position(c, work, Width, Height, Margin)
		if x != want[0] || y != want[1] {
			t.Errorf("%s: got %d,%d want %v", c, x, y, want)
		}
	}
	// a taskbar on the left and a second monitor offset: work origin is not 0,0
	work = Rect{X: 48, Y: 0, W: 1872, H: 1080}
	if x, y := Position(TopLeft, work, Width, Height, Margin); x != 64 || y != 16 {
		t.Errorf("left taskbar: %d,%d", x, y)
	}
	if x, y := Position(BottomRight, Rect{-1920, 0, 1920, 1080}, Width, Height, Margin); x != -340-16 || y != 1080-460-16 {
		t.Errorf("monitor to the left: %d,%d", x, y)
	}
	if c, _ := ParseCorner(""); c != BottomRight {
		t.Error("default corner")
	}
}

func TestGeometryChecks(t *testing.T) {
	work := Rect{0, 0, 1920, 1040}
	if !(Geometry{100, 100, 340, 460}).Valid() || (Geometry{-32000, -32000, 160, 28}).Valid() || (Geometry{0, 0, 5000, 460}).Valid() {
		t.Error("Valid")
	}
	if !(Geometry{1500, 500, 340, 460}).Fits(work) {
		t.Error("on screen should fit")
	}
	if (Geometry{3000, 500, 340, 460}).Fits(work) || (Geometry{500, 2000, 340, 460}).Fits(work) || (Geometry{-900, 0, 340, 460}).Fits(work) {
		t.Error("off screen must not fit")
	}
}

func TestGeometryRoundTrip(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	if _, ok := LoadGeometry(); ok {
		t.Fatal("nothing saved yet")
	}
	if err := SaveGeometry(Geometry{12, 34, 340, 460}); err != nil {
		t.Fatal(err)
	}
	g, ok := LoadGeometry()
	if !ok || g != (Geometry{12, 34, 340, 460}) {
		t.Fatalf("%+v %v", g, ok)
	}
	if SaveGeometry(Geometry{0, 0, 1, 1}) == nil {
		t.Error("garbage accepted")
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("PADDOCK_HOME"), "widget.json")); err != nil {
		t.Error(err)
	}
	ForgetGeometry()
	if _, ok := LoadGeometry(); ok {
		t.Error("forgotten geometry came back")
	}
}

func fakeEnv(goos string, files []string, bins map[string]string, env map[string]string) Env {
	have := map[string]bool{}
	for _, f := range files {
		have[f] = true
	}
	return Env{GOOS: goos,
		Getenv: func(k string) string { return env[k] },
		Exists: func(p string) bool { return have[p] },
		LookPath: func(n string) (string, error) {
			if p, ok := bins[n]; ok {
				return p, nil
			}
			return "", errors.New("not found")
		}}
}

var winEnv = map[string]string{"ProgramFiles": `C:\Program Files`, "ProgramFiles(x86)": `C:\Program Files (x86)`, "LocalAppData": `C:\Users\u\AppData\Local`}

func TestCandidatesWindowsPrefersEdge(t *testing.T) {
	edge := `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	chrome := `C:\Users\u\AppData\Local\Google\Chrome\Application\chrome.exe`
	brave := `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`
	got := Candidates(fakeEnv("windows", []string{chrome, edge, brave}, nil, winEnv))
	if len(got) != 3 || got[0].Path != edge || got[1].Path != chrome || got[2].Path != brave {
		t.Fatalf("%+v", got)
	}
	got = Candidates(fakeEnv("windows", []string{chrome}, nil, winEnv))
	if len(got) != 1 || got[0].Name != "Google Chrome" {
		t.Fatalf("chrome only: %+v", got)
	}
	if len(Candidates(fakeEnv("windows", nil, nil, winEnv))) != 0 {
		t.Error("nothing installed")
	}
}

func TestChromiumArgs(t *testing.T) {
	a := ChromiumArgs("http://127.0.0.1:7878/widget?token=t", `C:\Users\u\.paddock\widget-profile`, 1564, 564, 340, 460)
	want := []string{"--app=http://127.0.0.1:7878/widget?token=t", "--window-size=340,460", "--window-position=1564,564",
		`--user-data-dir=C:\Users\u\.paddock\widget-profile`, "--no-first-run", "--no-default-browser-check"}
	for _, w := range want {
		found := false
		for _, g := range a {
			if g == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %q in %v", w, a)
		}
	}
	for _, g := range a {
		if strings.Contains(g, " ") && !strings.HasPrefix(g, "--user-data-dir=") && !strings.HasPrefix(g, "--app=") {
			t.Errorf("flag with a space needs care: %q", g)
		}
	}
}

func baseReq() Request {
	return Request{WidgetURL: "http://127.0.0.1:7878/widget?token=T", LaunchURL: "http://127.0.0.1:7878/widget/launch?token=T",
		Profile: "/home/u/.paddock/widget-profile", Corner: BottomRight, Work: Rect{0, 0, 1920, 1040}}
}

func TestPlanWindowsEdge(t *testing.T) {
	edge := `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	l := Plan(fakeEnv("windows", []string{edge}, nil, winEnv), baseReq())
	if l.Kind != KindChromium || l.Exe != edge || l.Browser != "Microsoft Edge" {
		t.Fatalf("%+v", l)
	}
	if l.Args[0] != "--app=http://127.0.0.1:7878/widget?token=T" || l.Args[1] != "--window-size=340,460" || l.Args[2] != "--window-position=1564,564" {
		t.Errorf("args: %v", l.Args)
	}
}

func TestPlanLinuxOrderAndCorner(t *testing.T) {
	e := fakeEnv("linux", nil, map[string]string{"chromium": "/usr/bin/chromium", "brave-browser": "/usr/bin/brave-browser", "google-chrome": "/usr/bin/google-chrome"}, nil)
	r := baseReq()
	r.Corner = TopLeft
	l := Plan(e, r)
	if l.Kind != KindChromium || l.Exe != "/usr/bin/google-chrome" || l.X != 16 || l.Y != 16 {
		t.Fatalf("%+v", l)
	}
	if !reflect.DeepEqual(l.Args[:3], []string{"--app=" + r.WidgetURL, "--window-size=340,460", "--window-position=16,16"}) {
		t.Errorf("%v", l.Args)
	}
	e = fakeEnv("linux", nil, map[string]string{"brave": "/opt/brave"}, nil)
	if l := Plan(e, baseReq()); l.Exe != "/opt/brave" || l.Browser != "Brave" {
		t.Errorf("brave: %+v", l)
	}
}

func TestPlanMacOpen(t *testing.T) {
	e := fakeEnv("darwin", []string{"/Applications/Brave Browser.app", "/Applications/Google Chrome.app"}, nil, nil)
	l := Plan(e, baseReq())
	if l.Kind != KindMacOpen || l.Exe != "open" || !reflect.DeepEqual(l.Args[:4], []string{"-na", "Google Chrome", "--args", "--app=" + baseReq().WidgetURL}) {
		t.Fatalf("%+v", l)
	}
	e = fakeEnv("darwin", []string{"/Applications/Brave Browser.app"}, nil, nil)
	if l := Plan(e, baseReq()); l.Args[1] != "Brave Browser" {
		t.Errorf("brave: %v", l.Args)
	}
}

func TestPlanPopupFallback(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		l := Plan(fakeEnv(goos, nil, nil, winEnv), baseReq())
		if l.Kind != KindPopup || len(l.Args) != 1 || l.Args[0] != baseReq().LaunchURL || !strings.Contains(l.Note, "default browser") {
			t.Errorf("%s: %+v", goos, l)
		}
	}
}

func TestPlanRemembersPositionOnlyWhenOnScreen(t *testing.T) {
	e := fakeEnv("linux", nil, map[string]string{"chromium": "/usr/bin/chromium"}, nil)
	r := baseReq()
	r.Saved = &Geometry{300, 200, 360, 480}
	l := Plan(e, r)
	if l.X != 300 || l.Y != 200 || l.W != 360 || l.H != 480 {
		t.Errorf("saved placement ignored: %+v", l)
	}
	r.Saved = &Geometry{9000, 200, 360, 480} // monitor unplugged
	if l := Plan(e, r); l.X != 1564 || l.W != 340 {
		t.Errorf("off-screen placement used: %+v", l)
	}
}

func TestParseScreenSizes(t *testing.T) {
	x := "Screen 0: minimum 320 x 200, current 2560 x 1440, maximum 16384 x 16384\nDP-1 connected primary"
	if r, ok := ParseXrandr(x); !ok || r != (Rect{0, 0, 2560, 1440}) {
		t.Errorf("xrandr: %+v %v", r, ok)
	}
	if _, ok := ParseXrandr("nothing here"); ok {
		t.Error("garbage xrandr")
	}
	if r, ok := ParseXdpyinfo("screen #0:\n  dimensions:    1600x900 pixels (423x238 millimeters)\n"); !ok || r != (Rect{0, 0, 1600, 900}) {
		t.Errorf("xdpyinfo: %+v %v", r, ok)
	}
	if _, ok := ParseXdpyinfo("nope"); ok {
		t.Error("garbage xdpyinfo")
	}
	if r, ok := ParseBounds("0, 0, 1440, 900\n"); !ok || r != (Rect{0, 0, 1440, 900}) {
		t.Errorf("bounds: %+v", r)
	}
	if _, ok := ParseBounds("1,2,3"); ok {
		t.Error("bad bounds")
	}
}
