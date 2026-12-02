package dash

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/store"
)

var t0 = time.Date(2026, 5, 4, 15, 0, 0, 0, time.Local)

func TestDeriveMood(t *testing.T) {
	ago := func(d time.Duration) time.Time { return t0.Add(-d) }
	cases := []struct {
		name string
		in   MoodInput
		want Mood
	}{
		{"armed and quiet", MoodInput{Armed: true}, MoodCalm},
		{"not armed", MoodInput{Armed: false}, MoodOff},
		{"paused", MoodInput{Armed: true, Paused: true}, MoodOff},
		{"off beats a fresh catch", MoodInput{Armed: false, LastReal: ago(time.Second)}, MoodOff},
		{"paused beats a fresh catch", MoodInput{Armed: true, Paused: true, LastReal: ago(time.Second)}, MoodOff},
		{"degraded", MoodInput{Armed: true, Degraded: true}, MoodDegraded},
		{"real catch just now", MoodInput{Armed: true, LastReal: ago(3 * time.Second)}, MoodCaught},
		{"real catch at 19s", MoodInput{Armed: true, LastReal: ago(19 * time.Second)}, MoodCaught},
		{"real catch at 20s settles", MoodInput{Armed: true, LastReal: ago(20 * time.Second)}, MoodAlert},
		{"real catch 59 min ago", MoodInput{Armed: true, LastReal: ago(59 * time.Minute)}, MoodAlert},
		{"real catch 61 min ago", MoodInput{Armed: true, LastReal: ago(61 * time.Minute)}, MoodCalm},
		{"alert beats degraded", MoodInput{Armed: true, Degraded: true, LastReal: ago(5 * time.Minute)}, MoodAlert},
		{"caught beats degraded", MoodInput{Armed: true, Degraded: true, LastReal: ago(time.Second)}, MoodCaught},
		{"old catch, degraded", MoodInput{Armed: true, Degraded: true, LastReal: ago(3 * time.Hour)}, MoodDegraded},
		{"drill just now stamps", MoodInput{Armed: true, LastDrill: ago(2 * time.Second)}, MoodCaught},
		{"drill 30s ago is calm", MoodInput{Armed: true, LastDrill: ago(30 * time.Second)}, MoodCalm},
		{"drill never makes it alert", MoodInput{Armed: true, LastDrill: ago(5 * time.Minute)}, MoodCalm},
		{"drill old, real 10min ago", MoodInput{Armed: true, LastDrill: ago(time.Hour), LastReal: ago(10 * time.Minute)}, MoodAlert},
		{"clock skew (future catch) counts as just now", MoodInput{Armed: true, LastReal: t0.Add(5 * time.Second)}, MoodCaught},
	}
	for _, c := range cases {
		c.in.Now = t0
		if got := DeriveMood(c.in); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func catchAt(id string, ago time.Duration, mod func(*event.Catch)) event.Catch {
	c := event.Catch{ID: id, Time: t0.Add(-ago), DecoyKind: "ssh", Severity: "high",
		Summary: "node read a decoy SSH key (zsh > npm > node)",
		Chain:   []event.Proc{{PID: 3, Name: "node"}, {PID: 2, Name: "npm", Cmdline: []string{"npm", "install", "left-padd"}}, {PID: 1, Name: "zsh"}}}
	if mod != nil {
		mod(&c)
	}
	return c
}

func TestBuildWidgetStatusEachMood(t *testing.T) {
	armed := StatusInfo{Armed: true, Version: "1.2"}
	in := func(info StatusInfo, cs ...event.Catch) widgetInputs {
		return widgetInputs{Info: info, Manifest: true, Decoys: 7, Catches: cs, Now: t0}
	}
	drill := func(c *event.Catch) { c.Simulated = true }
	learn := func(c *event.Catch) { c.Learning = true }

	calm := buildWidgetStatus(in(armed))
	if calm.Mood != MoodCalm || calm.Headline != "All quiet in the paddock." || calm.Fact != "7 decoys armed · 0 catches today" || calm.Last != nil {
		t.Errorf("calm: %+v", calm)
	}
	one := buildWidgetStatus(widgetInputs{Info: armed, Manifest: true, Decoys: 1, Now: t0})
	if one.Fact != "1 decoy armed · 0 catches today" {
		t.Errorf("singular: %q", one.Fact)
	}

	alert := buildWidgetStatus(in(armed, catchAt("c1", 10*time.Minute, nil)))
	if alert.Mood != MoodAlert || alert.Headline != "Something took the bait." || alert.CatchesToday != 1 || alert.Fact != "7 decoys armed · 1 catch today" {
		t.Errorf("alert: %+v", alert)
	}
	if alert.Last == nil || alert.Last.ID != "c1" || alert.Last.Simulated || alert.Last.KindLabel != "SSH key" {
		t.Fatalf("alert last: %+v", alert.Last)
	}
	if got := strings.Join(alert.Last.Chain, " > "); got != "zsh > npm install left-padd > node" {
		t.Errorf("chain line: %q", got)
	}

	caught := buildWidgetStatus(in(armed, catchAt("c2", 4*time.Second, nil)))
	if caught.Mood != MoodCaught || caught.Headline != "Caught red-handed." || caught.SettledMood != MoodAlert || caught.SettledHeadline != "Something took the bait." {
		t.Errorf("caught: %+v", caught)
	}

	dr := buildWidgetStatus(in(armed, catchAt("c3", 2*time.Second, drill)))
	if dr.Mood != MoodCaught || dr.Headline != "Drill caught. Good horse." || dr.SettledMood != MoodCalm || dr.CatchesToday != 0 || !dr.Last.Simulated {
		t.Errorf("drill: %+v", dr)
	}
	oldDrill := buildWidgetStatus(in(armed, catchAt("c4", 5*time.Minute, drill)))
	if oldDrill.Mood != MoodCalm || oldDrill.Last == nil || !oldDrill.Last.Simulated {
		t.Errorf("settled drill should be calm but still show the drill card: %+v", oldDrill)
	}

	quiet := buildWidgetStatus(in(armed, catchAt("c5", time.Minute, learn)))
	if quiet.Mood != MoodCalm || quiet.Last != nil || quiet.QuietReads != 1 || quiet.CatchesToday != 0 {
		t.Errorf("learning reads must stay quiet: %+v", quiet)
	}

	deg := buildWidgetStatus(in(StatusInfo{Armed: true, Degraded: "run as root"}))
	if deg.Mood != MoodDegraded || !deg.Degraded || !strings.Contains(deg.DegradedHint, "root/Administrator") || deg.Headline != "Guarding, but half-blind." {
		t.Errorf("degraded: %+v", deg)
	}

	paused := buildWidgetStatus(in(StatusInfo{Armed: true, Paused: true, Degraded: "x"}, catchAt("c6", time.Second, nil)))
	if paused.Mood != MoodOff || !paused.Paused || paused.Degraded || paused.Headline != "Standing down." || !strings.Contains(paused.Fact, "not watching") {
		t.Errorf("paused: %+v", paused)
	}
	unarmed := buildWidgetStatus(widgetInputs{Info: StatusInfo{}, Now: t0})
	if unarmed.Mood != MoodOff || unarmed.Armed || unarmed.Headline != "Not guarding yet." {
		t.Errorf("unarmed: %+v", unarmed)
	}

	// yesterday's catch is not "today"
	y := buildWidgetStatus(in(armed, catchAt("c7", 30*time.Hour, nil)))
	if y.CatchesToday != 0 || y.Mood != MoodCalm {
		t.Errorf("yesterday: %+v", y)
	}
}

func TestChainLabels(t *testing.T) {
	long := []event.Proc{{Name: "node"}, {Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}, {Name: "e"}, {Name: "init"}}
	got := chainLabels(long)
	if len(got) != 5 || got[0] != "…" || got[4] != "node" {
		t.Errorf("long chain: %v", got)
	}
	if l := procLabel(event.Proc{Name: "pip.exe", Cmdline: []string{"pip", "-q", "install", "--user", "evil"}}); l != "pip install --user" && l != "pip install evil" {
		// flags are skipped, so: pip install evil
		t.Errorf("pip label %q", l)
	}
	if l := procLabel(event.Proc{Exe: `C:\Tools\thing.exe`}); l != "thing" {
		t.Errorf("exe-only label %q", l)
	}
	if l := procLabel(event.Proc{PID: 42}); l != "pid 42" {
		t.Errorf("pid label %q", l)
	}
}

// ---- handler tests ----

type wfix struct {
	*fixture
	paused  atomic.Bool
	tests   atomic.Int32
	testErr error
}

func newWidgetFixture(t *testing.T) *wfix {
	t.Helper()
	t.Setenv("PADDOCK_HOME", t.TempDir())
	t.Setenv("PADDOCK_USERHOME", t.TempDir())
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Token = tok
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	m := event.Manifest{CreatedAt: time.Now(), Decoys: []event.Decoy{
		{ID: "d1", Kind: "ssh", Path: "/h/.ssh/id_ed25519_backup"}, {ID: "d2", Kind: "aws", Path: "/h/.aws/credentials"},
		{ID: "helper-deploy-1", Kind: "env", Path: "/h/deploy.sh"},
	}}
	w := &wfix{}
	h := New(Deps{
		Store:    st,
		Config:   func() config.Config { c, _ := config.Load(); return c },
		Manifest: func() (event.Manifest, error) { return m, nil },
		Status: func() StatusInfo {
			return StatusInfo{Armed: true, Version: "9.9", Paused: w.paused.Load()}
		},
		SetArmed: func(a bool) error { w.paused.Store(!a); return nil },
		Test: func(ctx context.Context) (event.Catch, error) {
			w.tests.Add(1)
			if w.testErr != nil {
				return event.Catch{}, w.testErr
			}
			return st.Append(event.Catch{DecoyKind: "ssh", Severity: "high", Simulated: true, Summary: "the drill", Time: time.Now(),
				Chain: []event.Proc{{PID: 9, Name: "paddock"}}})
		},
		Version: "9.9",
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	w.fixture = &fixture{srv, st, &http.Client{Jar: jar}}
	return w
}

func (f *wfix) postJSON(t *testing.T, path, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	r, err := f.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r, string(b)
}

func TestWidgetPageTokenAndCSP(t *testing.T) {
	f := newWidgetFixture(t)
	if r, _ := f.get(t, "/widget"); r.StatusCode != 401 {
		t.Fatalf("no cookie: %d", r.StatusCode)
	}
	nr := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, _ := nr.Get(f.srv.URL + "/widget?token=" + tok)
	if r.StatusCode != 303 || r.Header.Get("Location") != "/widget" {
		t.Fatalf("token redirect must keep the path: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if r, _ := nr.Get(f.srv.URL + "/widget?token=nope"); r.StatusCode != 401 {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	f.login(t)

	r2, html := f.get(t, "/widget")
	if r2.StatusCode != 200 || !strings.Contains(r2.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("widget: %d %s", r2.StatusCode, r2.Header.Get("Content-Type"))
	}
	csp := r2.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP must stay strict: %s", csp)
	}
	if !strings.Contains(html, "<title>Paddock</title>") || !strings.Contains(html, `src="/widget.js"`) || !strings.Contains(html, `href="/widget.css"`) {
		t.Errorf("widget.html shape: %.300s", html)
	}
	// no inline script, no inline style attributes, no external URLs
	if regexp.MustCompile(`(?i)<script(\s[^>]*)?>[^<]`).MatchString(html) {
		t.Error("inline script in widget.html")
	}
	if regexp.MustCompile(`(?i)\sstyle\s*=`).MatchString(html) || regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(html) {
		t.Error("inline style/handler in widget.html")
	}
	if regexp.MustCompile(`(?i)(src|href)\s*=\s*"(https?:)?//`).MatchString(html) {
		t.Error("external reference in widget.html")
	}
	for _, p := range []string{"/widget.js", "/widget.css", "/widget/art.js", "/widget/launch", "/widget-launch.js"} {
		if r, b := f.get(t, p); r.StatusCode != 200 || len(b) < 50 {
			t.Errorf("%s: %d (%d bytes)", p, r.StatusCode, len(b))
		}
	}
	for _, p := range []string{"/widget.js", "/widget/art.js"} {
		_, js := f.get(t, p)
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			if strings.Contains(js, bad) {
				t.Errorf("%s uses %s: thief-controlled strings must go in through textContent", p, bad)
			}
		}
		if regexp.MustCompile(`(?i)(fetch|XMLHttpRequest|WebSocket|importScripts)\s*\(?\s*['"]?https?:`).MatchString(js) {
			t.Errorf("%s reaches out to the network", p)
		}
	}
	if !strings.Contains(html, `src="/widget/art.js"`) {
		t.Error("widget.html does not load the art")
	}
	if r, _ := f.get(t, "/api/widget/horse"); r.StatusCode == 200 {
		t.Error("the sprite endpoint is gone: the art ships as /widget/art.js")
	}
	_, css := f.get(t, "/widget.css")
	if regexp.MustCompile(`(?i)url\(\s*['"]?https?:`).MatchString(css) || strings.Contains(css, "@import") {
		t.Error("widget.css reaches out to the network")
	}
	// the Host header is still checked
	req, _ := http.NewRequest("GET", f.srv.URL+"/widget", nil)
	req.Host = "evil.example.com"
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 403 {
		t.Errorf("rebinding host: %d", r.StatusCode)
	}
}

func TestWidgetStatusPayload(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	r, body := f.get(t, "/api/widget/status")
	if r.StatusCode != 200 {
		t.Fatal(r.StatusCode, body)
	}
	var ws WidgetStatus
	if err := json.Unmarshal([]byte(body), &ws); err != nil {
		t.Fatal(err)
	}
	if ws.Mood != MoodCalm || ws.Decoys != 2 || !ws.Armed || ws.Last != nil || ws.Version != "9.9" || !ws.Prefs.CanAct || ws.Prefs.Corner != "br" || !ws.Prefs.Topmost {
		t.Errorf("fresh: %+v", ws)
	}
	var raw map[string]any
	json.Unmarshal([]byte(body), &raw)
	for _, k := range []string{"mood", "armed", "paused", "degraded", "decoys", "catches_today", "headline", "fact", "version", "now", "prefs"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("payload lacks %q: %s", k, body)
		}
	}
	if _, ok := raw["last"]; ok {
		t.Error("last must be absent with no catches")
	}
	// a hostile process name stays data
	f.st.Append(event.Catch{DecoyKind: "env", Severity: "high", Summary: "x", Time: time.Now(),
		Chain: []event.Proc{{PID: 1, Name: `<img src=x onerror=alert(1)>`}}})
	_, body = f.get(t, "/api/widget/status")
	json.Unmarshal([]byte(body), &ws)
	if ws.Mood != MoodCaught || ws.Last == nil || ws.Last.Chain[0] != `<img src=x onerror=alert(1)>` {
		t.Errorf("caught: %+v", ws)
	}
}

func TestWidgetPostsNeedSameOriginAndToken(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	for _, p := range []string{"/api/widget/test", "/api/widget/arm", "/api/widget/settings", "/api/widget/geometry"} {
		if r, _ := f.postJSON(t, p, `{}`, map[string]string{"Origin": "http://evil.example"}); r.StatusCode != 403 {
			t.Errorf("%s cross-origin: %d", p, r.StatusCode)
		}
		if r, _ := f.postJSON(t, p, `{}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.StatusCode != 403 {
			t.Errorf("%s cross-site: %d", p, r.StatusCode)
		}
		if r, _ := f.postJSON(t, p, `{}`, nil); r.StatusCode != 403 {
			t.Errorf("%s no origin: %d", p, r.StatusCode)
		}
		req, _ := http.NewRequest("POST", f.srv.URL+p, strings.NewReader(`{}`))
		req.Header.Set("Origin", f.srv.URL)
		req.Header.Set("Content-Type", "application/json")
		if r, _ := http.DefaultClient.Do(req); r.StatusCode != 401 { // no cookie
			t.Errorf("%s unauthenticated: %d", p, r.StatusCode)
		}
	}
	if f.tests.Load() != 0 || f.paused.Load() {
		t.Fatal("a refused request still acted")
	}
	// GET is not allowed on the actions
	if r, _ := f.get(t, "/api/widget/test"); r.StatusCode == 200 {
		t.Errorf("GET test: %d", r.StatusCode)
	}
}

func TestWidgetTestAndArm(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	ok := map[string]string{"Origin": f.srv.URL}

	r, body := f.postJSON(t, "/api/widget/test", `{}`, ok)
	if r.StatusCode != 200 || f.tests.Load() != 1 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("test: %d %s", r.StatusCode, body)
	}
	_, sb := f.get(t, "/api/widget/status")
	var ws WidgetStatus
	json.Unmarshal([]byte(sb), &ws)
	if ws.Mood != MoodCaught || ws.Last == nil || !ws.Last.Simulated || ws.Headline != "Drill caught. Good horse." {
		t.Errorf("after test: %+v", ws)
	}
	testLast = time.Time{} // lift the 3 s rate limit for the next call

	// disarm
	if r, _ := f.postJSON(t, "/api/widget/arm", `{}`, ok); r.StatusCode != 400 {
		t.Errorf("arm without a value: %d", r.StatusCode)
	}
	if r, _ := f.postJSON(t, "/api/widget/arm", `{"armed":false}`, map[string]string{"Origin": f.srv.URL, "Content-Type": "text/plain"}); r.StatusCode != 415 {
		t.Errorf("arm wrong content type: %d", r.StatusCode)
	}
	r, body = f.postJSON(t, "/api/widget/arm", `{"armed":false}`, ok)
	json.Unmarshal([]byte(body), &ws)
	if r.StatusCode != 200 || !f.paused.Load() || ws.Mood != MoodOff || !ws.Paused || ws.Headline != "Standing down." {
		t.Errorf("disarm: %d %+v", r.StatusCode, ws)
	}
	if r, _ := f.postJSON(t, "/api/widget/test", `{}`, ok); r.StatusCode != 409 {
		t.Errorf("test while stood down: %d", r.StatusCode)
	}
	r, body = f.postJSON(t, "/api/widget/arm", `{"armed":true}`, ok)
	json.Unmarshal([]byte(body), &ws)
	if r.StatusCode != 200 || f.paused.Load() || ws.Paused || ws.Mood == MoodOff {
		t.Errorf("re-arm: %d %+v", r.StatusCode, ws)
	}
	// a failing drill is a 502 with the reason
	f.testErr = errors.New("the thief tripped")
	if r, b := f.postJSON(t, "/api/widget/test", `{}`, ok); r.StatusCode != 502 || !strings.Contains(b, "tripped") {
		t.Errorf("failing test: %d %s", r.StatusCode, b)
	}
}

func TestWidgetWithoutGuardIs501(t *testing.T) {
	f := newFixture(t) // the plain fixture has no Test/SetArmed
	f.login(t)
	for _, c := range []struct{ p, body string }{{"/api/widget/test", `{}`}, {"/api/widget/arm", `{"armed":true}`}} {
		req, _ := http.NewRequest("POST", f.srv.URL+c.p, strings.NewReader(c.body))
		req.Header.Set("Origin", f.srv.URL)
		req.Header.Set("Content-Type", "application/json")
		r, _ := f.cl.Do(req)
		if r.StatusCode != 501 {
			t.Errorf("%s: %d", c.p, r.StatusCode)
		}
	}
	_, sb := f.get(t, "/api/widget/status")
	var ws WidgetStatus
	json.Unmarshal([]byte(sb), &ws)
	if ws.Prefs.CanAct {
		t.Error("can_act must be false without a guard")
	}
}

func TestWidgetSettingsAndGeometry(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	ok := map[string]string{"Origin": f.srv.URL}
	if r, _ := f.postJSON(t, "/api/widget/settings", `{"corner":"middle"}`, ok); r.StatusCode != 400 {
		t.Errorf("bad corner: %d", r.StatusCode)
	}
	r, body := f.postJSON(t, "/api/widget/settings", `{"corner":"tl","topmost":false,"at_login":true}`, ok)
	if r.StatusCode != 200 {
		t.Fatal(r.StatusCode, body)
	}
	cfg, _ := config.Load()
	if cfg.WidgetCorner != "tl" || cfg.WidgetTopmost || !cfg.WidgetAtLogin {
		t.Errorf("config: %+v", cfg)
	}
	var ws WidgetStatus
	json.Unmarshal([]byte(body), &ws)
	if ws.Prefs.Corner != "tl" || ws.Prefs.Topmost || !ws.Prefs.AtLogin {
		t.Errorf("prefs echo: %+v", ws.Prefs)
	}
	if r, _ := f.postJSON(t, "/api/widget/geometry", `{"x":10,"y":20,"w":340,"h":460}`, ok); r.StatusCode != 204 {
		t.Errorf("geometry: %d", r.StatusCode)
	}
	if r, _ := f.postJSON(t, "/api/widget/geometry", `{"x":-32000,"y":-32000,"w":160,"h":28}`, ok); r.StatusCode != 400 {
		t.Errorf("minimised geometry must be refused: %d", r.StatusCode)
	}
}

// A page served by a process with no guard in it (first run) says so and
// can start setup; one served by the guard cannot (the native window or the
// CLI does the upgrade instead).
func TestWidgetSetupEndpoint(t *testing.T) {
	t.Setenv("PADDOCK_HOME", t.TempDir())
	t.Setenv("PADDOCK_USERHOME", t.TempDir())
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Token = tok
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	var asked []bool
	state, reason := "", ""
	h := New(Deps{
		Store:    st,
		Config:   func() config.Config { c, _ := config.Load(); return c },
		Manifest: func() (event.Manifest, error) { return event.Manifest{}, errors.New("not armed") },
		Setup: func(limited bool) error {
			if state == "running" {
				return errors.New("setup is already running")
			}
			asked = append(asked, limited)
			state = "running"
			return nil
		},
		SetupState: func() (string, string) { return state, reason },
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	f := &wfix{fixture: &fixture{srv, st, &http.Client{Jar: jar}}}
	f.login(t)
	ok := map[string]string{"Origin": srv.URL}

	var ws WidgetStatus
	_, body := f.get(t, "/api/widget/status")
	if err := json.Unmarshal([]byte(body), &ws); err != nil {
		t.Fatal(err)
	}
	if ws.Guard || ws.Planted || !ws.CanSetup || ws.SetupState != "" || ws.OS == "" {
		t.Fatalf("first-run status: %+v", ws)
	}
	// no cross-origin setup, and JSON only
	if r, _ := f.postJSON(t, "/api/widget/setup", `{}`, map[string]string{"Origin": "http://evil.example"}); r.StatusCode != 403 {
		t.Errorf("cross-origin setup: %d", r.StatusCode)
	}
	if r, _ := f.postJSON(t, "/api/widget/setup", `{"limited":true}`, ok); r.StatusCode != 202 {
		t.Fatalf("setup: %d", r.StatusCode)
	}
	if len(asked) != 1 || !asked[0] {
		t.Fatalf("setup was not asked for limited mode: %v", asked)
	}
	if r, _ := f.postJSON(t, "/api/widget/setup", `{}`, ok); r.StatusCode != 409 {
		t.Errorf("second setup while one runs: %d", r.StatusCode)
	}
	state, reason = "failed", "Permission wasn’t given, so nothing was started."
	_, body = f.get(t, "/api/widget/status")
	_ = json.Unmarshal([]byte(body), &ws)
	if ws.SetupState != "failed" || !strings.Contains(ws.SetupError, "Permission") {
		t.Errorf("failed state not reported: %+v", ws)
	}
}

func TestWidgetSetupUnavailableFromTheGuard(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	if r, _ := f.postJSON(t, "/api/widget/setup", `{}`, map[string]string{"Origin": f.srv.URL}); r.StatusCode != 501 {
		t.Errorf("setup from a guard-served page: %d", r.StatusCode)
	}
	var ws WidgetStatus
	_, body := f.get(t, "/api/widget/status")
	_ = json.Unmarshal([]byte(body), &ws)
	if !ws.Guard || !ws.Planted || ws.CanSetup {
		t.Errorf("guard status: guard=%v planted=%v can_setup=%v", ws.Guard, ws.Planted, ws.CanSetup)
	}
}

// The history sheet lists real catches and drills, newest first, and leaves
// out quiet learning-mode reads.
func TestWidgetHistory(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	now := time.Now()
	for i, c := range []event.Catch{
		{ID: "c_old", Time: now.Add(-2 * time.Hour), DecoyKind: event.KindSSH, Severity: "high", Chain: []event.Proc{{Name: "node"}, {Name: "npm"}}},
		{ID: "c_quiet", Time: now.Add(-time.Hour), DecoyKind: event.KindAWS, Severity: "low", Learning: true},
		{ID: "c_drill", Time: now.Add(-time.Minute), DecoyKind: event.KindEnv, Severity: "low", Simulated: true},
	} {
		if _, err := f.st.Append(c); err != nil {
			t.Fatal(i, err)
		}
	}
	r, body := f.get(t, "/api/widget/history")
	if r.StatusCode != 200 {
		t.Fatal(r.StatusCode, body)
	}
	var rows []widgetLast
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatal(err, body)
	}
	if len(rows) != 2 || rows[0].ID != "c_drill" || rows[1].ID != "c_old" || !rows[0].Simulated {
		t.Fatalf("history: %+v", rows)
	}
	if got := rows[1].Chain; len(got) != 2 || got[1] != "node" {
		t.Errorf("chain is outermost-first, reader last: %v", got)
	}
}

func TestWidgetNotificationsSetting(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	if r, b := f.postJSON(t, "/api/widget/settings", `{"quiet":true}`, map[string]string{"Origin": f.srv.URL}); r.StatusCode != 200 || !strings.Contains(b, `"quiet":true`) {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	if cfg, _ := config.Load(); !cfg.Quiet {
		t.Error("quiet was not saved")
	}
}

// The Paddock mark is the site's favicon, under both names.
func TestFaviconIsTheMark(t *testing.T) {
	f := newWidgetFixture(t)
	f.login(t)
	for _, p := range []string{"/favicon.svg", "/horse.svg"} {
		r, body := f.get(t, p)
		if r.StatusCode != 200 || !strings.Contains(body, `fill="#0e0c0a"`) || !strings.Contains(body, `fill="#ece6da"`) {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
}

// The widget's bar chart: decoy reads per local day for the last seven days,
// oldest first, counting real catches, drills and quiet reads alike.
func TestWidgetActivityByDay(t *testing.T) {
	loc := time.FixedZone("test", 2*3600)
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, loc)
	at := func(daysAgo, hour int) time.Time { return time.Date(2026, 12, 2-daysAgo, hour, 0, 0, 0, loc) }
	ws := buildWidgetStatus(widgetInputs{
		Info:     StatusInfo{Armed: true},
		Manifest: true,
		Decoys:   5,
		Now:      now,
		Catches: []event.Catch{
			{ID: "a", Time: at(0, 9), Severity: "high"},
			{ID: "b", Time: at(0, 1), Simulated: true},
			{ID: "c", Time: at(1, 23), Learning: true},
			{ID: "d", Time: at(6, 0)},
			{ID: "e", Time: at(7, 23)},               // eight days back: off the chart
			{ID: "f", Time: at(0, 9).UTC()},          // same instant as "a", in another zone
			{ID: "g", Time: now.Add(48 * time.Hour)}, // a clock that jumped: ignored
		},
	})
	want := []int{1, 0, 0, 0, 0, 1, 3}
	if len(ws.Activity) != len(want) {
		t.Fatalf("activity: %v", ws.Activity)
	}
	for i := range want {
		if ws.Activity[i] != want[i] {
			t.Fatalf("activity = %v, want %v", ws.Activity, want)
		}
	}
}
