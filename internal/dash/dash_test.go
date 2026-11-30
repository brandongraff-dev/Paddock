package dash

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/store"
)

const tok = "testtoken123"

type fixture struct {
	srv *httptest.Server
	st  *store.Store
	cl  *http.Client
}

func newFixture(t *testing.T) *fixture {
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
		{ID: "d1", Kind: "ssh", Path: "/h/.ssh/id_ed25519_backup", Token: "secret-marker", SHA256: "x"},
		{ID: "helper-deploy-1", Kind: "env", Path: "/h/deploy.sh"},
	}}
	h := New(Deps{
		Store:    st,
		Config:   func() config.Config { c, _ := config.Load(); return c },
		Manifest: func() (event.Manifest, error) { return m, nil },
		Status: func() StatusInfo {
			return StatusInfo{Armed: true, Watcher: "poll", Degraded: "run as root", Version: "9.9"}
		},
		Cast:    func(id string, w io.Writer) error { _, err := io.WriteString(w, `{"version":2}`); return err },
		Version: "9.9",
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &fixture{srv, st, &http.Client{Jar: jar}}
}

func (f *fixture) login(t *testing.T) {
	t.Helper()
	r, err := f.cl.Get(f.srv.URL + "/?token=" + tok)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
}

func (f *fixture) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	r, err := f.cl.Get(f.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r, string(b)
}

func (f *fixture) seed(t *testing.T) event.Catch {
	c, err := f.st.Append(event.Catch{DecoyKind: "ssh", DecoyPath: "/h/.ssh/id_ed25519_backup", Severity: "high",
		Summary: "node read a decoy SSH key <script>alert(1)</script>", Simulated: true,
		Chain: []event.Proc{{PID: 2, Name: "node"}, {PID: 1, Name: "npm"}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTokenFlow(t *testing.T) {
	f := newFixture(t)
	if r, _ := f.get(t, "/api/status"); r.StatusCode != 401 {
		t.Fatalf("no cookie: %d", r.StatusCode)
	}
	nr := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, _ := nr.Get(f.srv.URL + "/?token=wrong")
	if r.StatusCode != 401 {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	r, _ = nr.Get(f.srv.URL + "/?token=" + tok + "&x=1")
	if r.StatusCode != 303 || r.Header.Get("Location") != "/?x=1" {
		t.Fatalf("redirect: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	var ck *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == cookieName {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", ck)
	}
	f.login(t)
	r2, body := f.get(t, "/")
	if r2.StatusCode != 200 || !strings.Contains(body, "/app.js") {
		t.Fatalf("index: %d", r2.StatusCode)
	}
	// header token works too
	req, _ := http.NewRequest("GET", f.srv.URL+"/api/status", nil)
	req.Header.Set("X-Paddock-Token", tok)
	rr, _ := http.DefaultClient.Do(req)
	if rr.StatusCode != 200 {
		t.Fatalf("header auth: %d", rr.StatusCode)
	}
}

func TestHostHeaderRejected(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	for _, host := range []string{"evil.example.com", "evil.example.com:7878", "127.0.0.1.evil.com", "10.0.0.5"} {
		req, _ := http.NewRequest("GET", f.srv.URL+"/api/status?token="+tok, nil)
		req.Host = host
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != 403 {
			t.Errorf("host %q: %d", host, r.StatusCode)
		}
	}
	req, _ := http.NewRequest("GET", f.srv.URL+"/api/status", nil)
	req.Host = "localhost:7878"
	req.Header.Set("X-Paddock-Token", tok)
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 200 {
		t.Errorf("localhost host: %d", r.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	r, _ := f.get(t, "/")
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("csp: %q", csp)
	}
	if r.Header.Get("X-Frame-Options") != "DENY" || r.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("frame/cors headers")
	}
	_, idx := f.get(t, "/")
	if strings.Contains(idx, "<script>") || strings.Contains(strings.ReplaceAll(idx, `<script src="/app.js">`, ""), "onclick") {
		t.Error("inline script in index")
	}
	_, js := f.get(t, "/app.js")
	if strings.Contains(js, "innerHTML") && !strings.Contains(js, "never innerHTML") {
		t.Error("innerHTML in app.js")
	}
	if strings.Contains(strings.ReplaceAll(js, "never innerHTML", ""), "innerHTML") {
		t.Error("app.js uses innerHTML")
	}
}

func TestAPIShapes(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	c := f.seed(t)
	f.st.SaveSession(event.Session{ID: "s1", CatchID: c.ID, Service: "ssh", Remote: "127.0.0.1:1", Started: time.Now(), Frames: []event.Frame{{T: 0, Dir: "out", Data: "hi"}}})

	var st struct {
		Status    StatusInfo     `json:"status"`
		Decoys    int            `json:"decoys"`
		Integrity map[string]any `json:"integrity"`
	}
	_, b := f.get(t, "/api/status")
	json.Unmarshal([]byte(b), &st)
	if !st.Status.Armed || st.Decoys != 1 || st.Integrity["ok"] != true || st.Status.Version != "9.9" {
		t.Errorf("status: %s", b)
	}
	if strings.Contains(b, tok) {
		t.Error("status leaks token")
	}
	var list []event.Catch
	_, b = f.get(t, "/api/catches")
	json.Unmarshal([]byte(b), &list)
	if len(list) != 1 || list[0].ID != c.ID {
		t.Errorf("catches: %s", b)
	}
	var det struct {
		Catch    event.Catch   `json:"catch"`
		Sessions []sessionInfo `json:"sessions"`
	}
	_, b = f.get(t, "/api/catches/"+c.ID)
	json.Unmarshal([]byte(b), &det)
	if det.Catch.ID != c.ID || len(det.Sessions) != 1 || det.Sessions[0].Frames != 1 {
		t.Errorf("detail: %s", b)
	}
	if r, _ := f.get(t, "/api/catches/c_nope"); r.StatusCode != 404 {
		t.Error("missing catch should 404")
	}
	r, b := f.get(t, "/api/catches/"+c.ID+"/card.svg")
	if r.Header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(b, "<svg") || strings.Contains(b, "<script>alert") {
		t.Errorf("card.svg: %s", r.Header.Get("Content-Type"))
	}
	if r, b = f.get(t, "/api/catches/"+c.ID+"/card.html"); !strings.Contains(b, "<svg") || !strings.Contains(r.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Error("card.html")
	}
	_, b = f.get(t, "/api/catches/"+c.ID+"/export")
	if !strings.Contains(b, `"report"`) || !strings.Contains(b, c.Hash) {
		t.Errorf("export: %.200s", b)
	}
	_, b = f.get(t, "/api/sessions")
	if !strings.Contains(b, `"s1"`) || strings.Contains(b, `"data"`) {
		t.Errorf("sessions: %s", b)
	}
	_, b = f.get(t, "/api/sessions/s1")
	if !strings.Contains(b, `"hi"`) {
		t.Errorf("session: %s", b)
	}
	r, b = f.get(t, "/api/sessions/s1.cast")
	if b != `{"version":2}` || !strings.Contains(r.Header.Get("Content-Disposition"), "s1.cast") {
		t.Errorf("cast: %q", b)
	}
	_, b = f.get(t, "/api/settings")
	if strings.Contains(b, "helper-") || strings.Contains(b, "secret-marker") || !strings.Contains(b, "id_ed25519_backup") {
		t.Errorf("settings leaks or misses: %s", b)
	}
}

func post(t *testing.T, f *fixture, body string, hdr map[string]string) *http.Response {
	req, _ := http.NewRequest("POST", f.srv.URL+"/api/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	r, err := f.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r
}

func TestCSRF(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	body := `{"quiet":true,"ignore":["a","a"," b "]}`
	if r := post(t, f, body, map[string]string{"Origin": "http://evil.example"}); r.StatusCode != 403 {
		t.Errorf("cross-origin: %d", r.StatusCode)
	}
	if r := post(t, f, body, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.StatusCode != 403 {
		t.Errorf("cross-site: %d", r.StatusCode)
	}
	if r := post(t, f, body, nil); r.StatusCode != 403 {
		t.Errorf("no origin/header: %d", r.StatusCode)
	}
	// unauthenticated client
	req, _ := http.NewRequest("POST", f.srv.URL+"/api/settings", strings.NewReader(body))
	req.Header.Set("Origin", f.srv.URL)
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 401 {
		t.Errorf("unauth post: %d", r.StatusCode)
	}
	if r := post(t, f, body, map[string]string{"Origin": f.srv.URL}); r.StatusCode != 200 {
		t.Errorf("same-origin: %d", r.StatusCode)
	}
	if r := post(t, f, `{"webhook_url":"ftp://x"}`, map[string]string{"Origin": f.srv.URL}); r.StatusCode != 400 {
		t.Errorf("bad webhook: %d", r.StatusCode)
	}
	_, b := f.get(t, "/api/settings")
	var v settingsView
	json.Unmarshal([]byte(b), &v)
	if len(v.Ignore) != 2 || v.Ignore[1] != "b" {
		t.Errorf("ignore not cleaned/saved: %s", b)
	}
	cfg, _ := config.Load()
	if !cfg.Quiet {
		t.Error("config not persisted")
	}
}

func TestSSE(t *testing.T) {
	f := newFixture(t)
	f.login(t)
	u, _ := url.Parse(f.srv.URL)
	req, _ := http.NewRequest("GET", f.srv.URL+"/api/stream", nil)
	for _, c := range f.cl.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(r.Body)
	for { // wait for hello so subscription exists
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(l, ": hello") {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	c := f.seed(t)
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(l, "data: ") {
			if !strings.Contains(l, c.ID) {
				t.Fatalf("wrong event: %s", l)
			}
			return
		}
	}
}

func TestServeLoopbackOnly(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.168.1.5:7878", "example.com:80", "nonsense"} {
		if err := Serve(context.Background(), a, http.NotFoundHandler()); err == nil {
			t.Errorf("Serve(%q) should refuse", a)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, "127.0.0.1:0", http.NotFoundHandler()) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
