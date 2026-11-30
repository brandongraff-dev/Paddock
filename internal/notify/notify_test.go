package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func sample(t *testing.T) event.Catch {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PADDOCK_USERHOME", home)
	return event.Catch{
		ID: "c-abc123", Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		DecoyPath: home + "/.aws/credentials", DecoyKind: event.KindAWS, Severity: event.SevHigh,
		Chain: []event.Proc{
			{Name: "node", Cmdline: []string{"/usr/bin/node", "evil.js"}, User: "mallory"},
			{Name: "npm", Cmdline: []string{"npm", "install", "some-package"}, User: "mallory"},
			{Name: "zsh", Cmdline: []string{"zsh"}},
		},
		Summary: "node read a decoy credential (npm install some-package) in " + home + " as mallory",
	}
}

func TestWebhookFlavours(t *testing.T) {
	c := sample(t)
	for _, tc := range []struct{ path, key string }{
		{"/api/webhooks/1/x", "content"},
		{"/services/T/B/x", "text"},
		{"/hook", "catch"},
	} {
		var got map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &got); err != nil {
				t.Error(err)
			}
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("bad content type")
			}
		}))
		if err := Webhook(srv.URL+tc.path, c); err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		srv.Close()
		if _, ok := got[tc.key]; !ok {
			t.Errorf("%s: missing key %q in %v", tc.path, tc.key, got)
		}
		raw, _ := json.Marshal(got)
		s := string(raw)
		for _, bad := range []string{"mallory", "PADDOCK", c.DecoyPath} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: leaked %q: %s", tc.path, bad, s)
			}
		}
		if !strings.Contains(s, "zsh") || !strings.Contains(s, "node evil.js") || !strings.Contains(s, "c-abc123") {
			t.Errorf("%s: missing chain/id: %s", tc.path, s)
		}
	}
}

func TestFlavourDetection(t *testing.T) {
	for u, want := range map[string]string{
		"https://discord.com/api/webhooks/1/a": flavDiscord,
		"https://hooks.slack.com/services/a":   flavSlack,
		"https://example.com/hook":             flavGeneric,
		"https://evil.com/api/webhooks/1":      flavGeneric,
	} {
		p, _ := parseURL(u)
		if got := flavourOf(p); got != want {
			t.Errorf("%s: got %s want %s", u, got, want)
		}
	}
}

func TestWebhookRules(t *testing.T) {
	c := sample(t)
	err := Webhook("http://example.com/secret-token-123", c)
	if err == nil || strings.Contains(err.Error(), "secret-token-123") {
		t.Errorf("http remote must be refused without echoing url: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	if err := Webhook(srv.URL+"/tok-xyz", c); err == nil || strings.Contains(err.Error(), "tok-xyz") {
		t.Errorf("want HTTP 500 error without url, got %v", err)
	}
	if err := Webhook("http://127.0.0.1:1/tok-xyz", c); err == nil || strings.Contains(err.Error(), "tok-xyz") {
		t.Errorf("connection error must not leak url: %v", err)
	}
}

func TestTerminal(t *testing.T) {
	c := sample(t)
	var b bytes.Buffer
	Terminal(&b, c, false)
	out := b.String()
	if strings.Contains(out, "\x1b") {
		t.Error("color=false emitted escapes")
	}
	for _, s := range []string{"CAUGHT", "c-abc123", "zsh", "npm install some-package", "node evil.js", "~/.aws/credentials", "[HIGH]"} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in\n%s", s, out)
		}
	}
	if strings.Index(out, "zsh") > strings.Index(out, "node evil.js") {
		t.Error("chain should read root first")
	}
	if n := strings.Count(out, "\n"); n > 18 {
		t.Errorf("%d lines", n)
	}
	for _, r := range out {
		if r > 127 {
			t.Fatalf("non-ascii %q", r)
		}
	}
	b.Reset()
	Terminal(&b, c, true)
	if !strings.Contains(b.String(), "\x1b[31m") {
		t.Error("high severity should be red")
	}
}

func TestTerminalDrillAndHostile(t *testing.T) {
	c := sample(t)
	c.Simulated = true
	c.Chain[0].Cmdline = []string{"x\x1b[2J\x1b]0;pwned\x07"}
	for i := 0; i < 10; i++ {
		c.Chain = append(c.Chain, event.Proc{Name: "p"})
	}
	var b bytes.Buffer
	Terminal(&b, c, false)
	out := b.String()
	if !strings.Contains(out, "(drill: nothing real was touched)") {
		t.Error("missing drill note")
	}
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Error("terminal escape injection")
	}
	if n := strings.Count(out, "\n"); n > 18 {
		t.Errorf("%d lines", n)
	}
	b.Reset()
	Terminal(&b, event.Catch{}, false) // must not panic
	if b.Len() == 0 {
		t.Error("empty output")
	}
}

func TestHorse(t *testing.T) {
	for _, m := range []string{"calm", "alert", "caught", "neigh", "bogus"} {
		var b bytes.Buffer
		Horse(&b, m)
		if b.Len() == 0 {
			t.Errorf("%s empty", m)
		}
	}
}

func TestBuilders(t *testing.T) {
	evil := `a"; do shell script "rm -rf ~" --'` + "\n"
	script := macScript(evil, evil)
	if strings.Count(script, `"`)-strings.Count(script, `\"`) != 4 {
		t.Errorf("unescaped quote in %s", script)
	}
	if got := appleEscape(`a\"b`); got != `a\\\"b` {
		t.Errorf("appleEscape = %s", got)
	}
	if got := psQuote("it's ’x"); got != "'it''s ’’x'" {
		t.Errorf("psQuote = %s", got)
	}
	_, args := linuxArgs("-t", "b")
	if args[len(args)-3] != "--" || args[len(args)-2] != "-t" {
		t.Errorf("linux args %v", args)
	}
	n, a := winToastArgs("t'; calc; '", "b")
	if n != "powershell.exe" || !strings.Contains(a[len(a)-1], `'t''; calc; '''`) {
		t.Errorf("toast script: %v", a)
	}
	if clean("a\nb\x1bc", 10) != "a b c" {
		t.Errorf("clean = %q", clean("a\nb\x1bc", 10))
	}
}

func TestDesktopDispatchAndRateLimit(t *testing.T) {
	var calls []string
	old := runCmd
	defer func() { runCmd = old }()
	runCmd = func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name)
		if name == "powershell.exe" {
			return errors.New("nope")
		}
		return nil
	}
	ctx := context.Background()
	for goos, want := range map[string]string{"linux": "notify-send", "darwin": "osascript"} {
		calls = nil
		if err := desktopOn(ctx, goos, "t", "b"); err != nil || len(calls) != 1 || calls[0] != want {
			t.Errorf("%s: %v %v", goos, err, calls)
		}
	}
	calls = nil
	if err := desktopOn(ctx, "windows", "t", "b"); err != nil || len(calls) != 2 || calls[1] != "msg.exe" {
		t.Errorf("windows fallback: %v %v", err, calls)
	}
	rateMu.Lock()
	lastShow = time.Now()
	rateMu.Unlock()
	if err := Desktop("t", "b"); !errors.Is(err, ErrRateLimited) {
		t.Errorf("want rate limit, got %v", err)
	}
}

func TestCleanStripsBidiOverrides(t *testing.T) {
	got := clean("evil‮txt.exe⁦x", 50)
	if strings.ContainsAny(got, "‮⁦") {
		t.Fatalf("bidi controls survived: %q", got)
	}
}

func TestLinuxUrgencyFollowsSeverity(t *testing.T) {
	var got []string
	old := runCmd
	defer func() { runCmd = old }()
	runCmd = func(_ context.Context, name string, args ...string) error { got = args; return nil }
	desktopOnU(context.Background(), "linux", "t", "b", false)
	if got[1] != "--urgency=normal" {
		t.Fatalf("args %v", got)
	}
	desktopOnU(context.Background(), "linux", "t", "b", true)
	if got[1] != "--urgency=critical" {
		t.Fatalf("args %v", got)
	}
}
