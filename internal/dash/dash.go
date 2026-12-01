// Package dash is Paddock's local dashboard: a small JSON API plus a
// single-page vanilla JS app, embedded in the binary and served on loopback.
//
// Security model: the handler is bind-agnostic but enforces a per-install
// token, a loopback Host header (DNS-rebinding defense), no CORS, a strict
// CSP with no inline script, and an Origin/token check on every POST. Serve
// refuses to listen on anything but a loopback address.
package dash

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/card"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/store"
)

//go:embed web
var webFS embed.FS

// StatusInfo is what the daemon reports about itself.
type StatusInfo struct {
	Armed     bool   `json:"armed"`
	Service   string `json:"service"`  // how the daemon runs ("systemd", "launchd", "foreground", ...)
	Watcher   string `json:"watcher"`  // "fanotify", "poll", ...
	Degraded  string `json:"degraded"` // hint when the best backend is not running ("" = fine)
	FakeWorld bool   `json:"fake_world"`
	Version   string `json:"version"`
	Paused    bool   `json:"paused"` // the widget's Disarm: decoys stay planted but nothing is recorded
}

// Deps are the dashboard's dependencies. Nil funcs are tolerated.
type Deps struct {
	Store    *store.Store
	Config   func() config.Config
	Manifest func() (event.Manifest, error)
	Status   func() StatusInfo
	Replay   func(sessionID string) (event.Session, bool)
	Cast     func(sessionID string, w io.Writer) error
	Version  string

	// Widget actions. Nil means "no guard in this process" and the widget
	// is told so (501) instead of pretending.
	Test     func(ctx context.Context) (event.Catch, error) // run the harmless fake thief and return its catch
	SetArmed func(armed bool) error                         // resume or pause recording catches

	// First-run setup from the widget. Setup plants the decoys and starts the
	// guard (asking for admin rights unless limited); it returns at once and
	// SetupState reports "", "running" or "failed" plus the reason. Nil means
	// this process cannot do it (a guard is already serving).
	Setup      func(limited bool) error
	SetupState func() (state, reason string)
}

const cookieName = "paddock_token"

const appCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// cardCSP applies to card.svg/card.html, which are standalone documents with inline styling.
const cardCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'none'"

type server struct {
	d   Deps
	mux *http.ServeMux
	web fs.FS
}

// New returns the dashboard handler.
func New(deps Deps) http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	s := &server{d: deps, mux: http.NewServeMux(), web: sub}
	s.routes()
	return s
}

func (s *server) cfg() config.Config {
	if s.d.Config != nil {
		return s.d.Config()
	}
	return config.Config{}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", appCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")

	if !loopbackHost(r.Host) {
		http.Error(w, "paddock: dashboard answers on localhost only", http.StatusForbidden)
		return
	}
	want := s.cfg().Token
	if want == "" {
		http.Error(w, "paddock: no dashboard token configured", http.StatusServiceUnavailable)
		return
	}
	// First load: ?token= sets the cookie and redirects to a clean URL.
	if t := r.URL.Query().Get("token"); t != "" && r.Method == http.MethodGet {
		if !tokenEq(t, want) {
			http.Error(w, "paddock: bad token", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: want, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: 30 * 24 * 3600})
		q := r.URL.Query()
		q.Del("token")
		u := url.URL{Path: r.URL.Path, RawQuery: q.Encode()}
		if u.Path == "" {
			u.Path = "/"
		}
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
		return
	}
	if !s.authed(r, want) {
		http.Error(w, "paddock: open the link printed by `paddock dash` (it carries your token)", http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
		if !sameOrigin(r) {
			http.Error(w, "paddock: cross-origin request refused", http.StatusForbidden)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *server) authed(r *http.Request, want string) bool {
	if c, err := r.Cookie(cookieName); err == nil && tokenEq(c.Value, want) {
		return true
	}
	if t := r.Header.Get("X-Paddock-Token"); t != "" && tokenEq(t, want) {
		return true
	}
	return false
}

func tokenEq(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// sameOrigin is the CSRF check for state-changing requests: a browser-sent
// Origin must match the Host; with no Origin the custom token header must be
// present (a cross-site page cannot set it without a CORS preflight, which we never grant).
func sameOrigin(r *http.Request) bool {
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" && sf != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		return err == nil && strings.EqualFold(u.Host, r.Host)
	}
	return r.Header.Get("X-Paddock-Token") != ""
}

// loopbackHost reports whether a Host header names this machine.
func loopbackHost(hostport string) bool {
	h := hostport
	if hh, _, err := net.SplitHostPort(hostport); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// CheckLoopback returns an error unless addr is host:port with a loopback host.
func CheckLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("dash: bad address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("dash: refusing to listen on all interfaces (%q); use 127.0.0.1", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("dash: refusing non-loopback address %q", addr)
	}
	return nil
}

// Serve runs h on addr until ctx ends. It refuses non-loopback addresses.
func Serve(ctx context.Context, addr string, h http.Handler) error {
	if err := CheckLoopback(addr); err != nil {
		return err
	}
	if host, port, _ := net.SplitHostPort(addr); strings.EqualFold(host, "localhost") {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			sc, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if srv.Shutdown(sc) != nil {
				_ = srv.Close()
			}
		case <-done:
		}
	}()
	err = srv.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *server) cardOptions() card.Options {
	c := s.cfg()
	return card.Options{Redact: c.Redact, Username: osUser(), Home: config.UserHome(), Hostname: osHost()}
}
