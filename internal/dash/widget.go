package dash

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/widget"
)

// Mood is what the widget's horse is feeling.
type Mood string

// The five moods.
const (
	MoodCalm     Mood = "calm"     // armed, nothing has happened
	MoodAlert    Mood = "alert"    // a real catch within AlertWindow
	MoodCaught   Mood = "caught"   // a catch within CaughtWindow (the stamp)
	MoodDegraded Mood = "degraded" // guarding without admin rights: cannot name processes
	MoodOff      Mood = "off"      // not armed, or paused from the widget
)

// Thresholds for mood derivation.
const (
	CaughtWindow = 20 * time.Second
	AlertWindow  = time.Hour
)

// MoodInput is everything DeriveMood looks at. LastReal and LastDrill are the
// times of the newest real catch and the newest `paddock test` catch (zero =
// none); quiet learning-mode reads count as neither.
type MoodInput struct {
	Armed, Paused, Degraded bool
	LastReal, LastDrill     time.Time
	Now                     time.Time
}

// DeriveMood decides the mood. Order matters: off beats everything (an
// unarmed paddock cannot be "caught"), then a fresh catch (real or drill),
// then an hour of alertness after a real catch, then degraded, then calm.
// A drill stamps CAUGHT for 20 seconds and then settles to calm: it was not
// a thief, so it never leaves the horse nervous.
func DeriveMood(in MoodInput) Mood {
	if !in.Armed || in.Paused {
		return MoodOff
	}
	age := func(t time.Time) time.Duration {
		if t.IsZero() {
			return -1
		}
		d := in.Now.Sub(t)
		if d < 0 {
			d = 0
		}
		return d
	}
	real, drill := age(in.LastReal), age(in.LastDrill)
	if (real >= 0 && real < CaughtWindow) || (drill >= 0 && drill < CaughtWindow) {
		return MoodCaught
	}
	if real >= 0 && real < AlertWindow {
		return MoodAlert
	}
	if in.Degraded {
		return MoodDegraded
	}
	return MoodCalm
}

type widgetLast struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	AgeS      int64     `json:"age_s"`
	Chain     []string  `json:"chain"` // outermost parent first, reader last
	Kind      string    `json:"kind"`
	KindLabel string    `json:"kind_label"`
	Severity  string    `json:"severity"`
	Simulated bool      `json:"simulated"`
	Summary   string    `json:"summary"`
	Unnamed   bool      `json:"unnamed"` // the watcher could not name the process
}

type widgetPrefs struct {
	Corner    string `json:"corner"`
	Topmost   bool   `json:"topmost"`
	AtLogin   bool   `json:"at_login"`
	CanAct    bool   `json:"can_act"` // this server can run tests and pause (it has a guard)
	TopmostOS bool   `json:"topmost_supported"`
}

// WidgetStatus is the payload of GET /api/widget/status.
type WidgetStatus struct {
	Mood         Mood   `json:"mood"`
	Armed        bool   `json:"armed"`
	Paused       bool   `json:"paused"`
	Degraded     bool   `json:"degraded"`
	DegradedHint string `json:"degraded_hint,omitempty"`
	// DegradedReason is the watcher's own words for why it cannot name
	// processes ("not running as Administrator", "auditpol failed: ...").
	DegradedReason string `json:"degraded_reason,omitempty"`
	// Guard is false when the page is served by a process with no guard in
	// it (first run, or the guard is not running): the widget shows setup.
	Guard        bool   `json:"guard"`
	Planted      bool   `json:"planted"`               // a manifest exists (decoys are on disk)
	CanSetup     bool   `json:"can_setup"`             // POST /api/widget/setup works here
	SetupState   string `json:"setup_state,omitempty"` // "", "running" or "failed"
	SetupError   string `json:"setup_error,omitempty"`
	OS           string `json:"os"`
	Quiet        bool   `json:"quiet"` // desktop notifications are off
	Decoys       int    `json:"decoys"`
	CatchesToday int    `json:"catches_today"`
	QuietReads   int    `json:"quiet_reads"`
	// Activity is how many times a decoy was read on each of the last seven
	// days, oldest first, today last. Everything counts (real catches, tests
	// and quiet learning-mode reads): it is the widget's little bar chart.
	Activity []int       `json:"activity"`
	Headline string      `json:"headline"`
	Fact     string      `json:"fact"`
	Last     *widgetLast `json:"last,omitempty"`
	// While a catch is fresh (mood "caught") these say what the widget
	// settles to once the stamp has played.
	SettledMood     Mood        `json:"settled_mood,omitempty"`
	SettledHeadline string      `json:"settled_headline,omitempty"`
	Version         string      `json:"version"`
	Now             time.Time   `json:"now"`
	Prefs           widgetPrefs `json:"prefs"`
}

const degradedTip = "Paddock can see that a decoy was read but cannot name the process without root/Administrator. Run `paddock arm` to upgrade."

// widgetInputs is the raw material for buildWidgetStatus.
type widgetInputs struct {
	Info     StatusInfo
	Manifest bool // a manifest exists
	Decoys   int
	Catches  []event.Catch // newest first
	Now      time.Time
}

// activityDays is how many days the widget's bar chart covers.
const activityDays = 7

// daysBefore says how many local days before today (whose midnight is given)
// t falls: 0 is today, 1 yesterday. Negative means the future.
func daysBefore(midnight, t time.Time) int {
	t = t.In(midnight.Location())
	y, m, d := t.Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, midnight.Location())
	// round: a day is 23 or 25 hours long when the clocks change
	return int(math.Round(midnight.Sub(day).Hours() / 24))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// buildWidgetStatus is pure: given what the daemon knows, produce the payload.
func buildWidgetStatus(in widgetInputs) WidgetStatus {
	now := in.Now
	y, m, d := now.Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, now.Location())

	var lastReal, lastDrill time.Time
	var last *event.Catch
	today, quiet := 0, 0
	activity := make([]int, activityDays)
	for i := range in.Catches {
		c := in.Catches[i]
		if d := daysBefore(midnight, c.Time); d >= 0 && d < activityDays {
			activity[activityDays-1-d]++
		}
		if c.Learning && !c.Simulated {
			quiet++
			continue
		}
		if last == nil {
			last = &in.Catches[i]
		}
		if c.Simulated {
			if lastDrill.IsZero() {
				lastDrill = c.Time
			}
			continue
		}
		if lastReal.IsZero() {
			lastReal = c.Time
		}
		if !c.Time.Before(midnight) {
			today++
		}
	}
	degraded := in.Info.Armed && !in.Info.Paused && in.Info.Degraded != ""
	armed := in.Manifest && in.Info.Armed
	mood := DeriveMood(MoodInput{Armed: armed, Paused: in.Info.Paused, Degraded: degraded,
		LastReal: lastReal, LastDrill: lastDrill, Now: now})

	ws := WidgetStatus{Mood: mood, Armed: armed, Paused: in.Info.Paused, Degraded: degraded,
		Decoys: in.Decoys, CatchesToday: today, QuietReads: quiet, Activity: activity, Version: in.Info.Version, Now: now}
	if degraded {
		ws.DegradedHint = degradedTip
		ws.DegradedReason = in.Info.Degraded
	}
	ws.Planted = in.Manifest
	if last != nil {
		ws.Last = lastView(*last, now)
	}
	freshDrill := last != nil && last.Simulated && mood == MoodCaught
	ws.Headline = headlineFor(mood, in.Info.Paused, freshDrill)
	if mood == MoodCaught {
		// what the horse settles to after the stamp: the same inputs, a few seconds on
		ws.SettledMood = DeriveMood(MoodInput{Armed: armed, Paused: in.Info.Paused, Degraded: degraded,
			LastReal: lastReal, LastDrill: lastDrill, Now: now.Add(CaughtWindow)})
		ws.SettledHeadline = headlineFor(ws.SettledMood, in.Info.Paused, false)
	}
	switch {
	case mood == MoodOff && in.Info.Paused:
		ws.Fact = plural(in.Decoys, "decoy", "decoys") + " planted · not watching"
	case mood == MoodOff:
		ws.Fact = "no decoys armed · run paddock arm"
	default:
		ws.Fact = plural(in.Decoys, "decoy", "decoys") + " armed · " + plural(today, "catch", "catches") + " today"
	}
	return ws
}

func headlineFor(m Mood, paused, drill bool) string {
	switch m {
	case MoodAlert:
		return "Something took the bait."
	case MoodCaught:
		if drill {
			return "Drill caught. Good horse."
		}
		return "Caught red-handed."
	case MoodDegraded:
		return "Guarding, but half-blind."
	case MoodOff:
		if paused {
			return "Standing down."
		}
		return "Not guarding yet."
	}
	return "All quiet in the paddock."
}

func kindLabel(k string) string {
	switch k {
	case event.KindSSH:
		return "SSH key"
	case event.KindAWS:
		return "cloud keys"
	case event.KindKube:
		return "kubeconfig"
	case event.KindEnv:
		return ".env file"
	case event.KindWallet:
		return "wallet"
	case event.KindRecovery:
		return "recovery codes"
	}
	return "credential"
}

var packageTools = map[string]bool{"npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true,
	"pip": true, "pip3": true, "pipx": true, "uv": true, "cargo": true, "gem": true, "go": true, "brew": true,
	"apt": true, "apt-get": true, "composer": true, "poetry": true}

// procLabel is how one process reads in the widget's chain line: its name,
// plus the subcommand and package for package managers ("npm install left-padd").
func procLabel(p event.Proc) string {
	name := strings.TrimSuffix(p.Name, ".exe")
	if name == "" && p.Exe != "" {
		name = strings.TrimSuffix(filepath.Base(strings.ReplaceAll(p.Exe, `\`, "/")), ".exe")
	}
	if name == "" {
		name = fmt.Sprintf("pid %d", p.PID)
	}
	if packageTools[strings.ToLower(name)] && len(p.Cmdline) > 1 {
		parts := []string{name}
		for _, a := range p.Cmdline[1:] {
			if strings.HasPrefix(a, "-") || a == "" {
				continue
			}
			parts = append(parts, a)
			if len(parts) == 3 {
				break
			}
		}
		name = strings.Join(parts, " ")
	}
	if len(name) > 40 {
		name = name[:39] + "…"
	}
	return name
}

// chainLabels returns the parent chain outermost-first, reader last, at most 5 long.
func chainLabels(chain []event.Proc) []string {
	out := make([]string, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		out = append(out, procLabel(chain[i]))
	}
	if len(out) > 5 {
		out = append([]string{"…"}, out[len(out)-4:]...)
	}
	return out
}

func lastView(c event.Catch, now time.Time) *widgetLast {
	age := int64(now.Sub(c.Time) / time.Second)
	if age < 0 {
		age = 0
	}
	ch := chainLabels(c.Chain)
	return &widgetLast{ID: c.ID, Time: c.Time, AgeS: age, Chain: ch, Kind: c.DecoyKind,
		KindLabel: kindLabel(c.DecoyKind), Severity: c.Severity, Simulated: c.Simulated,
		Summary: c.Summary, Unnamed: len(c.Chain) == 0}
}

// ---- routes ----

func (s *server) widgetRoutes() {
	m := s.mux
	m.HandleFunc("GET /widget", s.static("widget.html", "text/html; charset=utf-8"))
	m.HandleFunc("GET /widget.js", s.static("widget.js", "text/javascript; charset=utf-8"))
	m.HandleFunc("GET /widget.css", s.static("widget.css", "text/css; charset=utf-8"))
	m.HandleFunc("GET /widget/art.js", s.static("widget/art.js", "text/javascript; charset=utf-8"))
	m.HandleFunc("GET /widget/launch", s.static("widget-launch.html", "text/html; charset=utf-8"))
	m.HandleFunc("GET /widget-launch.js", s.static("widget-launch.js", "text/javascript; charset=utf-8"))
	m.HandleFunc("GET /api/widget/status", s.widgetStatus)
	m.HandleFunc("POST /api/widget/test", s.widgetTest)
	m.HandleFunc("POST /api/widget/arm", s.widgetArm)
	m.HandleFunc("POST /api/widget/settings", s.widgetSettings)
	m.HandleFunc("POST /api/widget/geometry", s.widgetGeometry)
	m.HandleFunc("POST /api/widget/setup", s.widgetSetup)
	m.HandleFunc("GET /api/widget/history", s.widgetHistory)
}

func (s *server) widgetSnapshot() WidgetStatus {
	var in widgetInputs
	in.Now = time.Now()
	if s.d.Status != nil {
		in.Info = s.d.Status()
	}
	if in.Info.Version == "" {
		in.Info.Version = s.d.Version
	}
	if s.d.Manifest != nil {
		if m, err := s.d.Manifest(); err == nil {
			in.Manifest = true
			for _, d := range m.Decoys {
				if !strings.HasPrefix(d.ID, "helper-") {
					in.Decoys++
				}
			}
		}
	}
	if s.d.Store != nil {
		if l, err := s.d.Store.List(500); err == nil {
			in.Catches = l
		}
	}
	ws := buildWidgetStatus(in)
	c := s.cfg()
	corner, err := widget.ParseCorner(c.WidgetCorner)
	if err != nil {
		corner = widget.BottomRight
	}
	ws.Prefs = widgetPrefs{Corner: string(corner), Topmost: c.WidgetTopmost, AtLogin: c.WidgetAtLogin,
		CanAct: s.d.SetArmed != nil && s.d.Test != nil, TopmostOS: widget.TopmostSupported}
	ws.Guard = ws.Prefs.CanAct
	ws.CanSetup = s.d.Setup != nil
	if s.d.SetupState != nil {
		ws.SetupState, ws.SetupError = s.d.SetupState()
	}
	ws.OS = runtime.GOOS
	ws.Quiet = c.Quiet
	return ws
}

func (s *server) widgetStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.widgetSnapshot())
}

var (
	testMu   sync.Mutex
	testLast time.Time
)

func (s *server) widgetTest(w http.ResponseWriter, r *http.Request) {
	if s.d.Test == nil {
		jerr(w, 501, "no guard is running in this process: start it with `paddock arm`")
		return
	}
	if s.widgetSnapshot().Paused {
		jerr(w, 409, "the guard is stood down: arm it first")
		return
	}
	if !testMu.TryLock() {
		jerr(w, 429, "a test is already running")
		return
	}
	defer testMu.Unlock()
	if time.Since(testLast) < 3*time.Second {
		jerr(w, 429, "easy, one test at a time")
		return
	}
	testLast = time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	c, err := s.d.Test(ctx)
	if err != nil {
		jerr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "catch_id": c.ID, "summary": c.Summary})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		jerr(w, 415, "send application/json")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(v); err != nil {
		jerr(w, 400, "bad JSON")
		return false
	}
	return true
}

func (s *server) widgetArm(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Armed *bool `json:"armed"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if in.Armed == nil {
		jerr(w, 400, `send {"armed": true|false}`)
		return
	}
	if s.d.SetArmed == nil {
		jerr(w, 501, "no guard is running in this process: start it with `paddock arm`")
		return
	}
	if *in.Armed && s.d.Manifest != nil {
		if _, err := s.d.Manifest(); err != nil {
			jerr(w, 409, "nothing is planted yet: run `paddock arm`")
			return
		}
	}
	if err := s.d.SetArmed(*in.Armed); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.widgetSnapshot())
}

func (s *server) widgetSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Corner  *string `json:"corner"`
		Topmost *bool   `json:"topmost"`
		AtLogin *bool   `json:"at_login"`
		Quiet   *bool   `json:"quiet"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	c := s.cfg()
	if in.Corner != nil {
		cr, err := widget.ParseCorner(*in.Corner)
		if err != nil || *in.Corner == "" {
			jerr(w, 400, "corner must be br, bl, tr or tl")
			return
		}
		c.WidgetCorner = string(cr)
		widget.ForgetGeometry() // a chosen corner beats a remembered spot
	}
	if in.Topmost != nil {
		c.WidgetTopmost = *in.Topmost
	}
	if in.AtLogin != nil {
		c.WidgetAtLogin = *in.AtLogin
	}
	if in.Quiet != nil {
		c.Quiet = *in.Quiet
	}
	if err := c.Save(); err != nil {
		jerr(w, 500, "could not save settings: "+err.Error())
		return
	}
	writeJSON(w, 200, s.widgetSnapshot())
}

func (s *server) widgetGeometry(w http.ResponseWriter, r *http.Request) {
	var g widget.Geometry
	if !decodeBody(w, r, &g) {
		return
	}
	if err := widget.SaveGeometry(g); err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		jerr(w, 400, "implausible window geometry")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// widgetSetup starts first-run setup (plant the decoys, start the guard). It
// answers 202 at once: the server that answered may be about to hand its
// port to the guard, so the page follows progress through /status.
func (s *server) widgetSetup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Limited bool `json:"limited"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if s.d.Setup == nil {
		jerr(w, 501, "setup is not available from this process: run `paddock arm`")
		return
	}
	if err := s.d.Setup(in.Limited); err != nil {
		jerr(w, 409, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"ok": true})
}

// widgetHistory lists recent catches (newest first) in the widget's own
// compact shape; quiet learning-mode reads are left out.
func (s *server) widgetHistory(w http.ResponseWriter, r *http.Request) {
	out := []*widgetLast{}
	if s.d.Store != nil {
		now := time.Now()
		if l, err := s.d.Store.List(200); err == nil {
			for _, c := range l {
				if c.Learning && !c.Simulated {
					continue
				}
				out = append(out, lastView(c, now))
				if len(out) == 30 {
					break
				}
			}
		}
	}
	writeJSON(w, 200, out)
}

var _ = config.Home
