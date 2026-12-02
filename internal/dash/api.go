package dash

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/card"
	"github.com/brandongraff-dev/paddock/internal/event"
)

func osUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return os.Getenv("USER")
}

func osHost() string { h, _ := os.Hostname(); return h }

func (s *server) routes() {
	m := s.mux
	m.HandleFunc("GET /{$}", s.static("index.html", "text/html; charset=utf-8"))
	m.HandleFunc("GET /app.js", s.static("app.js", "text/javascript; charset=utf-8"))
	m.HandleFunc("GET /styles.css", s.static("styles.css", "text/css; charset=utf-8"))
	// Pico CSS (MIT), vendored: the dashboard's base UI kit. See THIRD_PARTY.md.
	m.HandleFunc("GET /pico.min.css", s.static("pico.min.css", "text/css; charset=utf-8"))
	// The Paddock mark (the site's favicon). /horse.svg is the old name.
	m.HandleFunc("GET /favicon.svg", s.static("favicon.svg", "image/svg+xml"))
	m.HandleFunc("GET /horse.svg", s.static("favicon.svg", "image/svg+xml"))
	m.HandleFunc("GET /api/status", s.status)
	m.HandleFunc("GET /api/catches", s.catches)
	m.HandleFunc("GET /api/catches/{id}", s.catch)
	m.HandleFunc("GET /api/catches/{id}/card.svg", s.cardSVG)
	m.HandleFunc("GET /api/catches/{id}/card.html", s.cardHTML)
	m.HandleFunc("GET /api/catches/{id}/export", s.export)
	m.HandleFunc("GET /api/sessions", s.sessions)
	m.HandleFunc("GET /api/sessions/{id}", s.session)
	m.HandleFunc("GET /api/settings", s.getSettings)
	m.HandleFunc("POST /api/settings", s.postSettings)
	m.HandleFunc("GET /api/stream", s.stream)
	s.widgetRoutes()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
}

func (s *server) static(name, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(s.web, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Write(b)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func jerr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	var si StatusInfo
	if s.d.Status != nil {
		si = s.d.Status()
	}
	if si.Version == "" {
		si.Version = s.d.Version
	}
	out := map[string]any{"status": si}
	c := s.cfg()
	out["learning_until"] = c.LearningUntil
	out["redact"] = c.Redact
	out["quiet"] = c.Quiet
	out["fake_world"] = c.FakeWorld
	decoys := 0
	if s.d.Manifest != nil {
		if m, err := s.d.Manifest(); err == nil {
			for _, d := range m.Decoys {
				if !strings.HasPrefix(d.ID, "helper-") {
					decoys++
				}
			}
			out["armed_at"] = m.CreatedAt
		}
	}
	out["decoys"] = decoys
	if s.d.Store != nil {
		if st, err := s.d.Store.Stats(); err == nil {
			out["stats"] = st
		}
		n, err := s.d.Store.Verify()
		integ := map[string]any{"ok": err == nil, "entries": n}
		if err != nil {
			integ["error"] = err.Error()
		}
		out["integrity"] = integ
	}
	writeJSON(w, 200, out)
}

func (s *server) catches(w http.ResponseWriter, r *http.Request) {
	if s.d.Store == nil {
		writeJSON(w, 200, []event.Catch{})
		return
	}
	limit := 100
	fmt.Sscanf(r.URL.Query().Get("limit"), "%d", &limit)
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	list, err := s.d.Store.List(limit)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []event.Catch{}
	}
	writeJSON(w, 200, list)
}

type sessionInfo struct {
	ID      string    `json:"id"`
	CatchID string    `json:"catch_id,omitempty"`
	Service string    `json:"service"`
	Remote  string    `json:"remote"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitempty"`
	Frames  int       `json:"frames"`
}

func info(se event.Session) sessionInfo {
	return sessionInfo{se.ID, se.CatchID, se.Service, se.Remote, se.Started, se.Ended, len(se.Frames)}
}

func (s *server) getCatch(w http.ResponseWriter, r *http.Request) (event.Catch, bool) {
	if s.d.Store == nil {
		http.NotFound(w, r)
		return event.Catch{}, false
	}
	c, ok, err := s.d.Store.Get(r.PathValue("id"))
	if err != nil {
		jerr(w, 500, err.Error())
		return c, false
	}
	if !ok {
		jerr(w, 404, "no such catch")
		return c, false
	}
	return c, true
}

func (s *server) catch(w http.ResponseWriter, r *http.Request) {
	c, ok := s.getCatch(w, r)
	if !ok {
		return
	}
	sess := []sessionInfo{}
	if all, err := s.d.Store.Sessions(); err == nil {
		for _, se := range all {
			if se.CatchID == c.ID {
				sess = append(sess, s.fullInfo(se))
			}
		}
	}
	out := map[string]any{"catch": c, "sessions": sess}
	if s.d.Manifest != nil {
		if m, err := s.d.Manifest(); err == nil {
			out["armed_at"] = m.CreatedAt
		}
	}
	writeJSON(w, 200, out)
}

func attach(w http.ResponseWriter, r *http.Request, name string) {
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
}

func (s *server) cardSVG(w http.ResponseWriter, r *http.Request) {
	c, ok := s.getCatch(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Content-Security-Policy", cardCSP)
	attach(w, r, "paddock-"+c.ID+".svg")
	io.WriteString(w, card.SVG(c, s.cardOptions()))
}

func (s *server) cardHTML(w http.ResponseWriter, r *http.Request) {
	c, ok := s.getCatch(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", cardCSP)
	io.WriteString(w, card.HTML(c, s.cardOptions()))
}

func (s *server) export(w http.ResponseWriter, r *http.Request) {
	c, ok := s.getCatch(w, r)
	if !ok {
		return
	}
	var buf bytes.Buffer
	var redact func(string) string
	if o := s.cardOptions(); o.Redact {
		redact = func(x string) string { return card.Redact(x, o) }
	}
	if err := s.d.Store.ExportWith(c.ID, &buf, redact); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	attach(w, r, "paddock-evidence-"+c.ID+".json")
	w.Write(buf.Bytes())
}

func (s *server) sessions(w http.ResponseWriter, r *http.Request) {
	out := []sessionInfo{}
	if s.d.Store != nil {
		all, err := s.d.Store.Sessions()
		if err != nil {
			jerr(w, 500, err.Error())
			return
		}
		for _, se := range all {
			out = append(out, s.fullInfo(se))
		}
	}
	writeJSON(w, 200, out)
}

func (s *server) lookupSession(id string) (event.Session, bool) {
	if s.d.Replay != nil {
		return s.d.Replay(id)
	}
	if s.d.Store != nil {
		if se, ok, err := s.d.Store.GetSession(id); err == nil && ok {
			return se, true
		}
	}
	return event.Session{}, false
}

// session serves /api/sessions/{id} (JSON) and /api/sessions/{id}.cast (asciicast).
func (s *server) session(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if base, ok := strings.CutSuffix(id, ".cast"); ok {
		if _, found := s.lookupSession(base); !found || s.d.Cast == nil {
			jerr(w, 404, "no such session")
			return
		}
		var buf bytes.Buffer
		if err := s.d.Cast(base, &buf); err != nil {
			jerr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/x-asciicast")
		attach(w, r, "paddock-"+base+".cast")
		w.Header().Set("Content-Disposition", `attachment; filename="paddock-`+base+`.cast"`)
		w.Write(buf.Bytes())
		return
	}
	se, ok := s.lookupSession(id)
	if !ok {
		jerr(w, 404, "no such session")
		return
	}
	if se.Frames == nil {
		se.Frames = []event.Frame{}
	}
	writeJSON(w, 200, se)
}

type settingsView struct {
	Ignore     []string `json:"ignore"`
	WebhookURL string   `json:"webhook_url"`
	FakeWorld  bool     `json:"fake_world"`
	Quiet      bool     `json:"quiet"`
	Redact     bool     `json:"redact"`
	Decoys     []decoyV `json:"decoys"`
}

type decoyV struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	Breadcrumb string `json:"breadcrumb,omitempty"`
}

func (s *server) settingsView() settingsView {
	c := s.cfg()
	v := settingsView{Ignore: c.Ignore, WebhookURL: c.WebhookURL, FakeWorld: c.FakeWorld, Quiet: c.Quiet, Redact: c.Redact, Decoys: []decoyV{}}
	if v.Ignore == nil {
		v.Ignore = []string{}
	}
	if s.d.Manifest != nil {
		if m, err := s.d.Manifest(); err == nil {
			for _, d := range m.Decoys {
				if strings.HasPrefix(d.ID, "helper-") {
					continue
				}
				v.Decoys = append(v.Decoys, decoyV{d.ID, d.Kind, d.Path, d.Breadcrumb})
			}
		}
	}
	return v
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView())
}

func (s *server) postSettings(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		jerr(w, 415, "send application/json")
		return
	}
	var in struct {
		Ignore     *[]string `json:"ignore"`
		WebhookURL *string   `json:"webhook_url"`
		FakeWorld  *bool     `json:"fake_world"`
		Quiet      *bool     `json:"quiet"`
		Redact     *bool     `json:"redact"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := dec.Decode(&in); err != nil {
		jerr(w, 400, "bad JSON")
		return
	}
	c := s.cfg()
	if in.Ignore != nil {
		clean := []string{}
		seen := map[string]bool{}
		for _, n := range *in.Ignore {
			n = strings.TrimSpace(n)
			if n == "" || len(n) > 128 || seen[n] || strings.ContainsAny(n, "\x00\r\n") {
				continue
			}
			seen[n] = true
			clean = append(clean, n)
		}
		if len(clean) > 200 {
			jerr(w, 400, "ignore list too long")
			return
		}
		c.Ignore = clean
	}
	if in.WebhookURL != nil {
		u := strings.TrimSpace(*in.WebhookURL)
		if u != "" {
			pu, err := url.Parse(u)
			if err != nil || pu.Host == "" || (pu.Scheme != "https" && pu.Scheme != "http") || len(u) > 512 {
				jerr(w, 400, "webhook must be an https:// URL")
				return
			}
			if pu.Scheme == "http" && !loopbackHost(pu.Host) {
				jerr(w, 400, "webhook must be https (http only for localhost)")
				return
			}
		}
		c.WebhookURL = u
	}
	if in.FakeWorld != nil {
		c.FakeWorld = *in.FakeWorld
	}
	if in.Quiet != nil {
		c.Quiet = *in.Quiet
	}
	if in.Redact != nil {
		c.Redact = *in.Redact
	}
	if err := c.Save(); err != nil {
		jerr(w, 500, "could not save settings: "+err.Error())
		return
	}
	writeJSON(w, 200, s.settingsView())
}

// stream is the SSE feed of new catches.
func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok || s.d.Store == nil {
		jerr(w, 500, "streaming unavailable")
		return
	}
	ch, cancel := s.d.Store.Subscribe()
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	fmt.Fprint(w, "retry: 3000\n: hello\n\n")
	fl.Flush()
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case c, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(c)
			fmt.Fprintf(w, "event: catch\ndata: %s\n\n", b)
			fl.Flush()
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

// fullInfo summarizes a session; the store's listing omits frames, so load them for the count.
func (s *server) fullInfo(se event.Session) sessionInfo {
	if full, ok := s.lookupSession(se.ID); ok {
		return info(full)
	}
	return info(se)
}
