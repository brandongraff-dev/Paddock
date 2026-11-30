// Package store is Paddock's tamper-evident local event store.
//
// The design doc called for SQLite. We deliberately use an append-only,
// hash-chained JSONL file instead (catches.jsonl) so Paddock keeps zero
// dependencies. Each catch carries the hash of the one before it, so editing,
// removing or reordering any line is detected by Verify. Sessions (the v2
// fake-world recordings) are plain JSON files under sessions/.
//
// Appends are serialized with an in-process mutex and the tail hash is re-read
// from disk on every append, so the daemon and the CLI can both append.
package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/safefs"
)

// Store is a hash-chained catch log plus a session directory.
type Store struct {
	dir  string
	path string

	mu   sync.Mutex // serializes appends and guards subs
	subs map[int]chan event.Catch
	next int
}

// Stats summarizes the log.
type Stats struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
	ByKind     map[string]int `json:"by_kind"`
	LastCatch  time.Time      `json:"last_catch"`
	Simulated  int            `json:"simulated"` // simulated catches (paddock test), learning excluded
	Learning   int            `json:"learning"`  // quietly logged during learning mode
}

// Open creates (if needed) and opens the store rooted at dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "sessions"), 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "catches.jsonl")
	f, err := safefs.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &Store{dir: dir, path: p, subs: map[int]chan event.Catch{}}, nil
}

func newID(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// hashOf is sha256 over the canonical JSON of c with Hash cleared.
func hashOf(c event.Catch) string {
	c.Hash = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Append fills ID, Time, PrevHash and Hash, stores the catch and notifies subscribers.
func (s *Store) Append(c event.Catch) (event.Catch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Cross-process lock: the daemon and the CLI may both append, and two
	// writers must not both extend the same tail hash.
	lk, err := safefs.WaitLock(s.path + ".lock")
	if err != nil {
		return c, err
	}
	defer lk.Unlock()
	f, err := safefs.OpenFile(s.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return c, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return c, err
	}
	// Crash safety: repair an unterminated trailing line.
	if n := len(data); n > 0 && data[n-1] != '\n' {
		i := bytes.LastIndexByte(data, '\n')
		var tail event.Catch
		if json.Unmarshal(data[i+1:], &tail) == nil && tail.Hash == hashOf(tail) {
			if _, err := f.Write([]byte("\n")); err != nil {
				return c, err
			}
		} else {
			data = data[:i+1]
			if err := f.Truncate(int64(len(data))); err != nil {
				return c, err
			}
		}
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return c, err
	}
	prev := ""
	if lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n")); len(lines) > 0 && len(lines[len(lines)-1]) > 0 {
		var last event.Catch
		if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil {
			return c, fmt.Errorf("store: last line unreadable (run verify): %w", err)
		}
		prev = last.Hash
	}

	if c.ID == "" {
		c.ID = newID("c_")
	}
	if c.Time.IsZero() {
		c.Time = time.Now()
	}
	c.Time = c.Time.UTC()
	c.PrevHash = prev
	c.Hash = hashOf(c)
	line, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return c, err
	}
	if err := f.Sync(); err != nil {
		return c, err
	}
	for _, ch := range s.subs {
		select {
		case ch <- c:
		default: // slow subscriber: drop rather than block the daemon
		}
	}
	return c, nil
}

// readAll returns all catches oldest first. An unterminated, unparseable
// trailing line (a crash mid-write) is ignored; any other bad line is an error
// naming its line number.
func (s *Store) readAll() ([]event.Catch, error) {
	data, err := safefs.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var out []event.Catch
	for i, raw := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var c event.Catch
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			if i == strings.Count(string(data), "\n") { // unterminated tail
				break
			}
			return out, fmt.Errorf("line %d: unreadable: %w", i+1, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// List returns catches newest first; limit <= 0 means all.
func (s *Store) List(limit int) ([]event.Catch, error) {
	all, err := s.readAll()
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// Get finds a catch by ID.
func (s *Store) Get(id string) (event.Catch, bool, error) {
	all, err := s.readAll()
	if err != nil {
		return event.Catch{}, false, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, true, nil
		}
	}
	return event.Catch{}, false, nil
}

// Verify walks the chain and returns the number of valid entries. The error
// names the first broken line.
func (s *Store) Verify() (int, error) {
	data, err := safefs.ReadFile(s.path)
	if err != nil {
		return 0, err
	}
	n, prev := 0, ""
	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var c event.Catch
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			if i == len(lines)-1 { // unterminated tail from a crash; not a committed entry
				break
			}
			return n, fmt.Errorf("line %d: unreadable entry: %v", i+1, err)
		}
		if c.PrevHash != prev {
			return n, fmt.Errorf("line %d: chain broken (entry %s does not follow the previous entry)", i+1, c.ID)
		}
		if c.Hash != hashOf(c) {
			return n, fmt.Errorf("line %d: hash mismatch (entry %s was modified)", i+1, c.ID)
		}
		prev = c.Hash
		n++
	}
	return n, nil
}

// Subscribe returns a channel of newly appended catches and a cancel func.
func (s *Store) Subscribe() (<-chan event.Catch, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.next
	s.next++
	ch := make(chan event.Catch, 64)
	s.subs[id] = ch
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.subs, id)
			close(ch)
		})
	}
}

func validID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func (s *Store) sessionPath(id string) string {
	return filepath.Join(s.dir, "sessions", id+".json")
}

// SaveSession writes (or replaces) a recorded session atomically.
func (s *Store) SaveSession(se event.Session) error {
	if se.ID == "" {
		se.ID = newID("s_")
	}
	if !validID(se.ID) {
		return fmt.Errorf("store: invalid session id %q", se.ID)
	}
	b, err := json.MarshalIndent(se, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Join(s.dir, "sessions"), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.sessionPath(se.ID)); err != nil {
		return err
	}
	s.pruneSessions()
	return nil
}

// MaxSessions caps how many recorded sessions are kept; the oldest go first.
// Anything on localhost can open fake-world connections, so this bounds disk use.
const MaxSessions = 200

func (s *Store) pruneSessions() {
	ents, err := os.ReadDir(filepath.Join(s.dir, "sessions"))
	if err != nil || len(ents) <= MaxSessions {
		return
	}
	type fm struct {
		name string
		mod  time.Time
	}
	var fs []fm
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			fs = append(fs, fm{e.Name(), fi.ModTime()})
		}
	}
	if len(fs) <= MaxSessions {
		return
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].mod.Before(fs[j].mod) })
	for _, f := range fs[:len(fs)-MaxSessions] {
		_ = os.Remove(filepath.Join(s.dir, "sessions", f.name))
	}
}

// GetSession loads one session including frames.
func (s *Store) GetSession(id string) (event.Session, bool, error) {
	if !validID(id) {
		return event.Session{}, false, nil
	}
	b, err := safefs.ReadFile(s.sessionPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return event.Session{}, false, nil
	}
	if err != nil {
		return event.Session{}, false, err
	}
	var se event.Session
	if err := json.Unmarshal(b, &se); err != nil {
		return event.Session{}, false, fmt.Errorf("session %s: %w", id, err)
	}
	return se, true, nil
}

func (s *Store) loadSessions() ([]event.Session, error) {
	ents, err := os.ReadDir(filepath.Join(s.dir, "sessions"))
	if err != nil {
		return nil, err
	}
	var out []event.Session
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		se, ok, err := s.GetSession(strings.TrimSuffix(name, ".json"))
		if err != nil || !ok {
			continue // skip unreadable files rather than hide every session
		}
		out = append(out, se)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out, nil
}

// Sessions lists sessions newest first, with frames omitted.
func (s *Store) Sessions() ([]event.Session, error) {
	out, err := s.loadSessions()
	for i := range out {
		out[i].Frames = nil
	}
	return out, err
}

// Stats summarizes the catch log.
func (s *Store) Stats() (Stats, error) {
	st := Stats{BySeverity: map[string]int{}, ByKind: map[string]int{}}
	all, err := s.readAll()
	if err != nil {
		return st, err
	}
	for _, c := range all {
		st.Total++
		st.BySeverity[c.Severity]++
		st.ByKind[c.DecoyKind]++
		if c.Time.After(st.LastCatch) {
			st.LastCatch = c.Time
		}
		switch {
		case c.Learning:
			st.Learning++
		case c.Simulated:
			st.Simulated++
		}
	}
	return st, nil
}

// Bundle is the evidence bundle written by Export.
type Bundle struct {
	Generated  time.Time       `json:"generated"`
	Catch      event.Catch     `json:"catch"`
	Chain      []event.Proc    `json:"process_chain"`
	Sessions   []event.Session `json:"sessions"`
	Line       int             `json:"log_line"`
	HashBefore string          `json:"hash_before"` // hash of the entry before this one ("" if first)
	HashAfter  string          `json:"hash_after"`  // hash of the entry after this one ("" if latest)
	Verify     VerifyResult    `json:"verify"`
	Report     string          `json:"report"`
}

// VerifyResult states the integrity check outcome at export time.
type VerifyResult struct {
	OK        bool   `json:"ok"`
	Entries   int    `json:"entries"`
	Statement string `json:"statement"`
}

// Export writes an evidence bundle for the catch with the given ID.
func (s *Store) Export(id string, w io.Writer) error { return s.ExportWith(id, w, nil) }

// ExportWith is Export with an optional redactor applied to every free-text
// field (paths, command lines, summaries, recorded frames). Hash fields are
// left alone; the bundle's integrity statement is about the stored log.
func (s *Store) ExportWith(id string, w io.Writer, redact func(string) string) error {
	all, err := s.readAll()
	if err != nil {
		return err
	}
	idx := -1
	for i, c := range all {
		if c.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("store: no catch with id %q", id)
	}
	c := all[idx]
	b := Bundle{Generated: time.Now().UTC(), Catch: c, Chain: c.Chain, Line: idx + 1, HashBefore: c.PrevHash, Sessions: []event.Session{}}
	if idx+1 < len(all) {
		b.HashAfter = all[idx+1].Hash
	}
	n, verr := s.Verify()
	if verr != nil {
		b.Verify = VerifyResult{false, n, "The log failed its integrity check: " + verr.Error()}
	} else {
		b.Verify = VerifyResult{true, n, fmt.Sprintf("All %d log entries verified: each entry's SHA-256 matches its contents and links to the entry before it.", n)}
	}
	if ss, err := s.loadSessions(); err == nil {
		for _, se := range ss {
			if se.CatchID == id {
				b.Sessions = append(b.Sessions, se)
			}
		}
	}
	b.Report = report(c)
	if redact != nil {
		b.Catch, b.Chain, b.Sessions, b.Report = redactBundle(b.Catch, b.Sessions, b.Report, redact)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

func redactProcs(ps []event.Proc, r func(string) string) []event.Proc {
	out := make([]event.Proc, len(ps))
	for i, p := range ps {
		p.Name, p.Exe, p.User = r(p.Name), r(p.Exe), r(p.User)
		var cl []string
		for _, a := range p.Cmdline {
			cl = append(cl, r(a))
		}
		p.Cmdline = cl
		out[i] = p
	}
	return out
}

func redactBundle(c event.Catch, ss []event.Session, rep string, r func(string) string) (event.Catch, []event.Proc, []event.Session, string) {
	c.Chain = redactProcs(c.Chain, r)
	c.DecoyPath, c.Summary, c.Package = r(c.DecoyPath), r(c.Summary), r(c.Package)
	out := make([]event.Session, len(ss))
	for i, se := range ss {
		se.Remote = r(se.Remote)
		fr := make([]event.Frame, len(se.Frames))
		for j, f := range se.Frames {
			f.Data = r(f.Data)
			fr[j] = f
		}
		se.Frames = fr
		out[i] = se
	}
	return c, c.Chain, out, r(rep)
}

// report is a factual blurb suitable for a package registry or security
// contact. It says only what was observed.
func report(c event.Catch) string {
	var sb strings.Builder
	subject := "Unexpected read of a decoy credential file"
	if c.Package != "" {
		subject = "Possible malicious behavior observed in a package install"
	}
	fmt.Fprintf(&sb, "Subject: %s\n\n", subject)
	fmt.Fprintf(&sb, "Hello,\n\n")
	fmt.Fprintf(&sb, "At %s UTC, Paddock (an open-source decoy-credential monitor) recorded that a process read a decoy %s credential file. The file is a fake that normal tools are not expected to open, but backup, indexing and antivirus tools sometimes do, so this alone is not proof of malice.\n\n",
		c.Time.UTC().Format("2006-01-02 15:04:05"), c.DecoyKind)
	if c.Package != "" {
		fmt.Fprintf(&sb, "Package-manager command associated with the process: %s\n", c.Package)
	}
	if c.Summary != "" {
		fmt.Fprintf(&sb, "Summary: %s\n", c.Summary)
	}
	if len(c.Chain) > 0 {
		sb.WriteString("Process chain (reader first):\n")
		for _, p := range c.Chain {
			cmd := p.Name
			if len(p.Cmdline) > 0 {
				cmd = strings.Join(p.Cmdline, " ")
			}
			if r := []rune(cmd); len(r) > 300 {
				cmd = string(r[:300]) + "..."
			}
			fmt.Fprintf(&sb, "  - pid %d: %s\n", p.PID, cmd)
		}
	} else {
		sb.WriteString("The reading process could not be identified (it exited before it could be read, or Paddock had no admin rights).\n")
	}
	fmt.Fprintf(&sb, "\nCatch ID: %s\nEntry hash: %s\n", c.ID, c.Hash)
	if c.Simulated {
		sb.WriteString("\nNote: this catch was generated by a simulated test (paddock test), not by a real process.\n")
	}
	sb.WriteString("\nThis is an observation only; Paddock has not analyzed any software. The attached evidence bundle contains the full record and its hash chain.")
	if c.Package != "" {
		sb.WriteString(" Please review the package.")
	}
	sb.WriteString("\n")
	return sb.String()
}
