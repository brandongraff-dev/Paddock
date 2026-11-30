package fakeworld

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// State is the small per-session memory of the fake shell: where the thief is,
// what fake files they made, and what they typed. It is never persisted and
// never touches the real filesystem.
type State struct {
	User    string
	Host    string
	Home    string
	Cwd     string
	Env     map[string]string
	Files   map[string]string // files created by the thief (absolute path -> content)
	Dirs    map[string]bool   // directories created by the thief
	Gone    map[string]bool   // paths the thief "removed"
	History []string

	// LLMTokens counts output tokens spent on this session by the LLM improviser.
	LLMTokens int
}

const (
	maxHistory  = 200
	maxEnvValue = 4096     // bytes per variable and per expanded word
	maxEnvVars  = 256      // variables per session
	maxFileSize = 64 << 10 // bytes per fake file
	maxFiles    = 128      // fake files per session
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// setEnv stores a variable within the per-session limits. The thief types
// into this world, so nothing it does may grow memory without bound.
func (s *State) setEnv(k, v string) {
	if _, ok := s.Env[k]; !ok && len(s.Env) >= maxEnvVars {
		return
	}
	s.Env[clip(k, 128)] = clip(v, maxEnvValue)
}

// NewState returns a fresh session state for the given login name.
func NewState(user string) *State {
	user = cleanUser(user)
	home := "/home/" + user
	if user == "root" {
		home = "/root"
	}
	s := &State{
		User: user, Host: inventedHost, Home: home, Cwd: home,
		Files: map[string]string{}, Dirs: map[string]bool{}, Gone: map[string]bool{},
	}
	s.Env = map[string]string{
		"USER": user, "LOGNAME": user, "HOME": home, "SHELL": "/bin/bash",
		"PWD": home, "LANG": "en_US.UTF-8", "TERM": "xterm-256color",
		"PATH":                  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOSTNAME":              inventedHost,
		"AWS_DEFAULT_REGION":    inventedRegion,
		"AWS_ACCESS_KEY_ID":     fakeAccessKey("env"),
		"AWS_SECRET_ACCESS_KEY": fakeSecretKey("env"),
		"DATABASE_URL":          "postgres://billing_app:" + fakeToken("dburl", 20) + "@" + inventedDBHost + ":5432/billing",
	}
	return s
}

func cleanUser(u string) string {
	var sb strings.Builder
	for _, r := range u {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			sb.WriteRune(r)
		}
		if sb.Len() >= 32 {
			break
		}
	}
	if sb.Len() == 0 {
		return "deploy"
	}
	return sb.String()
}

// AddHistory records a typed line. The world calls this before Respond.
func (s *State) AddHistory(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	s.History = append(s.History, line)
	if len(s.History) > maxHistory {
		s.History = s.History[len(s.History)-maxHistory:]
	}
}

// Prompt renders the shell prompt.
func (s *State) Prompt() string {
	dir := s.Cwd
	switch {
	case dir == s.Home:
		dir = "~"
	case strings.HasPrefix(dir, s.Home+"/"):
		dir = "~" + dir[len(s.Home):]
	}
	sym := "$"
	if s.User == "root" {
		sym = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.User, s.Host, dir, sym)
}

// Summary is the compact description handed to the LLM (and nothing else).
func (s *State) Summary() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "login=%s host=%s cwd=%s", s.User, s.Host, s.Cwd)
	if len(s.Files) > 0 || len(s.Dirs) > 0 {
		var made []string
		for p := range s.Files {
			made = append(made, p)
		}
		for p := range s.Dirs {
			made = append(made, p+"/")
		}
		sort.Strings(made)
		if len(made) > 12 {
			made = made[:12]
		}
		fmt.Fprintf(&sb, "\ncreated by user: %s", strings.Join(made, ", "))
	}
	if len(s.Gone) > 0 {
		var gone []string
		for p := range s.Gone {
			gone = append(gone, p)
		}
		sort.Strings(gone)
		if len(gone) > 12 {
			gone = gone[:12]
		}
		fmt.Fprintf(&sb, "\nremoved by user: %s", strings.Join(gone, ", "))
	}
	if n := len(s.History); n > 0 {
		h := s.History
		if n > 8 {
			h = h[n-8:]
		}
		fmt.Fprintf(&sb, "\nrecent commands: %s", strings.Join(h, " ; "))
	}
	return sb.String()
}

// abs resolves p against the cwd, expanding a leading ~.
func (s *State) abs(p string) string {
	switch {
	case p == "~":
		p = s.Home
	case strings.HasPrefix(p, "~/"):
		p = s.Home + p[1:]
	case !strings.HasPrefix(p, "/"):
		p = s.Cwd + "/" + p
	}
	return path.Clean(p)
}

func (s *State) isGone(p string) bool {
	for g := range s.Gone {
		if p == g || strings.HasPrefix(p, g+"/") {
			return true
		}
	}
	return false
}

// allFiles returns every visible file path (base + created, minus removed).
func (s *State) allFiles() map[string]string {
	out := map[string]string{}
	for k, v := range baseFiles {
		k = strings.Replace(k, "~", s.Home, 1)
		v = strings.ReplaceAll(v, "{user}", s.User)
		v = strings.ReplaceAll(v, "{home}", s.Home)
		out[k] = v
	}
	for k, v := range s.Files {
		out[k] = v
	}
	for k := range out {
		if s.isGone(k) {
			delete(out, k)
		}
	}
	return out
}

func (s *State) allDirs(files map[string]string) map[string]bool {
	dirs := map[string]bool{"/": true}
	add := func(p string) {
		for p = path.Dir(p); p != "/" && p != "."; p = path.Dir(p) {
			dirs[p] = true
		}
	}
	for f := range files {
		add(f)
	}
	for d := range baseDirs {
		dirs[strings.Replace(d, "~", s.Home, 1)] = true
	}
	for d := range s.Dirs {
		dirs[d] = true
		add(d)
	}
	for d := range dirs {
		if s.isGone(d) {
			delete(dirs, d)
		}
	}
	return dirs
}

type fsEntry struct {
	Name  string
	Dir   bool
	Size  int
	Fresh bool
}

// stat reports whether abs exists and whether it is a directory.
func (s *State) stat(abs string) (exists, dir bool) {
	files := s.allFiles()
	if _, ok := files[abs]; ok {
		return true, false
	}
	return s.allDirs(files)[abs], s.allDirs(files)[abs]
}

func (s *State) readFile(abs string) (string, bool) {
	c, ok := s.allFiles()[abs]
	return c, ok
}

// list returns the children of directory abs, sorted by name.
func (s *State) list(abs string) []fsEntry {
	files := s.allFiles()
	dirs := s.allDirs(files)
	prefix := abs
	if prefix != "/" {
		prefix += "/"
	}
	seen := map[string]fsEntry{}
	for f, c := range files {
		if strings.HasPrefix(f, prefix) && !strings.Contains(f[len(prefix):], "/") {
			_, fresh := s.Files[f]
			seen[f[len(prefix):]] = fsEntry{Name: f[len(prefix):], Size: len(c), Fresh: fresh}
		}
	}
	for d := range dirs {
		if d != abs && strings.HasPrefix(d, prefix) && !strings.Contains(d[len(prefix):], "/") {
			seen[d[len(prefix):]] = fsEntry{Name: d[len(prefix):], Dir: true, Size: 4096, Fresh: s.Dirs[d]}
		}
	}
	out := make([]fsEntry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(strings.TrimPrefix(out[i].Name, ".")) < strings.ToLower(strings.TrimPrefix(out[j].Name, "."))
	})
	return out
}

func (s *State) writeFile(abs, content string, appendTo bool) {
	delete(s.Gone, abs)
	if _, exists := s.Files[abs]; !exists && len(s.Files) >= maxFiles {
		return
	}
	if appendTo {
		if old, ok := s.readFile(abs); ok {
			content = old + content
		}
	}
	s.Files[abs] = clip(content, maxFileSize)
}

func (s *State) remove(abs string) {
	delete(s.Files, abs)
	delete(s.Dirs, abs)
	for f := range s.Files {
		if strings.HasPrefix(f, abs+"/") {
			delete(s.Files, f)
		}
	}
	s.Gone[abs] = true
}

var fixedTime = time.Date(2024, 1, 12, 9, 41, 0, 0, time.UTC)
