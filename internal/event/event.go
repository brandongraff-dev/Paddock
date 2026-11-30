// Package event holds the shared types every Paddock component speaks.
package event

import (
	"context"
	"time"
)

// Severity of a catch, decided by parentage (see attrib.Classify).
const (
	SevLow    = "low"
	SevMedium = "medium"
	SevHigh   = "high"
)

// Decoy kinds.
const (
	KindSSH      = "ssh"
	KindAWS      = "aws"
	KindKube     = "kube"
	KindEnv      = "env"
	KindWallet   = "wallet"
	KindRecovery = "recovery"
)

// Decoy is one planted bait file.
type Decoy struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Token      string `json:"token"`                // unique marker embedded in the file so a leak traces to this install
	Breadcrumb string `json:"breadcrumb,omitempty"` // v2: what it points at (e.g. fake ssh host:port)
}

// Manifest is everything the planter created. Disarm removes exactly this.
type Manifest struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	InstallID string    `json:"install_id"`
	Decoys    []Decoy   `json:"decoys"`
	Dirs      []string  `json:"dirs"` // directories Paddock created (removed on disarm only if empty)
}

// Bite is the raw event a Watcher emits: some process opened a decoy.
type Bite struct {
	Time time.Time `json:"time"`
	Path string    `json:"path"`
	PID  int       `json:"pid"`
	Op   string    `json:"op"` // "open", "read", ...
}

// Proc describes one process in a parent chain (index 0 = the reader).
type Proc struct {
	PID     int       `json:"pid"`
	PPID    int       `json:"ppid"`
	Name    string    `json:"name"`
	Exe     string    `json:"exe,omitempty"`
	Cmdline []string  `json:"cmdline,omitempty"`
	User    string    `json:"user,omitempty"`
	Start   time.Time `json:"start,omitempty"`
}

// Catch is a stored, attributed event. Hash chains it to the previous one.
type Catch struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	DecoyID   string    `json:"decoy_id"`
	DecoyPath string    `json:"decoy_path"`
	DecoyKind string    `json:"decoy_kind"`
	Severity  string    `json:"severity"`
	Chain     []Proc    `json:"chain"`             // reader first, then its parents up to init/shell
	Summary   string    `json:"summary"`           // factual one-liner: `node read a decoy credential (npm install foo)`
	Package   string    `json:"package,omitempty"` // package-manager command behind it, if any
	Simulated bool      `json:"simulated"`         // true for `paddock test`
	Learning  bool      `json:"learning"`          // logged quietly during learning mode
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
}

// Session is one recorded fake-world (v2) interaction.
type Session struct {
	ID      string    `json:"id"`
	CatchID string    `json:"catch_id,omitempty"`
	Service string    `json:"service"` // ssh, http, db
	Remote  string    `json:"remote"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitempty"`
	Frames  []Frame   `json:"frames"`
}

// Frame is one timed input/output chunk of a session.
type Frame struct {
	T    float64 `json:"t"`   // seconds since session start
	Dir  string  `json:"dir"` // "in" (thief) or "out" (fake world)
	Data string  `json:"data"`
}

// Watcher reports which process opens which decoy. One implementation per OS.
type Watcher interface {
	Name() string
	// Run blocks until ctx ends, sending a Bite for every open of any path in paths.
	Run(ctx context.Context, paths []string, out chan<- Bite) error
}
