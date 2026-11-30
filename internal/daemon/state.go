package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/safefs"
)

// File names under config.Home().
const (
	pidName    = "daemon.pid"
	logName    = "daemon.log"
	infoName   = "daemon.json"
	lockName   = "daemon.lock"
	windowName = "test-window"
	selfName   = "self-read"
)

// PIDFile, LogFile and InfoFile locate the daemon's state files.
func PIDFile() string  { return filepath.Join(config.Home(), pidName) }
func LogFile() string  { return filepath.Join(config.Home(), logName) }
func InfoFile() string { return filepath.Join(config.Home(), infoName) }

// LockFile is held (flock/LockFileEx) by a live daemon for its whole life.
func LockFile() string { return filepath.Join(config.Home(), lockName) }

// Caps on how long a window file may vouch for a read. The files live in the
// user's directory, so a hostile process could write any expiry into them.
const (
	maxSelfWindow = 10 * time.Second
	maxTestWindow = 10 * time.Minute
)

// fileFresh reads a small window file and returns its content when the file
// was modified no more than max ago.
func fileFresh(name string, max time.Duration) (string, bool) {
	p := filepath.Join(config.Home(), name)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || time.Since(fi.ModTime()) > max {
		return "", false
	}
	b, err := safefs.ReadFile(p)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// Info is what a running daemon publishes for `paddock status`.
type Info struct {
	PID       int       `json:"pid"`
	Started   time.Time `json:"started"`
	Watcher   string    `json:"watcher"`
	Degraded  string    `json:"degraded"` // "" = best backend
	Listen    string    `json:"listen"`
	FakeWorld bool      `json:"fake_world"`
	Version   string    `json:"version"`
}

// ReadInfo loads daemon.json.
func ReadInfo() (Info, error) {
	var i Info
	b, err := safefs.ReadFile(InfoFile())
	if err != nil {
		return i, err
	}
	return i, json.Unmarshal(b, &i)
}

func writeInfo(i Info) {
	b, _ := json.MarshalIndent(i, "", "  ")
	_ = safefs.WriteFile(InfoFile(), b, 0o600)
}

// ReadPID returns the pid in daemon.pid, or 0.
func ReadPID() int {
	b, err := safefs.ReadFile(PIDFile())
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Running reports whether a daemon is alive, and its pid. Liveness is the
// daemon's lock on daemon.lock, not the pid file, so a stale pid file left by
// a crash (and a recycled pid) can never make us believe in, or kill, a stranger.
func Running() (int, bool) {
	if !safefs.Held(LockFile()) {
		return 0, false
	}
	return ReadPID(), true
}

// Stop asks the daemon to exit and waits briefly. It returns an error if the
// process is still alive (for instance it belongs to another user).
func Stop() error {
	pid, ok := Running()
	if !ok {
		_ = os.Remove(PIDFile())
		return nil
	}
	if pid <= 0 || !processAlive(pid) || !isPaddock(pid) {
		return fmt.Errorf("a daemon holds the lock but pid %d is not a Paddock process; stop the service (paddock svc-uninstall) instead", pid)
	}
	if err := terminate(pid); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if _, still := Running(); !still {
			_ = os.Remove(PIDFile())
			_ = os.Remove(InfoFile())
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the daemon did not exit")
}

// MarkTest tells a running daemon that a `paddock test` is under way, so
// reads it cannot attribute (poll backend) are filed as simulated.
func MarkTest(d time.Duration) {
	_ = os.MkdirAll(config.Home(), 0o700)
	_ = safefs.WriteFile(filepath.Join(config.Home(), windowName),
		[]byte(time.Now().Add(d).UTC().Format(time.RFC3339Nano)), 0o600)
}

// ClearTest removes the marker.
func ClearTest() { _ = os.Remove(filepath.Join(config.Home(), windowName)) }

func testActive() bool {
	v, ok := fileFresh(windowName, maxTestWindow)
	if !ok {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	return err == nil && time.Now().Before(t) && t.Before(time.Now().Add(maxTestWindow))
}

// TestActive is exported for the in-process test pipeline.
func TestActive() bool { return testActive() }

// QuietSelf marks the calling process as about to read decoys for a good
// reason (status and doctor hash them to check integrity). The daemon then
// drops bites from exactly this PID until the returned func is called. The
// PID comes from the kernel, so it works even if the process exits at once.
func QuietSelf() (done func()) {
	_ = os.MkdirAll(config.Home(), 0o700)
	p := filepath.Join(config.Home(), selfName)
	_ = safefs.WriteFile(p, []byte(fmt.Sprintf("%d %d", os.Getpid(), time.Now().Add(maxSelfWindow).UnixNano())), 0o600)
	return func() {
		time.Sleep(250 * time.Millisecond) // let queued kernel events be read first
		_ = os.Remove(p)
	}
}

// quietPID returns the pid that announced a status/doctor read and whether
// the announcement is current. The expiry is capped by the file's mtime, so a
// far-future value written by a hostile process buys at most ten seconds.
func quietPID() (int, bool) {
	v, ok := fileFresh(selfName, maxSelfWindow+time.Second)
	if !ok {
		return 0, false
	}
	var pid int
	var exp int64
	if _, err := fmt.Sscanf(v, "%d %d", &pid, &exp); err != nil || time.Now().UnixNano() > exp {
		return 0, false
	}
	return pid, true
}
