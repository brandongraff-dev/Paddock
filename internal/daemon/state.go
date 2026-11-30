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
)

// File names under config.Home().
const (
	pidName    = "daemon.pid"
	logName    = "daemon.log"
	infoName   = "daemon.json"
	windowName = "test-window"
	selfName   = "self-read"
)

// PIDFile, LogFile and InfoFile locate the daemon's state files.
func PIDFile() string  { return filepath.Join(config.Home(), pidName) }
func LogFile() string  { return filepath.Join(config.Home(), logName) }
func InfoFile() string { return filepath.Join(config.Home(), infoName) }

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
	b, err := os.ReadFile(InfoFile())
	if err != nil {
		return i, err
	}
	return i, json.Unmarshal(b, &i)
}

func writeInfo(i Info) {
	b, _ := json.MarshalIndent(i, "", "  ")
	_ = os.WriteFile(InfoFile(), b, 0o600)
}

// ReadPID returns the pid in daemon.pid, or 0.
func ReadPID() int {
	b, err := os.ReadFile(PIDFile())
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Running reports whether a daemon process is alive, and its pid.
func Running() (int, bool) {
	pid := ReadPID()
	if pid <= 0 || pid == os.Getpid() {
		return pid, false
	}
	return pid, processAlive(pid)
}

// Stop asks the daemon to exit and waits briefly. It returns an error if the
// process is still alive (for instance it belongs to another user).
func Stop() error {
	pid, ok := Running()
	if !ok {
		_ = os.Remove(PIDFile())
		return nil
	}
	if err := terminate(pid); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if !processAlive(pid) {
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
	_ = os.WriteFile(filepath.Join(config.Home(), windowName),
		[]byte(time.Now().Add(d).UTC().Format(time.RFC3339Nano)), 0o600)
}

// ClearTest removes the marker.
func ClearTest() { _ = os.Remove(filepath.Join(config.Home(), windowName)) }

func testActive() bool {
	b, err := os.ReadFile(filepath.Join(config.Home(), windowName))
	if err != nil {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	return err == nil && time.Now().Before(t)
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
	_ = os.WriteFile(p, []byte(fmt.Sprintf("%d %d", os.Getpid(), time.Now().Add(10*time.Second).UnixNano())), 0o600)
	return func() {
		time.Sleep(250 * time.Millisecond) // let queued kernel events be read first
		_ = os.Remove(p)
	}
}

func quietPID() int {
	b, err := os.ReadFile(filepath.Join(config.Home(), selfName))
	if err != nil {
		return 0
	}
	var pid int
	var exp int64
	if _, err := fmt.Sscanf(string(b), "%d %d", &pid, &exp); err != nil || time.Now().UnixNano() > exp {
		return 0
	}
	return pid
}
