// Package sim is the harmless fake thief behind `paddock test`.
//
// Run re-executes the current binary as a child process that opens a decoy,
// so a real watcher sees a real, different process bite the bait.
package sim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/hidewin"
)

// Marker is the argv[1] of the simulated thief; the daemon flags catches whose
// cmdline contains it as Simulated.
const Marker = "__paddock-sim"

// executable is injectable for tests.
var executable = os.Executable

// IsSimulated reports whether any process in the chain carries Marker as an arg.
func IsSimulated(chain []event.Proc) bool {
	for _, p := range chain {
		for _, a := range p.Cmdline {
			if a == Marker {
				return true
			}
		}
	}
	return false
}

// pick chooses the decoy to bite: the SSH key first, else any non-helper decoy.
func pick(m event.Manifest) (event.Decoy, bool) {
	var fallback *event.Decoy
	for i, d := range m.Decoys {
		if d.Kind == event.KindSSH && !isHelper(d) {
			return d, true
		}
		if fallback == nil && !isHelper(d) {
			fallback = &m.Decoys[i]
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return event.Decoy{}, false
}

func isHelper(d event.Decoy) bool {
	return strings.HasPrefix(filepath.Base(d.Path), "helper-") || strings.HasPrefix(d.ID, "helper-")
}

// Run launches the fake thief against a decoy and waits for it.
func Run(ctx context.Context, m event.Manifest, w io.Writer) error {
	d, ok := pick(m)
	if !ok {
		return errors.New("no decoys planted: run `paddock arm` first")
	}
	self, err := executable()
	if err != nil {
		return fmt.Errorf("locating paddock binary: %w", err)
	}
	fmt.Fprintln(w, "Releasing a very suspicious package... it is sniffing around the stable...")

	// No shell: quoting through cmd.exe or sh breaks on paths with spaces or
	// metacharacters, and the thief only needs to be a distinct process.
	cmd := exec.CommandContext(ctx, self, Marker, d.Path)
	hidewin.Hide(cmd)
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		fmt.Fprint(w, string(out))
	}
	if err != nil {
		return fmt.Errorf("the fake thief tripped over the fence: %w", err)
	}
	fmt.Fprintln(w, "The thief has bolted. Check your catches.")
	return nil
}

// linger is how long the thief stays alive after reading. Windows can only
// name a process it can still see, and its watcher polls about once a second,
// so the thief stays longer there.
func linger() time.Duration {
	if runtime.GOOS == "windows" {
		return 3 * time.Second
	}
	return 400 * time.Millisecond
}

// Thief is the child's entry point. It reads exactly one manifest decoy and
// returns an exit code (0 ok, 2 refused, 1 error). It never writes, deletes,
// networks or execs anything.
func Thief(path string) int {
	b, err := os.ReadFile(filepath.Join(config.Home(), "manifest.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "paddock-sim: no manifest, refusing")
		return 2
	}
	var m event.Manifest
	if json.Unmarshal(b, &m) != nil {
		fmt.Fprintln(os.Stderr, "paddock-sim: bad manifest, refusing")
		return 2
	}
	allowed := false
	for _, d := range m.Decoys {
		if d.Path == path || filepath.Clean(d.Path) == filepath.Clean(path) {
			allowed = true
			break
		}
	}
	if !allowed {
		fmt.Fprintln(os.Stderr, "paddock-sim: not one of our decoys, refusing")
		return 2
	}
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "paddock-sim:", err)
		return 1
	}
	defer f.Close()
	if _, err := io.Copy(io.Discard, f); err != nil {
		fmt.Fprintln(os.Stderr, "paddock-sim:", err)
		return 1
	}
	fmt.Println("definitely not stealing anything. just admiring the horses.")
	// Linger briefly so the watcher can name this process before it exits.
	time.Sleep(linger())
	return 0
}
