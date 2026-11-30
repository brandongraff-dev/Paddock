//go:build darwin

package attrib

import (
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const snapshotInterval = 500 * time.Millisecond

// psProcs runs ps twice (comm is unambiguous only when it is last) and joins by pid.
func psProcs(sel ...string) []event.Proc {
	// Force a stable C locale so lstart parses.
	run := func(cols string) string {
		args := append([]string{"-o", cols}, sel...)
		cmd := exec.Command("ps", args...)
		cmd.Env = append(cmd.Environ(), "LC_ALL=C")
		b, _ := cmd.Output()
		return string(b)
	}
	var procs []event.Proc
	for _, l := range strings.Split(run("pid=,ppid=,user=,lstart=,comm="), "\n") {
		if p, ok := parsePSLine(l, time.Local); ok {
			procs = append(procs, p)
		}
	}
	args := parsePSArgs(run("pid=,args="))
	for i := range procs {
		procs[i].Cmdline = args[procs[i].PID]
	}
	return procs
}

func osLookup(pid int) (event.Proc, bool) {
	ps := psProcs("-p", strconv.Itoa(pid))
	if len(ps) == 0 {
		return event.Proc{}, false
	}
	return ps[0], true
}

func osSnapshot() []event.Proc { return psProcs("-A") }
