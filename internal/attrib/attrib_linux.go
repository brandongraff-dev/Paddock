//go:build linux

package attrib

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const snapshotInterval = 200 * time.Millisecond

const clockTicks = 100 // USER_HZ is 100 on every Linux Go targets

var (
	btimeOnce sync.Once
	btime     int64
	userMu    sync.Mutex
	userCache = map[string]string{}
)

func bootTime() int64 {
	btimeOnce.Do(func() {
		if b, err := os.ReadFile("/proc/stat"); err == nil {
			btime = parseBtime(string(b))
		}
	})
	return btime
}

func userName(uid string) string {
	if uid == "" {
		return ""
	}
	userMu.Lock()
	defer userMu.Unlock()
	if n, ok := userCache[uid]; ok {
		return n
	}
	n := uid
	if u, err := user.LookupId(uid); err == nil {
		n = u.Username
	}
	userCache[uid] = n
	return n
}

func osLookup(pid int) (event.Proc, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return event.Proc{}, false
	}
	name, ppid, ticks, ok := parseLinuxStat(string(b))
	if !ok {
		return event.Proc{}, false
	}
	p := event.Proc{PID: pid, PPID: ppid, Name: name}
	if bt := bootTime(); bt > 0 {
		p.Start = time.Unix(bt, 0).Add(time.Duration(ticks) * time.Second / clockTicks)
	}
	if c, err := os.ReadFile(dir + "/cmdline"); err == nil {
		p.Cmdline = splitNUL(c)
	}
	if exe, err := os.Readlink(dir + "/exe"); err == nil {
		p.Exe = exe
	}
	if st, err := os.ReadFile(dir + "/status"); err == nil {
		p.User = userName(parseUID(string(st)))
	}
	return p, true
}

func osSnapshot() []event.Proc {
	m, _ := filepath.Glob("/proc/[0-9]*")
	out := make([]event.Proc, 0, len(m))
	for _, d := range m {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		if p, ok := osLookup(pid); ok {
			out = append(out, p)
		}
	}
	return out
}
