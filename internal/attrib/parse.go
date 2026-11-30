package attrib

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// parseLinuxStat parses /proc/<pid>/stat. The comm field may contain spaces
// and parens, so split on the last ')'. startTicks is clock ticks since boot.
func parseLinuxStat(s string) (name string, ppid int, startTicks uint64, ok bool) {
	open := strings.IndexByte(s, '(')
	end := strings.LastIndexByte(s, ')')
	if open < 0 || end < open {
		return "", 0, 0, false
	}
	f := strings.Fields(s[end+1:])
	if len(f) < 20 {
		return "", 0, 0, false
	}
	pp, err1 := strconv.Atoi(f[1])
	st, err2 := strconv.ParseUint(f[19], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, 0, false
	}
	return s[open+1 : end], pp, st, true
}

// parseUID extracts the real uid from /proc/<pid>/status.
func parseUID(status string) string {
	for _, l := range strings.Split(status, "\n") {
		if strings.HasPrefix(l, "Uid:") {
			if f := strings.Fields(l); len(f) > 1 {
				return f[1]
			}
		}
	}
	return ""
}

// parseBtime extracts boot time (unix seconds) from /proc/stat.
func parseBtime(stat string) int64 {
	for _, l := range strings.Split(stat, "\n") {
		if strings.HasPrefix(l, "btime ") {
			n, _ := strconv.ParseInt(strings.TrimSpace(l[6:]), 10, 64)
			return n
		}
	}
	return 0
}

// splitNUL splits a /proc cmdline blob.
func splitNUL(b []byte) []string {
	s := strings.TrimRight(string(b), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// parsePSLine parses one line of `ps -o pid=,ppid=,user=,lstart=,comm=`.
// lstart is five fields ("Mon Jan  2 15:04:05 2006"); comm is the rest and may hold spaces.
func parsePSLine(line string, loc *time.Location) (event.Proc, bool) {
	f := strings.Fields(line)
	if len(f) < 9 {
		return event.Proc{}, false
	}
	pid, err1 := strconv.Atoi(f[0])
	ppid, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil {
		return event.Proc{}, false
	}
	start, _ := time.ParseInLocation("Mon Jan 2 15:04:05 2006", strings.Join(f[3:8], " "), loc)
	// comm = everything after the 8th field, preserving inner spacing.
	rest := line
	for i := 0; i < 8; i++ {
		rest = strings.TrimLeft(rest, " \t")
		j := strings.IndexAny(rest, " \t")
		if j < 0 {
			return event.Proc{}, false
		}
		rest = rest[j:]
	}
	comm := strings.TrimSpace(rest)
	name := comm
	if i := strings.LastIndexByte(comm, '/'); i >= 0 && i < len(comm)-1 {
		name = comm[i+1:]
	}
	return event.Proc{PID: pid, PPID: ppid, Name: strings.TrimPrefix(name, "-"), Exe: comm, User: f[2], Start: start}, true
}

// parsePSArgs parses `ps -o pid=,args=` into pid -> argv (whitespace-split; lossy for quoted args).
func parsePSArgs(out string) map[int][]string {
	m := map[int][]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if pid, err := strconv.Atoi(f[0]); err == nil {
			m[pid] = f[1:]
		}
	}
	return m
}

// cimRow is one Win32_Process row as emitted by our PowerShell script.
type cimRow struct {
	ProcessID       int    `json:"ProcessId"`
	ParentProcessID int    `json:"ParentProcessId"`
	Name            string `json:"Name"`
	Path            string `json:"ExecutablePath"`
	CommandLine     string `json:"CommandLine"`
	StartMs         int64  `json:"Start"`
	User            string `json:"User"`
}

// parseCIM parses PowerShell ConvertTo-Json output: an array, or a bare object for one row.
func parseCIM(data []byte) []event.Proc {
	data = []byte(strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff")))
	if len(data) == 0 {
		return nil
	}
	var rows []cimRow
	if data[0] == '[' {
		if json.Unmarshal(data, &rows) != nil {
			return nil
		}
	} else {
		var r cimRow
		if json.Unmarshal(data, &r) != nil {
			return nil
		}
		rows = []cimRow{r}
	}
	out := make([]event.Proc, 0, len(rows))
	for _, r := range rows {
		if r.ProcessID == 0 && r.Name == "" {
			continue
		}
		p := event.Proc{PID: r.ProcessID, PPID: r.ParentProcessID, Name: r.Name, Exe: r.Path,
			Cmdline: splitWinCmdline(r.CommandLine), User: r.User}
		if r.StartMs > 0 {
			p.Start = time.UnixMilli(r.StartMs)
		}
		out = append(out, p)
	}
	return out
}

// splitWinCmdline splits a Windows command line, honouring double quotes.
func splitWinCmdline(s string) []string {
	var out []string
	var cur strings.Builder
	inQ, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			inQ, has = !inQ, true
		case (r == ' ' || r == '\t') && !inQ:
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}
