//go:build windows

package attrib

import (
	"fmt"
	"github.com/brandongraff-dev/paddock/internal/hidewin"
	"os/exec"
	"strconv"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const snapshotInterval = 1500 * time.Millisecond

// Each PowerShell lookup costs 0.3-1s, and a chain has many hops. A table
// entry from the rolling snapshot is good enough, so use it when it is recent.
func init() { tableFresh = 5 * time.Second }

const cimBase = `$ErrorActionPreference='SilentlyContinue';` +
	`Get-CimInstance Win32_Process%s | ForEach-Object {` +
	`[pscustomobject]@{ProcessId=$_.ProcessId;ParentProcessId=$_.ParentProcessId;Name=$_.Name;` +
	`ExecutablePath=$_.ExecutablePath;CommandLine=$_.CommandLine;` +
	`Start=([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds();User=%s}` +
	`} | ConvertTo-Json -Compress`

func runCIM(script string) []event.Proc {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	hidewin.Hide(cmd)
	b, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseCIM(b)
}

func osLookup(pid int) (event.Proc, bool) {
	script := sprintf(cimBase, ` -Filter "ProcessId=`+strconv.Itoa(pid)+`"`,
		`(Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User`)
	ps := runCIM(script)
	if len(ps) == 0 {
		return event.Proc{}, false
	}
	return ps[0], true
}

// Snapshots skip the owner lookup to stay cheap. wmic is not used: it is
// removed from current Windows builds.
func osSnapshot() []event.Proc { return runCIM(sprintf(cimBase, "", `''`)) }

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
