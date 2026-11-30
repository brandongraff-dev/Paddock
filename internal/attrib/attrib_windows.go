//go:build windows

package attrib

import (
	"fmt"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/brandongraff-dev/paddock/internal/event"
)

const snapshotInterval = 1500 * time.Millisecond

const cimBase = `$ErrorActionPreference='SilentlyContinue';` +
	`Get-CimInstance Win32_Process%s | ForEach-Object {` +
	`[pscustomobject]@{ProcessId=$_.ProcessId;ParentProcessId=$_.ParentProcessId;Name=$_.Name;` +
	`ExecutablePath=$_.ExecutablePath;CommandLine=$_.CommandLine;` +
	`Start=([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds();User=%s}` +
	`} | ConvertTo-Json -Compress`

func runCIM(script string) []event.Proc {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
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
