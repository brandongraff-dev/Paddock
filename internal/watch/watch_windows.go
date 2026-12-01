package watch

import (
	"bytes"
	"context"
	"fmt"
	"github.com/brandongraff-dev/paddock/internal/hidewin"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// Windows backend: put a SACL audit entry (Everyone, ReadData, success) on
// each decoy, enable the "File System" audit subcategory, then tail Security
// event 4663 with wevtutil. Needs Administrator (SeSecurityPrivilege); if not
// elevated or setup fails we fall back to polling.
//
// The audit policy is switched on with auditpol using the subcategory GUID
// (locale independent) and is left on at disarm because we cannot know
// whether it was on before; Cleanup only removes the per-file SACL entries.

const fileSystemAuditGUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"

type winWatcher struct {
	mu       sync.Mutex
	name     string
	degraded string
}

func newPlatform() event.Watcher { return &winWatcher{name: "security-log"} }

func (w *winWatcher) Name() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

// Degraded returns why polling is in use ("" if the audit log backend works).
func (w *winWatcher) Degraded() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.degraded
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Describe reports what the backend can do for `paddock doctor`.
func Describe() (string, bool, string) {
	if !elevated() {
		return "poll", true, "run from an Administrator terminal for process attribution (Security audit log); otherwise only access-time polling"
	}
	return "security-log", false, "Administrator: process attribution via Security event 4663"
}

func ps(script string) ([]byte, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	hidewin.Hide(cmd) // the guard has no console; every child would flash its own window
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// auditpolArgs switches on success auditing for the "File System" subcategory.
func auditpolArgs() []string {
	return []string{"/set", "/subcategory:" + fileSystemAuditGUID, "/success:enable"}
}

// enableFileAudit runs auditpol directly. It must not go through PowerShell:
// there the braces of the subcategory GUID start a script block, auditpol
// receives a mangled argument and fails, and the guard silently falls back
// to polling ("Limited") even with Administrator rights.
func enableFileAudit() ([]byte, error) {
	cmd := exec.Command("auditpol", auditpolArgs()...)
	hidewin.Hide(cmd)
	return cmd.CombinedOutput()
}

func quote(p string) string { return "'" + strings.ReplaceAll(p, "'", "''") + "'" }

// The audit rule names Everyone by SID (S-1-1-0): the account's display name
// is translated on non-English Windows ("Jeder", "Tout le monde") and would
// not resolve there.
const ruleExpr = `(New-Object System.Security.AccessControl.FileSystemAuditRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')),'ReadData','None','None','Success'))`

func addSACL(p string) error {
	out, err := ps(fmt.Sprintf(`$p=%s; $a=Get-Acl -Path $p -Audit; $a.AddAuditRule(%s); Set-Acl -Path $p -AclObject $a`, quote(p), ruleExpr))
	if err != nil {
		return fmt.Errorf("set audit on %s: %v: %s", p, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Cleanup removes the SACL entries Paddock added to the given decoys. Call it
// on disarm before deleting the files. Missing files are ignored.
func Cleanup(paths []string) error {
	var first error
	for _, p := range paths {
		out, err := ps(fmt.Sprintf(`$p=%s; if (Test-Path -LiteralPath $p) { $a=Get-Acl -Path $p -Audit; [void]$a.RemoveAuditRuleSpecific(%s); Set-Acl -Path $p -AclObject $a }`, quote(p), ruleExpr))
		if err != nil && first == nil {
			first = fmt.Errorf("clear audit on %s: %v: %s", p, err, strings.TrimSpace(string(out)))
		}
	}
	return first
}

func (w *winWatcher) fallback(ctx context.Context, paths []string, out chan<- event.Bite, why string) error {
	w.mu.Lock()
	w.name, w.degraded = "poll", why+"; polling atime, no PID attribution"
	w.mu.Unlock()
	return NewPoll(500*time.Millisecond).Run(ctx, paths, out)
}

func wevt(query string, count int, newestFirst bool) (string, error) {
	cmd := exec.Command("wevtutil", "qe", "Security", "/q:"+query, "/f:xml",
		fmt.Sprintf("/c:%d", count), fmt.Sprintf("/rd:%t", newestFirst))
	hidewin.Hide(cmd)
	b, err := cmd.Output()
	return string(b), err
}

func (w *winWatcher) Run(ctx context.Context, paths []string, out chan<- event.Bite) error {
	if !elevated() {
		return w.fallback(ctx, paths, out, "not running as Administrator")
	}
	if b, err := enableFileAudit(); err != nil {
		return w.fallback(ctx, paths, out, "auditpol failed: "+strings.TrimSpace(string(b)))
	}
	armed := 0
	for _, p := range paths {
		if addSACL(p) == nil {
			armed++
		}
	}
	if armed == 0 && len(paths) > 0 {
		return w.fallback(ctx, paths, out, "could not set audit entries on decoys")
	}
	// Start after the newest existing record so old events are not replayed.
	var last uint64
	if raw, err := wevt("*", 1, true); err == nil {
		if recs, err := parseAnyRecordID(raw); err == nil {
			last = recs
		}
	}
	d, set := newDeduper(), newPathSet(paths)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		q := fmt.Sprintf("*[System[(EventID=4663) and (EventRecordID > %d)]]", last)
		raw, err := wevt(q, 500, false)
		if err != nil {
			continue
		}
		recs, err := parseEvent4663(raw)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if r.RecordID > last {
				last = r.RecordID
			}
			if r.Mask&1 == 0 {
				continue
			}
			p, ok := set.lookup(r.Path)
			if !ok {
				continue
			}
			d.send(ctx, out, event.Bite{Time: r.Time, Path: p, PID: r.PID, Op: "read"})
		}
	}
}
