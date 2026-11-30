package daemon

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/brandongraff-dev/paddock/internal/event"
)

// Builtin is the list of well-known indexers, scanners and backup agents that
// legitimately walk the whole disk. They are matched by process name, case
// insensitively, with a trailing ".exe" ignored. Backup tools like rsync or
// restic are deliberately NOT here (a thief can call itself rsync); users can
// add them with `paddock allow`.
var Builtin = []string{
	// macOS
	"mds", "mds_stores", "mdworker", "mdworker_shared", "mdsync", "corespotlightd",
	"backupd", "backupd-helper", "fseventsd", "XProtect", "syspolicyd",
	// Windows
	"MsMpEng", "MpCmdRun", "MpDefenderCoreService", "NisSrv", "SearchIndexer",
	"SearchProtocolHost", "SearchFilterHost", "SecurityHealthService",
	// Linux
	"tracker-miner-fs", "tracker-miner-fs-3", "tracker-extract", "tracker-extract-3",
	"localsearch-3", "updatedb", "updatedb.mlocate", "plocate-updatedb",
	"baloo_file", "baloo_file_extractor", "clamd", "clamscan", "freshclam",
	// cloud sync, backup and other antivirus agents that walk whole folders
	"OneDrive", "FileCoAuth", "Dropbox", "GoogleDriveFS", "Google Drive", "bird", "cloudd",
	"fileproviderd", "FileProvider", "Backblaze", "bztransmit", "bzserv", "CrashPlanService",
	"Arq", "ArqAgent", "NortonSecurity", "NortonUI", "McAfee", "mcshield", "avast", "AvastSvc",
	"avgsvc", "ekrn", "avp", "SentinelAgent", "falcond", "falcon-sensor", "CSFalconService",
	"MBAMService", "wsc_proxy",
}

// trustedDirs are where genuine system tools live. A bare process name proves
// nothing (any process can call itself `updatedb`), so a built-in name only
// counts when the binary also sits in one of these places.
var trustedDirs = []string{
	"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/",
	"/system/", "/library/", "/applications/",
	`c:\windows\`, `c:\program files\`, `c:\program files (x86)\`, `c:\programdata\microsoft\`,
}

func trustedExe(exe string) bool {
	if exe == "" {
		return true // not attributable; nothing to contradict the name
	}
	e := strings.ToLower(filepath.ToSlash(exe))
	for _, d := range trustedDirs {
		if strings.HasPrefix(e, strings.ToLower(filepath.ToSlash(d))) {
			return true
		}
	}
	return false
}

// Interpreters are what supply-chain malware runs inside. Allow-listing one
// would blind Paddock to the main threat, so `paddock allow` refuses them
// without --force and suggestions never offer them.
var Interpreters = []string{
	"node", "nodejs", "npm", "npx", "yarn", "pnpm", "bun", "deno", "python", "python2", "python3",
	"pip", "pip3", "ruby", "perl", "php", "java", "go", "sh", "bash", "zsh", "dash", "fish",
	"pwsh", "powershell", "cmd", "curl", "wget", "cp", "cat", "tar", "base64", "scp", "ssh",
}

// IsInterpreter reports whether allow-listing name would be dangerous.
func IsInterpreter(name string) bool {
	n := norm(name)
	for _, i := range Interpreters {
		if n == i || strings.HasPrefix(n, i) && len(n) > len(i) && strings.Trim(n[len(i):], "0123456789.") == "" {
			return true
		}
	}
	return false
}

// Ignore decides which reading processes are not worth a catch.
type Ignore struct {
	mu   sync.RWMutex
	user map[string]bool
}

// NewIgnore builds a matcher from the user's allow list plus Builtin.
func NewIgnore(user []string) *Ignore {
	i := &Ignore{}
	i.Set(user)
	return i
}

// Set replaces the user's allow list (hot reload).
func (i *Ignore) Set(user []string) {
	m := map[string]bool{}
	for _, u := range user {
		if k := norm(u); k != "" {
			m[k] = true
		}
	}
	i.mu.Lock()
	i.user = m
	i.mu.Unlock()
}

func norm(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.TrimSuffix(n, ".exe")
}

var builtinSet = func() map[string]bool {
	m := map[string]bool{}
	for _, b := range Builtin {
		m[norm(b)] = true
	}
	return m
}()

// IsBuiltin reports whether name is on the built-in list.
func IsBuiltin(name string) bool { return builtinSet[norm(name)] }

// MatchProc reports whether the reading process is ignored: a user entry by
// name, or a built-in name whose binary lives in a system directory.
func (i *Ignore) MatchProc(p event.Proc) bool {
	k := norm(p.Name)
	if k == "" {
		return false
	}
	if builtinSet[k] && trustedExe(p.Exe) {
		return true
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.user[k]
}

// Match reports whether a process name is ignored (names only; see MatchProc).
func (i *Ignore) Match(name string) bool {
	k := norm(name)
	if k == "" {
		return false
	}
	if builtinSet[k] {
		return true
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.user[k]
}

// Suggestion is a process that read decoys during learning mode.
type Suggestion struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Suggestions summarizes learning-mode catches into "maybe allow these" hints,
// most frequent first. Simulated catches and already-ignored names are skipped.
func Suggestions(catches []event.Catch, ign *Ignore) []Suggestion {
	counts := map[string]int{}
	for _, c := range catches {
		if !c.Learning || c.Simulated || len(c.Chain) == 0 {
			continue
		}
		n := c.Chain[0].Name
		if n == "" || IsInterpreter(n) || c.Severity == event.SevHigh || c.Package != "" || (ign != nil && ign.Match(n)) {
			continue
		}
		counts[n]++
	}
	var out []Suggestion
	for n, c := range counts {
		out = append(out, Suggestion{n, c})
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Count != out[b].Count {
			return out[a].Count > out[b].Count
		}
		return out[a].Name < out[b].Name
	})
	return out
}
