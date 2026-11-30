package daemon

import (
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

// Match reports whether a process name is ignored.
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
		if n == "" || (ign != nil && ign.Match(n)) {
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
