// Package planter plants fake credentials ("decoys") and removes them again.
//
// It only ever creates new files; it never edits or deletes anything it did
// not create. Everything it makes is listed in manifest.json, and Disarm
// removes exactly that list.
package planter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/safefs"
)

// Options controls what Arm plants.
type Options struct {
	UserHome    string   // default config.UserHome()
	Breadcrumbs bool     // v2: point decoys at the fake-world addresses
	Kinds       []string // empty = all applicable
}

const helperPrefix = "helper-"

func manifestPath() string { return filepath.Join(config.Home(), "manifest.json") }

// LoadManifest reads the manifest written by Arm.
func LoadManifest() (event.Manifest, error) {
	var m event.Manifest
	b, err := safefs.ReadFile(manifestPath())
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if err = ValidateManifest(m, config.UserHome()); err != nil {
		return event.Manifest{}, err
	}
	return m, nil
}

// under reports whether p is strictly inside dir (both cleaned, absolute).
func under(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// ValidateManifest refuses manifests that point outside the user's home: the
// manifest is a user-writable file, and Disarm (possibly as root) acts on it.
func ValidateManifest(m event.Manifest, userHome string) error {
	uh := filepath.Clean(userHome)
	ok := func(p string) bool {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") {
			return false
		}
		return under(uh, p)
	}
	for _, d := range m.Decoys {
		if !ok(d.Path) {
			return fmt.Errorf("manifest lists %q, which is not a path under %s; refusing to use it", d.Path, uh)
		}
	}
	for _, d := range m.Dirs {
		if !ok(d) {
			return fmt.Errorf("manifest lists directory %q, which is not under %s; refusing to use it", d, uh)
		}
		// never a first-level directory of the home itself (Documents, ...) unless Paddock made it
		_ = d
	}
	return nil
}

func saveManifest(m event.Manifest) error {
	if err := os.MkdirAll(config.Home(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return safefs.WriteFile(manifestPath(), b, 0o600)
}

// Paths returns the files worth watching (helper files excluded).
func Paths(m event.Manifest) []string {
	var out []string
	for _, d := range m.Decoys {
		if strings.HasPrefix(d.ID, helperPrefix) {
			continue
		}
		out = append(out, d.Path)
	}
	return out
}

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Verify returns the paths of manifest files that are missing or changed.
func Verify() ([]string, error) {
	m, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, d := range m.Decoys {
		b, err := os.ReadFile(d.Path)
		if err != nil || hashBytes(b) != d.SHA256 {
			bad = append(bad, d.Path)
		}
	}
	return bad, nil
}

// Disarm removes exactly the files in the manifest, then the directories
// Paddock created (only if empty), then the manifest itself. A decoy that was
// changed since it was planted (for instance `aws configure` appended real
// keys to it) is left in place.
func Disarm() (removed []string, err error) {
	removed, _, err = DisarmDetail()
	return removed, err
}

// DisarmDetail is Disarm that also reports files it left alone because they
// are no longer the decoy Paddock planted.
func DisarmDetail() (removed, kept []string, err error) {
	m, err := LoadManifest()
	if err != nil {
		return nil, nil, err
	}
	var firstErr error
	for _, d := range m.Decoys {
		if d.Path == "" {
			continue
		}
		fi, e := os.Lstat(d.Path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			if firstErr == nil {
				firstErr = e
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			kept = append(kept, d.Path)
			continue
		}
		if b, e := safefs.ReadFile(d.Path); e != nil || hashBytes(b) != d.SHA256 {
			kept = append(kept, d.Path)
			continue
		}
		switch e := os.Remove(d.Path); {
		case e == nil:
			removed = append(removed, d.Path)
		case errors.Is(e, os.ErrNotExist):
		default:
			if firstErr == nil {
				firstErr = e
			}
		}
	}
	dirs := append([]string(nil), m.Dirs...)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if fi, e := os.Lstat(d); e == nil && fi.IsDir() {
			_ = os.Remove(d) // fails harmlessly when not empty
		}
	}
	if firstErr != nil {
		return removed, kept, firstErr // keep the manifest so disarm can be retried
	}
	if e := os.Remove(manifestPath()); e != nil && !errors.Is(e, os.ErrNotExist) {
		return removed, kept, e
	}
	return removed, kept, nil
}

// plan accumulates what is created so a failure can be rolled back.
type plan struct {
	home  string
	owner *owner // set when running as root on someone else's home
	m     *event.Manifest
	dirs  map[string]bool
	files []string
}

func (p *plan) mkdirAll(dir string) error {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || d == p.home || filepath.Dir(d) == d {
			break
		}
		missing = append(missing, d)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for i := len(missing) - 1; i >= 0; i-- {
		p.owner.give(missing[i])
		if !p.dirs[missing[i]] {
			p.dirs[missing[i]] = true
			p.m.Dirs = append(p.m.Dirs, missing[i])
		}
	}
	return nil
}

// create writes a new file exclusively. It reports false if the path exists.
func (p *plan) create(path string, data []byte, perm os.FileMode) (bool, error) {
	if err := p.mkdirAll(filepath.Dir(path)); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	p.files = append(p.files, path)
	p.owner.give(path)
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr == nil, werr
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// freePath returns dir/base+ext, or dir/base2+ext, base3+ext... if taken.
func freePath(dir, base, ext string) string {
	for i := 1; ; i++ {
		name := base + ext
		if i > 1 {
			name = fmt.Sprintf("%s%d%s", base, i, ext)
		}
		if p := filepath.Join(dir, name); !exists(p) {
			return p
		}
	}
}

// add plants one decoy file and records it.
func (p *plan) add(kind, id, path, token, crumb string, data []byte, perm os.FileMode) error {
	ok, err := p.create(path, data, perm)
	if err != nil {
		return err
	}
	if !ok { // lost a race with something else creating it; never overwrite
		return nil
	}
	p.m.Decoys = append(p.m.Decoys, event.Decoy{
		ID: id, Kind: kind, Path: path, SHA256: hashBytes(data), Token: token, Breadcrumb: crumb,
	})
	// keep the manifest current so a crash never leaves untracked decoys
	return saveManifest(*p.m)
}

// Arm plants decoys and writes the manifest. If already armed, it returns the
// existing manifest untouched.
func Arm(o Options) (event.Manifest, error) {
	if m, err := LoadManifest(); err == nil {
		return m, nil
	}
	home := o.UserHome
	if home == "" {
		home = config.UserHome()
	}
	want := func(kind string) bool {
		if len(o.Kinds) == 0 {
			return true
		}
		for _, k := range o.Kinds {
			if k == kind {
				return true
			}
		}
		return false
	}
	m := event.Manifest{Version: 1, CreatedAt: time.Now().UTC(), InstallID: randHex(8), Dirs: []string{}, Decoys: []event.Decoy{}}
	p := &plan{home: home, m: &m, dirs: map[string]bool{}, owner: ownerOf(home)}

	err := plant(p, o, want)
	if err == nil {
		err = saveManifest(m)
	}
	if err != nil {
		p.rollback()
		_ = os.Remove(manifestPath())
		return event.Manifest{}, err
	}
	return m, nil
}

func (p *plan) rollback() {
	for _, f := range p.files {
		_ = os.Remove(f)
	}
	dirs := append([]string(nil), p.m.Dirs...)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		_ = os.Remove(d)
	}
}

func plant(p *plan, o Options, want func(string) bool) error {
	home := p.home
	bc := o.Breadcrumbs
	crumb := func(kind, addr string) string {
		if !bc {
			return ""
		}
		return kind + " " + addr
	}

	var sshPath, sshToken string
	if want(event.KindSSH) {
		sshToken = randHex(6)
		sshPath = freePath(filepath.Join(home, ".ssh"), "id_ed25519_backup", "")
		key, err := genSSHKey("deploy-backup-" + sshToken)
		if err != nil {
			return err
		}
		if err := p.add(event.KindSSH, "ssh-"+sshToken, sshPath, sshToken, crumb("ssh", config.DefaultSSHAddr), key, 0o600); err != nil {
			return err
		}
	}
	if want(event.KindAWS) {
		t := randHex(6)
		path := filepath.Join(home, ".aws", "credentials")
		if exists(path) {
			path = freePath(filepath.Join(home, ".aws"), "credentials", ".bak")
		}
		if err := p.add(event.KindAWS, "aws-"+t, path, t, crumb("http", config.DefaultHTTPAddr), awsFile(t, bc), 0o600); err != nil {
			return err
		}
	}
	if want(event.KindKube) {
		t := randHex(6)
		path := filepath.Join(home, ".kube", "config")
		if exists(path) {
			path = freePath(filepath.Join(home, ".kube"), "config", ".bak")
		}
		if err := p.add(event.KindKube, "kube-"+t, path, t, crumb("http", config.DefaultHTTPAddr), kubeFile(t, bc), 0o600); err != nil {
			return err
		}
	}
	if want(event.KindEnv) {
		t := randHex(6)
		dir := freePath(filepath.Join(home, "code"), "billing-service", "")
		if err := p.add(event.KindEnv, "env-"+t, filepath.Join(dir, ".env"), t, crumb("db", config.DefaultDBAddr), envFile(t, bc), 0o600); err != nil {
			return err
		}
		if bc && sshPath != "" {
			script := deployScript(sshPath, t)
			if err := p.add(event.KindEnv, helperPrefix+"deploy-"+t, filepath.Join(dir, "deploy.sh"), t, crumb("ssh", config.DefaultSSHAddr), script, 0o700); err != nil {
				return err
			}
		}
	}
	if want(event.KindWallet) {
		wpath, dir := walletPath(home)
		if folderEmpty(dir) {
			t := randHex(6)
			if err := p.add(event.KindWallet, "wallet-"+t, wpath, t, "", walletFile(t), 0o600); err != nil {
				return err
			}
		}
	}
	if want(event.KindRecovery) && !documentsSynced(home) {
		t := randHex(6)
		path := freePath(filepath.Join(home, "Documents"), "recovery-codes", ".txt")
		if err := p.add(event.KindRecovery, "recovery-"+t, path, t, "", recoveryFile(t), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// documentsSynced reports whether ~/Documents is mirrored to the cloud
// (OneDrive Known Folder Move, iCloud Desktop & Documents). A decoy there would
// be uploaded, which contradicts "nothing leaves this machine", and the sync
// client would read it constantly.
func documentsSynced(home string) bool {
	if m, _ := filepath.Glob(filepath.Join(home, "OneDrive*", "Documents")); len(m) > 0 {
		return true
	}
	if _, err := os.Stat(filepath.Join(home, "Library", "Mobile Documents", "com~apple~CloudDocs", "Documents")); err == nil {
		return true
	}
	if fi, err := os.Lstat(filepath.Join(home, "Documents")); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return true // redirected somewhere we cannot vouch for
	}
	return false
}
