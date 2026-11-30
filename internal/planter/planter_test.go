package planter

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brandongraff-dev/paddock/internal/event"
	"golang.org/x/crypto/ssh"
)

func setup(t *testing.T) (home string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "user")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PADDOCK_HOME", filepath.Join(root, "paddock"))
	t.Setenv("PADDOCK_USERHOME", home)
	return home
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	s := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			s[p] = "<dir>"
			return nil
		}
		b, _ := os.ReadFile(p)
		s[p] = string(b)
		return nil
	})
	return s
}

func equal(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestArmDisarmRestoresTree(t *testing.T) {
	home := setup(t)
	os.MkdirAll(filepath.Join(home, ".aws"), 0o755)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("real"), 0o600)
	os.MkdirAll(filepath.Join(home, "Documents"), 0o755)
	before := snapshot(t, home)

	m, err := Arm(Options{Breadcrumbs: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Decoys) < 6 {
		t.Fatalf("want >=6 decoys, got %d", len(m.Decoys))
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".aws", "credentials")); string(b) != "real" {
		t.Fatal("existing file modified")
	}
	if _, err := os.Stat(filepath.Join(home, ".aws", "credentials.bak")); err != nil {
		t.Fatal("expected .bak fallback")
	}
	for _, d := range m.Decoys {
		st, err := os.Stat(d.Path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm()&0o077 != 0 && !strings.HasPrefix(d.ID, helperPrefix) && filepath.Separator == '/' {
			t.Errorf("%s perms %v", d.Path, st.Mode())
		}
		b, _ := os.ReadFile(d.Path)
		if !bytes.Contains(b, []byte(d.Token)) && d.Kind != event.KindSSH {
			t.Errorf("%s lacks token", d.Path)
		}
	}
	if bad, _ := Verify(); len(bad) != 0 {
		t.Fatalf("verify: %v", bad)
	}
	if len(Paths(m)) != len(m.Decoys)-1 {
		t.Fatalf("helper not excluded: %d of %d", len(Paths(m)), len(m.Decoys))
	}
	again, err := Arm(Options{})
	if err != nil || again.InstallID != m.InstallID {
		t.Fatal("second Arm should return existing manifest")
	}

	removed, err := Disarm()
	if err != nil || len(removed) != len(m.Decoys) {
		t.Fatalf("disarm: %v %v", removed, err)
	}
	if after := snapshot(t, home); !equal(before, after) {
		t.Fatalf("tree differs:\nbefore %v\nafter %v", before, after)
	}
	if _, err := os.Stat(manifestPath()); err == nil {
		t.Fatal("manifest remains")
	}
}

func TestSSHKeyValidAndSibling(t *testing.T) {
	home := setup(t)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519_backup"), []byte("mine"), 0o600)
	m, err := Arm(Options{Kinds: []string{event.KindSSH}})
	if err != nil || len(m.Decoys) != 1 {
		t.Fatal(err, m)
	}
	if filepath.Base(m.Decoys[0].Path) != "id_ed25519_backup2" {
		t.Fatalf("got %s", m.Decoys[0].Path)
	}
	b, _ := os.ReadFile(m.Decoys[0].Path)
	if _, err := ssh.ParsePrivateKey(b); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".ssh", "id_ed25519_backup")); string(b) != "mine" {
		t.Fatal("overwrote")
	}
}

func TestProjectFolderAndWalletRules(t *testing.T) {
	home := setup(t)
	os.MkdirAll(filepath.Join(home, "code", "billing-service"), 0o755)
	os.MkdirAll(filepath.Join(home, ".bitcoin"), 0o755)
	os.WriteFile(filepath.Join(home, ".bitcoin", "x"), []byte("1"), 0o600)
	os.MkdirAll(filepath.Join(home, "Library", "Application Support", "Bitcoin"), 0o755)
	os.WriteFile(filepath.Join(home, "Library", "Application Support", "Bitcoin", "x"), []byte("1"), 0o600)
	os.MkdirAll(filepath.Join(home, "AppData", "Roaming", "Bitcoin"), 0o755)
	os.WriteFile(filepath.Join(home, "AppData", "Roaming", "Bitcoin", "x"), []byte("1"), 0o600)
	m, err := Arm(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Decoys {
		if d.Kind == event.KindWallet {
			t.Fatal("wallet planted in non-empty folder")
		}
		if d.Kind == event.KindEnv && !strings.Contains(d.Path, "billing-service2") {
			t.Fatalf("env path %s", d.Path)
		}
	}
}

func TestUniquenessAndTamper(t *testing.T) {
	setup(t)
	m1, _ := Arm(Options{})
	if _, err := Disarm(); err != nil {
		t.Fatal(err)
	}
	m2, _ := Arm(Options{})
	if m1.InstallID == m2.InstallID {
		t.Fatal("install id repeated")
	}
	seen := map[string]bool{}
	for _, d := range m1.Decoys {
		seen[d.Token] = true
		seen[d.SHA256] = true
	}
	for _, d := range m2.Decoys {
		if seen[d.Token] || seen[d.SHA256] {
			t.Fatalf("repeat across arms: %s", d.ID)
		}
	}
	os.WriteFile(m2.Decoys[0].Path, []byte("x"), 0o600)
	os.Remove(m2.Decoys[1].Path)
	bad, _ := Verify()
	if len(bad) != 2 {
		t.Fatalf("bad=%v", bad)
	}
}

func TestBreadcrumbs(t *testing.T) {
	setup(t)
	m, _ := Arm(Options{Breadcrumbs: true})
	var env, deploy bool
	for _, d := range m.Decoys {
		if d.Kind == event.KindEnv && d.Breadcrumb == "" {
			t.Errorf("no breadcrumb on %s", d.ID)
		}
		b, _ := os.ReadFile(d.Path)
		if d.ID != "" && strings.HasPrefix(d.ID, helperPrefix) {
			deploy = strings.Contains(string(b), "127.0.0.1")
		} else if d.Kind == event.KindEnv {
			env = strings.Contains(string(b), "15432")
		}
	}
	if !env || !deploy {
		t.Fatal("breadcrumbs missing")
	}
}
