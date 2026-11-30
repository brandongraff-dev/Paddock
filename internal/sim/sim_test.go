package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func setup(t *testing.T) (event.Manifest, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PADDOCK_HOME", filepath.Join(dir, "home"))
	t.Setenv("PADDOCK_USERHOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "id_ed25519_backup")
	os.WriteFile(p, []byte("fake key"), 0o600)
	m := event.Manifest{Version: 1, Decoys: []event.Decoy{
		{ID: "helper-1", Kind: event.KindEnv, Path: filepath.Join(dir, "helper-x")},
		{ID: "ssh", Kind: event.KindSSH, Path: p},
	}}
	b, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "home", "manifest.json"), b, 0o600)
	return m, p
}

func TestThiefRefusesNonManifest(t *testing.T) {
	_, _ = setup(t)
	other := filepath.Join(t.TempDir(), "x")
	os.WriteFile(other, []byte("x"), 0o600)
	if c := Thief(other); c != 2 {
		t.Fatalf("got %d want 2", c)
	}
}

func TestThiefReadsDecoy(t *testing.T) {
	_, p := setup(t)
	if c := Thief(p); c != 0 {
		t.Fatalf("got %d want 0", c)
	}
}

func TestIsSimulated(t *testing.T) {
	if IsSimulated([]event.Proc{{Cmdline: []string{"a"}}}) {
		t.Fatal("false positive")
	}
	if !IsSimulated([]event.Proc{{Cmdline: []string{"a"}}, {Cmdline: []string{"paddock", Marker, "p"}}}) {
		t.Fatal("missed")
	}
}

func TestPickPrefersSSH(t *testing.T) {
	m, p := setup(t)
	m.Decoys = append([]event.Decoy{{ID: "aws", Kind: event.KindAWS, Path: "/a"}}, m.Decoys...)
	d, ok := pick(m)
	if !ok || d.Path != p {
		t.Fatalf("got %+v", d)
	}
}

func TestRunWithFakeSelf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake")
	}
	m, p := setup(t)
	dir := t.TempDir()
	fake := filepath.Join(dir, "fakeself")
	os.WriteFile(fake, []byte("#!/bin/sh\n[ \"$1\" = "+Marker+" ] || exit 9\ncat \"$2\" >/dev/null\necho child-ok\n"), 0o755)
	old := executable
	executable = func() (string, error) { return fake, nil }
	defer func() { executable = old }()
	var buf bytes.Buffer
	if err := Run(context.Background(), m, &buf); err != nil {
		t.Fatal(err, buf.String())
	}
	if !strings.Contains(buf.String(), "child-ok") {
		t.Fatal(buf.String())
	}
	_ = p
	// failing child
	os.WriteFile(fake, []byte("#!/bin/sh\nexit 3\n"), 0o755)
	if err := Run(context.Background(), m, &buf); err == nil {
		t.Fatal("expected error")
	}
}
