package safefs

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	d := t.TempDir()
	victim := filepath.Join(d, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	link := filepath.Join(d, "log")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip(err)
	}
	if _, err := OpenFile(link, os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		t.Fatal("opened a symlink")
	}
	if err := WriteFile(link, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("wrote through the link: %q", b)
	}
	if b, _ := ReadFile(link); string(b) != "new" {
		t.Fatalf("link not replaced by a file: %q", b)
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	if err := WriteFile(p, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFile(p)
	if err != nil || string(b) != "hi" {
		t.Fatal(b, err)
	}
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	a, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TryLock(p); err != ErrLocked {
		t.Fatalf("second lock: %v", err)
	}
	a.Unlock()
	b, err := TryLock(p)
	if err != nil {
		t.Fatal(err)
	}
	b.Unlock()
}
