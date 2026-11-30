package planter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/brandongraff-dev/paddock/internal/event"
)

func TestManifestOutsideHomeRejected(t *testing.T) {
	home := setup(t)
	outside := filepath.Join(filepath.Dir(home), "victim")
	os.WriteFile(outside, []byte("precious"), 0o600)
	for _, p := range []string{outside, "relative/path", home, filepath.Join(home, "..", "victim")} {
		m := event.Manifest{Version: 1, Decoys: []event.Decoy{{ID: "x", Path: p}}}
		if err := ValidateManifest(m, home); err == nil {
			t.Errorf("accepted decoy path %q", p)
		}
	}
	m := event.Manifest{Version: 1, Dirs: []string{home}}
	if ValidateManifest(m, home) == nil {
		t.Error("accepted the home dir itself as a created dir")
	}
}

func TestDisarmKeepsModifiedDecoy(t *testing.T) {
	home := setup(t)
	m, err := Arm(Options{UserHome: home})
	if err != nil {
		t.Fatal(err)
	}
	var edited string
	for _, d := range m.Decoys {
		if d.Kind == event.KindAWS {
			edited = d.Path
		}
	}
	f, _ := os.OpenFile(edited, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("\n[real]\naws_secret_access_key = REAL\n")
	f.Close()
	removed, kept, err := DisarmDetail()
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0] != edited {
		t.Fatalf("kept = %v", kept)
	}
	if _, err := os.Stat(edited); err != nil {
		t.Fatal("the user's modified file was deleted")
	}
	if len(removed) != len(m.Decoys)-1 {
		t.Fatalf("removed %d of %d", len(removed), len(m.Decoys))
	}
}

func TestRecoveryDecoySkippedWhenDocumentsSynced(t *testing.T) {
	home := setup(t)
	os.MkdirAll(filepath.Join(home, "OneDrive", "Documents"), 0o755)
	m, err := Arm(Options{UserHome: home})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Decoys {
		if d.Kind == event.KindRecovery {
			t.Fatal("recovery codes planted in a cloud-synced folder")
		}
	}
}
