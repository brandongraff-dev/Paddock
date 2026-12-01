package svc

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var spec = Spec{Exe: `/opt/pad dock/paddock`, Home: "/home/a/.paddock", UserHome: "/home/a"}

func TestUnit(t *testing.T) {
	u := RenderUnit(spec)
	for _, w := range []string{`ExecStart="/opt/pad dock/paddock" daemon`, `PADDOCK_HOME=/home/a/.paddock`, "WantedBy=multi-user.target", "Restart=on-failure"} {
		if !strings.Contains(u, w) {
			t.Errorf("unit missing %q:\n%s", w, u)
		}
	}
}

func TestPlist(t *testing.T) {
	p := RenderPlist(Spec{Exe: "/usr/local/bin/paddock&co"}, "/var/log/p.log")
	if !strings.Contains(p, "paddock&amp;co") || !strings.Contains(p, "<string>daemon</string>") || !strings.Contains(p, PlistName) {
		t.Fatal(p)
	}
}

func TestPlans(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		in, err := PlanInstall(goos, spec)
		if err != nil || len(in) == 0 {
			t.Fatalf("%s install: %v", goos, err)
		}
		un, err := PlanUninstall(goos, spec)
		if err != nil || len(un) == 0 {
			t.Fatalf("%s uninstall: %v", goos, err)
		}
	}
	w, _ := PlanInstall("windows", spec)
	c := strings.Join(w[0].Cmd, " ")
	for _, want := range []string{"-RunLevel Highest", "-AtLogOn", "'Paddock'", "-ExecutionTimeLimit ([TimeSpan]::Zero)", "-AllowStartIfOnBatteries", "-DontStopIfGoingOnBatteries", "-RestartCount", `--paddock-home "/home/a/.paddock"`, `--paddock-userhome "/home/a" daemon`} {
		if !strings.Contains(c, want) {
			t.Errorf("task script missing %q: %s", want, c)
		}
	}
	if _, err := PlanInstall("plan9", spec); err != ErrNoManager {
		t.Fatal("want ErrNoManager")
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	var b bytes.Buffer
	s := spec
	s.DryRun, s.Out = true, &b
	if err := Install(s); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "dry run") {
		t.Fatal(b.String())
	}
}

func TestUnitEscapesSpecifiersAndIsSandboxed(t *testing.T) {
	u := RenderUnit(Spec{Exe: "/opt/100%/pad", Home: "/home/$USER/.paddock"})
	for _, w := range []string{`"/opt/100%%/pad"`, `/home/$$USER/.paddock`, "ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes", "CapabilityBoundingSet=", `ReadWritePaths="/home/$$USER/.paddock"`} {
		if !strings.Contains(u, w) {
			t.Errorf("unit missing %q:\n%s", w, u)
		}
	}
}

func TestMacLogIsNotInUserDir(t *testing.T) {
	st, _ := PlanInstall("darwin", Spec{Exe: "/x", Home: "/Users/a/.paddock"})
	if !strings.Contains(st[0].Content, "/var/log/paddock.log") || strings.Contains(st[0].Content, "/Users/a/.paddock/daemon.log") {
		t.Fatal(st[0].Content)
	}
	if !strings.Contains(strings.Join(st[1].Cmd, " "), "bootout") || !st[1].Optional {
		t.Fatal("re-install must unload an old copy first")
	}
}

func TestUserWritableBinaryIsNotTrusted(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "paddock") // /tmp is world-writable
	os.WriteFile(exe, []byte("x"), 0o755)
	if protectedPath(exe) {
		t.Fatal("a binary under a user-writable directory must not run as admin")
	}
}

func TestCopyProtected(t *testing.T) {
	d := t.TempDir()
	src, dst := filepath.Join(d, "src"), filepath.Join(d, "lib", "paddock")
	os.WriteFile(src, []byte("binary"), 0o700)
	if err := copyProtected(src, dst); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits, so only check the mode elsewhere.
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
		t.Fatal(fi.Mode())
	}
	if b, _ := os.ReadFile(dst); string(b) != "binary" {
		t.Fatal("content")
	}
}

func TestWindowsWidgetSignInTask(t *testing.T) {
	w, _ := PlanInstall("windows", spec)
	var step *Step
	for i := range w {
		if strings.Contains(strings.Join(w[i].Cmd, " "), "Paddock Widget") {
			step = &w[i]
		}
	}
	if step == nil || !step.Optional {
		t.Fatalf("no optional widget task step in %+v", w)
	}
	c := strings.Join(step.Cmd, " ")
	for _, want := range []string{"-RunLevel Limited", "-AtLogOn", "PT20S", "widget --login-start", `--paddock-userhome "/home/a"`} {
		if !strings.Contains(c, want) {
			t.Errorf("widget task missing %q: %s", want, c)
		}
	}
	if strings.Contains(c, "Highest") {
		t.Error("the widget must never run elevated")
	}
	u, _ := PlanUninstall("windows", spec)
	found := false
	for _, s := range u {
		if strings.Contains(strings.Join(s.Cmd, " "), WidgetTaskName) {
			found = true
		}
	}
	if !found {
		t.Error("uninstall must delete the widget task too")
	}
}
