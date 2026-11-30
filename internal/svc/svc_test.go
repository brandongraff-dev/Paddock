package svc

import (
	"bytes"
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
	for _, want := range []string{"/SC ONLOGON", "/RL HIGHEST", "/TN Paddock", `--paddock-home "/home/a/.paddock"`, `--paddock-userhome "/home/a" daemon`} {
		if !strings.Contains(c, want) {
			t.Errorf("schtasks missing %q: %s", want, c)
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
