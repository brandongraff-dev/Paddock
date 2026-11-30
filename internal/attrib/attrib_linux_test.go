//go:build linux

package attrib

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func spawnSleeper(t *testing.T, secs string) (*exec.Cmd, int) {
	t.Helper()
	cmd := exec.Command("sh", "-c", "sleep "+secs+" & echo $!; wait")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	return cmd, pid
}

func TestChainLive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := New(ctx)
	cmd, pid := spawnSleeper(t, "2")
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	time.Sleep(100 * time.Millisecond) // let the fork exec sleep
	chain := a.Chain(pid)
	if len(chain) < 3 || chain[0].PID != pid || chain[0].Name != "sleep" || chain[1].PID != cmd.Process.Pid {
		t.Fatalf("bad chain: %+v", chain)
	}
	found := false
	for _, p := range chain {
		if p.PID == os.Getpid() {
			found = true
		}
	}
	if !found {
		t.Errorf("test process %d missing from chain", os.Getpid())
	}
	if len(chain[0].Cmdline) == 0 || chain[0].User == "" || chain[0].Start.IsZero() {
		t.Errorf("thin proc info: %+v", chain[0])
	}
	if len(a.Chain(0)) != 0 {
		t.Error("pid 0 should give empty chain")
	}
}

func TestChainExitedProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := New(ctx)
	cmd, pid := spawnSleeper(t, "0.6")
	time.Sleep(450 * time.Millisecond) // let the rolling table see it
	_ = cmd.Wait()
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err == nil {
		t.Skip("sleep still visible in /proc (not reaped)")
	}
	chain := a.Chain(pid)
	if len(chain) < 2 || chain[0].PID != pid || chain[0].Name != "sleep" {
		t.Fatalf("exited process not resolved: %+v", chain)
	}
}
