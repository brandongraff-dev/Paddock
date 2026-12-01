package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/daemon"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/svc"
)

// selfServe is what a widget process does while no guard is running: it
// serves the widget page itself, and when the person presses "Set up" it
// plants the decoys, hands its port to the guard and steps aside. It is the
// whole first-run experience; there are no dialog boxes.
type selfServe struct {
	e   *env
	cfg config.Config

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{} // closed when the current server has stopped
	state  string        // "", "running" or "failed"
	reason string
	// handed is closed once a guard has taken over: this process has
	// nothing left to serve.
	handed     chan struct{}
	handedOnce sync.Once
	// onDone, when set, hears how each setup run ended (nil = guarding).
	onDone func(err error)
}

func newSelfServe(e *env, cfg config.Config) *selfServe {
	return &selfServe{e: e, cfg: cfg, handed: make(chan struct{})}
}

// start serves the dashboard (and so the widget page) from this process.
func (s *selfServe) start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return nil
	}
	st, ok := openStore(s.e)
	if !ok {
		return errors.New("cannot open the catch log")
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, errc, done := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		errc <- daemon.ServeDashboard(ctx, daemon.DashOptions{Addr: s.cfg.ListenAddr, Token: s.cfg.Token, Store: st,
			Config:     func() config.Config { c, _ := config.Load(); return c },
			Setup:      s.Setup,
			SetupState: s.State,
		}, ready)
	}()
	select {
	case <-ready:
	case err := <-errc:
		cancel()
		return fmt.Errorf("could not serve the widget on %s: %v (is another Paddock using that port? change listen_addr in %s)",
			s.cfg.ListenAddr, err, filepath.Join(config.Home(), "config.json"))
	}
	s.cancel, s.done = cancel, done
	return nil
}

// stop frees the port (the guard needs it) and waits for the listener to close.
func (s *selfServe) stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.cancel, s.done = nil, nil
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

// State reports the setup run for the widget's status payload.
func (s *selfServe) State() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, s.reason
}

// Setup starts first-run setup and returns at once. limited skips the
// permission prompt: Paddock then notices reads but cannot name the reader.
func (s *selfServe) Setup(limited bool) error {
	s.mu.Lock()
	if s.state == "running" {
		s.mu.Unlock()
		return errors.New("setup is already running")
	}
	s.state, s.reason = "running", ""
	s.mu.Unlock()
	go func() {
		// let the HTTP answer leave before the server is taken down
		time.Sleep(250 * time.Millisecond)
		err := s.run(limited)
		s.mu.Lock()
		if err != nil {
			s.state, s.reason = "failed", setupReason(err)
		} else {
			s.state, s.reason = "", ""
		}
		cb := s.onDone
		s.mu.Unlock()
		if cb != nil {
			cb(err)
		}
	}()
	return nil
}

func setupReason(err error) string {
	switch {
	case errors.Is(err, errElevationDeclined):
		return "Permission wasn’t given, so nothing was started."
	case errors.Is(err, errNoPrompt):
		return "Paddock can’t ask for permission from here. Open a terminal and run: paddock arm"
	}
	return err.Error()
}

func (s *selfServe) run(limited bool) error {
	q := quiet(s.e)
	_, firstArm := planter.LoadManifest()
	if _, err := armCore(q, true); err != nil {
		return fmt.Errorf("could not plant the decoys: %w", err)
	}
	if firstArm != nil && installerWantsWidgetAtLogin() {
		// Setup.exe's "show the widget when I sign in" choice (on by default)
		if cfg, err := config.Load(); err == nil && !cfg.WidgetAtLogin {
			cfg.WidgetAtLogin = true
			_ = cfg.Save()
		}
	}
	s.stop() // the guard serves the widget from here on, on the same address
	err := startGuardFromWidget(limited)
	if err != nil {
		if _, running := daemon.Running(); !running {
			_ = s.start() // nobody is serving the page: take the port back and say why
		}
		return err
	}
	// The pay-off: a harmless fake thief, caught in front of you. Only then
	// is this process done (a CLI that was serving the page exits on handed).
	time.Sleep(600 * time.Millisecond)
	runTest(q, 20*time.Second)
	s.handedOnce.Do(func() { close(s.handed) })
	return nil
}

// startGuardFromWidget gets the guard running for a click in the widget.
// Unlike `paddock arm` it never falls back to a limited guard on its own: a
// No at the permission prompt is reported, and the person chooses.
func startGuardFromWidget(limited bool) error {
	up := func() error {
		if !waitDaemon(12 * time.Second) {
			return fmt.Errorf("the guard did not start; details are in %s", daemon.LogFile())
		}
		return nil
	}
	if limited {
		if _, running := daemon.Running(); running {
			return nil
		}
		if err := startDetached(); err != nil {
			return err
		}
		return up()
	}
	if isElevated() {
		replaceLimitedGuard()
		err := svc.Install(svcSpec(false, &env{}))
		if err == svc.ErrNoManager {
			err = startDetached()
		}
		if err != nil {
			return err
		}
		return up()
	}
	// --replace: a limited guard that is already running makes way for the full one
	if err := runElevatedFrom(false, "svc-install", "--replace"); err != nil {
		return err
	}
	return up()
}

// replaceLimitedGuard stops a guard that runs without the service (that is,
// without admin rights) so the service can take its place. Needs no rights.
func replaceLimitedGuard() {
	if _, running := daemon.Running(); running && !svc.Installed() {
		_ = daemon.Stop()
	}
}

// setupArm is what Setup.exe runs while it is still elevated, so installing
// costs one permission prompt, not two: plant the decoys for the person at
// the desktop, start the guard with full rights and release the test thief.
func cmdSetupArm(e *env, args []string) int {
	if !isElevated() {
		fmt.Fprintln(e.err, "paddock setup-arm is run by the installer, as an administrator.")
		return exitFail
	}
	hideConsole()
	if runtime.GOOS == "windows" {
		if home := desktopUserHome(); home != "" {
			setHomes(home)
			recordOwnerProfile(home)
		}
	}
	q := quiet(e)
	_, firstArm := planter.LoadManifest()
	if _, err := armCore(q, true); err != nil {
		return exitFail
	}
	if firstArm != nil && installerWantsWidgetAtLogin() {
		if cfg, err := config.Load(); err == nil && !cfg.WidgetAtLogin {
			cfg.WidgetAtLogin = true
			_ = cfg.Save()
		}
	}
	if err := startGuardFromWidget(false); err != nil {
		return exitFail
	}
	time.Sleep(600 * time.Millisecond)
	runTest(q, 20*time.Second)
	return exitOK
}
