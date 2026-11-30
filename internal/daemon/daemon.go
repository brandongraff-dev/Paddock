package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/attrib"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/fakeworld"
	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/store"
	"github.com/brandongraff-dev/paddock/internal/watch"
)

// Options configures Run. Zero values do the right thing.
type Options struct {
	Version string
	Watcher event.Watcher // default watch.New()
	Stderr  io.Writer     // extra log sink (e.g. the terminal), may be nil
}

// bestEffort never fails: a hidden Windows process has no usable stderr.
type bestEffort struct{ w io.Writer }

func (b bestEffort) Write(p []byte) (int, error) {
	if b.w != nil {
		_, _ = b.w.Write(p)
	}
	return len(p), nil
}

// ErrNotArmed means there is no manifest yet.
var ErrNotArmed = errors.New("no decoys are planted yet: run `paddock arm` first")

// Run is the daemon: it blocks until ctx ends.
func Run(ctx context.Context, o Options) error {
	home := config.Home()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(LogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	var sinks io.Writer = lf
	if o.Stderr != nil {
		sinks = io.MultiWriter(lf, bestEffort{o.Stderr})
	}
	lg := log.New(sinks, "", log.LstdFlags)
	logf := func(f string, a ...any) { lg.Printf(f, a...) }

	if pid, ok := Running(); ok {
		return fmt.Errorf("a Paddock daemon is already running (pid %d)", pid)
	}
	m, err := planter.LoadManifest()
	if err != nil {
		return ErrNotArmed
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	st, err := store.Open(home)
	if err != nil {
		return err
	}
	_ = os.WriteFile(PIDFile(), []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer os.Remove(PIDFile())
	defer os.Remove(InfoFile())
	logf("paddock %s daemon starting (pid %d, home %s)", o.Version, os.Getpid(), home)

	ctx, stop := context.WithCancel(ctx)
	defer stop()

	attr := attrib.New(ctx)
	loadCfg := func() config.Config {
		if c, err := config.Load(); err == nil {
			return c
		}
		return cfg
	}
	alert := func(c event.Catch, cfg config.Config) {
		notify.Terminal(lg.Writer(), c, false)
		if !cfg.Quiet {
			go func() {
				if err := notify.Desktop("Paddock: "+c.Severity+" catch", c.Summary); err != nil && !errors.Is(err, notify.ErrRateLimited) {
					logf("desktop notification failed: %v", err)
				}
			}()
		}
		if cfg.WebhookURL != "" {
			go func() {
				if err := notify.Webhook(cfg.WebhookURL, c); err != nil {
					logf("webhook failed: %v", err)
				}
			}()
		}
	}
	pl := &Pipeline{Manifest: m, Attr: attr, Store: st, Config: loadCfg, Alert: alert,
		OwnPID: os.Getpid(), Logf: logf, SimWindow: testActive}

	w := o.Watcher
	if w == nil {
		w = watch.New()
	}
	var paths []string
	for _, d := range m.Decoys {
		paths = append(paths, d.Path)
	}
	bites := make(chan event.Bite, 64)
	started := time.Now()
	var wmu sync.Mutex
	info := func() Info {
		wmu.Lock()
		cw := w
		wmu.Unlock()
		i := Info{PID: os.Getpid(), Started: started, Watcher: cw.Name(), Listen: cfg.ListenAddr,
			FakeWorld: cfg.FakeWorld, Version: o.Version}
		if d, ok := cw.(watch.Degrader); ok {
			i.Degraded = d.Degraded()
		}
		return i
	}
	go func() {
		err := w.Run(ctx, paths, bites)
		if err != nil && ctx.Err() == nil {
			logf("watcher stopped: %v; falling back to polling", err)
			pw := watch.NewPoll(500 * time.Millisecond)
			wmu.Lock()
			w = pw
			wmu.Unlock()
			if err := pw.Run(ctx, paths, bites); err != nil && ctx.Err() == nil {
				logf("poll watcher stopped: %v", err)
			}
		}
	}()
	go pl.Run(ctx, bites)

	// dashboard
	go func() {
		err := ServeDashboard(ctx, DashOptions{Addr: cfg.ListenAddr, Token: cfg.Token, Store: st,
			Config: loadCfg, Info: info}, nil)
		if err != nil {
			logf("dashboard stopped: %v", err)
		}
	}()

	// fake world (v2)
	if cfg.FakeWorld {
		var imp fakeworld.Improviser = fakeworld.NewScripted()
		if cfg.LLMProvider != "" && cfg.LLMKeyEnv != "" {
			imp = fakeworld.NewLLM(cfg.LLMProvider, os.Getenv(cfg.LLMKeyEnv), imp)
		}
		fw := fakeworld.New(fakeworld.Options{Improviser: imp, OnSession: pl.LinkSession,
			OnEvent: func(svc, remote, line string) { logf("fake %s %s: %q", svc, remote, line) }})
		go func() {
			if err := fw.Run(ctx); err != nil {
				logf("fake world stopped: %v", err)
			}
		}()
	}

	// publish status + keep root-owned files readable by the user
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	time.Sleep(300 * time.Millisecond)
	for {
		writeInfo(info())
		fixOwnership(home)
		select {
		case <-ctx.Done():
			logf("daemon stopping")
			return nil
		case <-tick.C:
		}
	}
}
