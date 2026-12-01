package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/brandongraff-dev/paddock/internal/attrib"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/fakeworld"
	"github.com/brandongraff-dev/paddock/internal/notify"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/safefs"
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
	lf, err := safefs.OpenFile(LogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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

	lock, err := safefs.TryLock(LockFile())
	if err != nil {
		if errors.Is(err, safefs.ErrLocked) {
			return fmt.Errorf("a Paddock daemon is already running (pid %d)", ReadPID())
		}
		return err
	}
	defer lock.Unlock()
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
	_ = safefs.WriteFile(PIDFile(), []byte(strconv.Itoa(os.Getpid())), 0o600)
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
			title, body := "Paddock: "+c.Severity+" catch", c.Summary
			if c.Simulated {
				title = "Paddock drill"
			} else if len(c.Chain) == 0 {
				title = "Paddock: a decoy was read"
				body += " (Paddock could not name the process: it exited too fast or has no admin rights; run `paddock arm`)"
			}
			critical := c.Severity == event.SevHigh && !c.Simulated && len(c.Chain) > 0
			go func() {
				if err := notify.DesktopLevel(title, body, critical); err != nil && !errors.Is(err, notify.ErrRateLimited) {
					logf("desktop notification failed: %v", err)
				}
			}()
		}
		if cfg.WebhookURL != "" && hookSlot(time.Now()) {
			go func() {
				if err := notify.Webhook(cfg.WebhookURL, c); err != nil {
					logf("webhook failed: %v", err)
				}
			}()
		}
	}
	pl := &Pipeline{Manifest: m, Attr: attr, Store: st, Config: loadCfg, Alert: alert,
		OwnPID: os.Getpid(), Logf: logf, SimWindow: testActive,
		LearningCap: time.Now().Add(24 * time.Hour)}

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
			Config: loadCfg, Info: info, Pipeline: pl}, nil)
		if err != nil {
			logf("dashboard stopped: %v", err)
		}
	}()

	// fake world (v2)
	if cfg.FakeWorld {
		var imp fakeworld.Improviser = fakeworld.NewScripted()
		if cfg.LLMProvider != "" && validKeyEnv(cfg.LLMKeyEnv) {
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

// webhookBudget bounds webhook posts so a process that forks per read cannot
// flood a Slack channel (or make the daemon spawn unbounded goroutines).
var webhookBudget struct {
	mu    sync.Mutex
	start time.Time
	n     int
}

const maxWebhooksPerMinute = 10

func hookSlot(now time.Time) bool {
	webhookBudget.mu.Lock()
	defer webhookBudget.mu.Unlock()
	if now.Sub(webhookBudget.start) >= time.Minute {
		webhookBudget.start, webhookBudget.n = now, 0
	}
	webhookBudget.n++
	return webhookBudget.n <= maxWebhooksPerMinute
}

// keyEnvRe limits which environment variables config.json may name as the
// LLM key: the file is user-writable but the daemon's environment is root's,
// so an arbitrary name would let a user-level process read any root variable.
var keyEnvRe = regexp.MustCompile(`^[A-Z0-9_]*(API_KEY|ANTHROPIC)[A-Z0-9_]*$`)

func validKeyEnv(name string) bool { return keyEnvRe.MatchString(name) }
