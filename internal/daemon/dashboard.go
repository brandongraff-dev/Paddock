package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/dash"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/fakeworld"
	"github.com/brandongraff-dev/paddock/internal/planter"
	"github.com/brandongraff-dev/paddock/internal/sim"
	"github.com/brandongraff-dev/paddock/internal/store"
)

// DashOptions configures the dashboard.
type DashOptions struct {
	Addr   string
	Token  string // unused: the token is read from Config on every request
	Store  *store.Store
	Config func() config.Config
	Info   func() Info
	// Pipeline, when set, lets the widget pause/resume the guard and run the
	// fake thief in this process. Nil (a bare `paddock ui`) disables both.
	Pipeline *Pipeline
	// Setup and SetupState, when set, let the widget run first-time setup
	// from a guardless server (see dash.Deps).
	Setup      func(limited bool) error
	SetupState func() (state, reason string)
}

// runDrill releases the harmless fake thief (internal/sim) from inside the
// daemon and returns the catch it produced. It is what the widget's "Test it"
// button runs; the simulation window lets backends that cannot name the
// reader still file the catch as a drill.
func runDrill(ctx context.Context, st *store.Store) (event.Catch, error) {
	m, err := planter.LoadManifest()
	if err != nil {
		return event.Catch{}, ErrNotArmed
	}
	seen := map[string]bool{}
	if all, _ := st.List(0); all != nil {
		for _, c := range all {
			seen[c.ID] = true
		}
	}
	MarkTest(30 * time.Second)
	defer ClearTest()
	if err := sim.Run(ctx, m, io.Discard); err != nil {
		return event.Catch{}, err
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if all, _ := st.List(20); all != nil {
			for _, c := range all {
				if !seen[c.ID] && c.Simulated {
					return c, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return event.Catch{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return event.Catch{}, errors.New("the test thief read a decoy but no catch appeared (run `paddock doctor`)")
}

// ServeDashboard serves the dashboard (internal/dash) on a loopback address
// behind the per-install token until ctx ends. ready (may be nil) is closed
// once bound.
func ServeDashboard(ctx context.Context, o DashOptions, ready chan<- struct{}) error {
	if err := fakeworld.CheckLoopback(o.Addr); err != nil {
		return err
	}
	cfgFn := o.Config
	if cfgFn == nil {
		cfgFn = func() config.Config { c, _ := config.Load(); return c }
	}
	deps := dash.Deps{
		Store:    o.Store,
		Config:   cfgFn,
		Manifest: planter.LoadManifest,
		Replay: func(id string) (event.Session, bool) {
			s, ok, _ := o.Store.GetSession(id)
			return s, ok
		},
		Cast: func(id string, w io.Writer) error {
			s, ok, err := o.Store.GetSession(id)
			if err != nil {
				return err
			}
			if !ok {
				return io.EOF
			}
			return fakeworld.ExportCast(s, w)
		},
		Status: func() dash.StatusInfo {
			si := dash.StatusInfo{Service: "foreground"}
			if _, err := planter.LoadManifest(); err == nil {
				si.Armed = true
			}
			if o.Pipeline != nil {
				si.Paused = o.Pipeline.Paused()
			}
			if o.Info != nil {
				i := o.Info()
				si.Watcher, si.Degraded, si.FakeWorld, si.Version = i.Watcher, i.Degraded, i.FakeWorld, i.Version
			}
			return si
		},
	}
	deps.Setup, deps.SetupState = o.Setup, o.SetupState
	if o.Pipeline != nil {
		deps.SetArmed = func(armed bool) error { o.Pipeline.SetPaused(!armed); return nil }
		deps.Test = func(ctx context.Context) (event.Catch, error) { return runDrill(ctx, o.Store) }
	}
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: dash.New(deps), ReadHeaderTimeout: 5 * time.Second}
	if ready != nil {
		close(ready)
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
