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
	"github.com/brandongraff-dev/paddock/internal/store"
)

// DashOptions configures the dashboard.
type DashOptions struct {
	Addr   string
	Token  string // unused: the token is read from Config on every request
	Store  *store.Store
	Config func() config.Config
	Info   func() Info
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
			if o.Info != nil {
				i := o.Info()
				si.Watcher, si.Degraded, si.FakeWorld, si.Version = i.Watcher, i.Degraded, i.FakeWorld, i.Version
			}
			return si
		},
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
