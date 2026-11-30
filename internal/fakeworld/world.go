// Package fakeworld is Paddock v2: a fake localhost world (SSH shell, cloud
// HTTP API, Postgres) that a thief can rob after stealing a decoy. Every
// session is recorded. Nothing here ever executes a command or touches the
// real filesystem or network on the thief's behalf; all input is hostile.
package fakeworld

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/event"
	"github.com/brandongraff-dev/paddock/internal/safefs"
)

// Hard limits.
const (
	DefaultMaxSessions = 16
	DefaultMaxDuration = 10 * time.Minute
	DefaultIdleTimeout = 2 * time.Minute
	MaxLineBytes       = 4096
	MaxFrames          = 5000
)

// Options configures a World. Zero values pick safe defaults.
type Options struct {
	SSHAddr, HTTPAddr, DBAddr string // default to config.Default*Addr; must be loopback
	HostKeyPath               string // ed25519 host key; default <config.Home()>/fakeworld_host_key
	Improviser                Improviser
	// OnSession is called when a session starts (Ended zero, no frames) and when it ends.
	OnSession func(event.Session)
	// OnEvent is called for every line the thief sends.
	OnEvent func(service, remote, line string)

	MaxSessions int           // concurrent sessions across all services (default 16)
	MaxDuration time.Duration // per session (default 10m)
	IdleTimeout time.Duration // per session (default 2m)
}

// World is the fake world.
type World struct {
	o     Options
	ready chan struct{}

	mu    sync.Mutex
	addrs map[string]string
	conns map[net.Conn]struct{}
	sem   chan struct{}
}

// New builds a World; call Run to start it.
func New(o Options) *World {
	if o.SSHAddr == "" {
		o.SSHAddr = config.DefaultSSHAddr
	}
	if o.HTTPAddr == "" {
		o.HTTPAddr = config.DefaultHTTPAddr
	}
	if o.DBAddr == "" {
		o.DBAddr = config.DefaultDBAddr
	}
	if o.Improviser == nil {
		o.Improviser = NewScripted()
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = DefaultMaxSessions
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = DefaultMaxDuration
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
	return &World{o: o, ready: make(chan struct{}), addrs: map[string]string{}, conns: map[net.Conn]struct{}{},
		sem: make(chan struct{}, o.MaxSessions)}
}

// Ready is closed once all listeners are bound.
func (w *World) Ready() <-chan struct{} { return w.ready }

// Addrs returns the bound listener addresses keyed "ssh", "http", "db".
// It is empty until Ready is closed.
func (w *World) Addrs() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	m := make(map[string]string, len(w.addrs))
	for k, v := range w.addrs {
		m[k] = v
	}
	return m
}

// CheckLoopback rejects any bind address that is not explicitly loopback.
func CheckLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("fakeworld: bad address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("fakeworld: refusing to bind %q: only loopback addresses are allowed", addr)
}

func listenLoopback(addr string) (net.Listener, error) {
	if err := CheckLoopback(addr); err != nil {
		return nil, err
	}
	host, port, _ := net.SplitHostPort(addr)
	if host == "localhost" {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	return net.Listen("tcp", addr)
}

// Run starts all three listeners (127.0.0.1 only) and blocks until ctx ends.
func (w *World) Run(ctx context.Context) error {
	var lns []net.Listener
	closeAll := func() {
		for _, l := range lns {
			l.Close()
		}
	}
	names := []string{"ssh", "http", "db"}
	for i, a := range []string{w.o.SSHAddr, w.o.HTTPAddr, w.o.DBAddr} {
		l, err := listenLoopback(a)
		if err != nil {
			closeAll()
			return fmt.Errorf("%s: %w", names[i], err)
		}
		lns = append(lns, l)
	}
	sshCfg, err := w.sshConfig()
	if err != nil {
		closeAll()
		return err
	}
	w.mu.Lock()
	for i, l := range lns {
		w.addrs[names[i]] = l.Addr().String()
	}
	w.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); w.serveLoop(ctx, lns[0], func(c net.Conn) { w.handleSSH(ctx, c, sshCfg) }) }()
	go func() { defer wg.Done(); w.serveHTTP(ctx, lns[1]) }()
	go func() { defer wg.Done(); w.serveLoop(ctx, lns[2], func(c net.Conn) { w.handlePG(ctx, c) }) }()
	close(w.ready)

	<-ctx.Done()
	closeAll()
	w.mu.Lock()
	for c := range w.conns {
		c.Close()
	}
	w.mu.Unlock()
	wg.Wait()
	return nil
}

// serveLoop accepts connections, enforcing the concurrent-session cap.
func (w *World) serveLoop(ctx context.Context, l net.Listener, h func(net.Conn)) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case w.sem <- struct{}{}:
		default:
			c.Close() // at capacity
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-w.sem }()
			release := w.track(c)
			defer release()
			defer c.Close()
			h(c)
		}()
	}
}

func (w *World) track(c net.Conn) func() {
	w.mu.Lock()
	w.conns[c] = struct{}{}
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		delete(w.conns, c)
		w.mu.Unlock()
	}
}

// guard enforces the per-session max duration and idle timeout by closing conn.
type guard struct {
	conn net.Conn
	idle time.Duration
	hard *time.Timer
	it   *time.Timer
}

func (w *World) newGuard(c net.Conn) *guard {
	g := &guard{conn: c, idle: w.o.IdleTimeout}
	g.hard = time.AfterFunc(w.o.MaxDuration, func() { c.Close() })
	g.it = time.AfterFunc(g.idle, func() { c.Close() })
	return g
}
func (g *guard) Touch() { g.it.Reset(g.idle) }
func (g *guard) Stop()  { g.hard.Stop(); g.it.Stop() }

// recorder turns in/out chunks into an event.Session.
type recorder struct {
	mu   sync.Mutex
	s    event.Session
	t0   time.Time
	on   func(event.Session)
	done bool

	bytes     int
	announced bool
}

func (w *World) newRecorder(service string, remote net.Addr) *recorder {
	var id [8]byte
	_, _ = rand.Read(id[:])
	r := &recorder{t0: time.Now(), on: w.o.OnSession}
	r.s = event.Session{ID: hex.EncodeToString(id[:]), Service: service, Remote: remote.String(), Started: r.t0}
	// Nothing is saved until the thief actually does something (see add):
	// anything on localhost can open connections, and an empty connection
	// is not evidence.
	return r
}

// MaxSessionBytes caps what one recorded session keeps (frame payloads).
const MaxSessionBytes = 1 << 20

func (r *recorder) add(dir, data string) {
	if data == "" {
		return
	}
	r.mu.Lock()
	if r.done || len(r.s.Frames) >= MaxFrames || r.bytes >= MaxSessionBytes {
		r.mu.Unlock()
		return
	}
	if room := MaxSessionBytes - r.bytes; len(data) > room {
		data = data[:room]
	}
	r.bytes += len(data)
	r.s.Frames = append(r.s.Frames, event.Frame{T: time.Since(r.t0).Seconds(), Dir: dir, Data: data})
	first := !r.announced
	r.announced = true
	var s event.Session
	if first && r.on != nil {
		s = r.s
		s.Frames = append([]event.Frame(nil), r.s.Frames...)
	}
	r.mu.Unlock()
	if first && r.on != nil {
		r.on(s) // links the session to a catch once, at its first real frame
	}
}
func (r *recorder) in(d string)  { r.add("in", d) }
func (r *recorder) out(d string) { r.add("out", d) }

func (r *recorder) finish() {
	r.mu.Lock()
	if r.done {
		r.mu.Unlock()
		return
	}
	r.done = true
	if !r.announced { // the connection never did anything: no session
		r.mu.Unlock()
		return
	}
	r.s.Ended = time.Now()
	s := r.s
	s.Frames = append([]event.Frame(nil), r.s.Frames...)
	r.mu.Unlock()
	if r.on != nil {
		r.on(s)
	}
}

func (w *World) event(service string, remote net.Addr, line string) {
	if w.o.OnEvent != nil {
		w.o.OnEvent(service, remote.String(), line)
	}
}

// hostKey loads or creates the persistent ed25519 host key.
func (w *World) hostKey() (ssh.Signer, error) {
	p := w.o.HostKeyPath
	if p == "" {
		p = filepath.Join(config.Home(), "fakeworld_host_key")
	}
	if b, err := safefs.ReadFile(p); err == nil {
		if s, err := ssh.ParsePrivateKey(b); err == nil {
			return s, nil
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if blk, err := ssh.MarshalPrivateKey(priv, "paddock fake world"); err == nil {
		if os.MkdirAll(filepath.Dir(p), 0o700) == nil {
			_ = safefs.WriteFile(p, pem.EncodeToMemory(blk), 0o600) // best effort; in-memory key still works
		}
	}
	return signer, nil
}

// limitListener caps simultaneously open connections on a listener. The fake
// world listens on loopback, which any local process or web page can reach.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			c.Close() // over the cap
		}
	}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
