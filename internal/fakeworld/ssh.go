package fakeworld

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

func (w *World) sshConfig() (*ssh.ServerConfig, error) {
	signer, err := w.hostKey()
	if err != nil {
		return nil, err
	}
	// The whole point: any credential is welcome.
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, nil
		},
		KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			return nil, nil
		},
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
		MaxAuthTries:  20,
	}
	cfg.AddHostKey(signer)
	return cfg, nil
}

func motd(user string) string {
	return "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n" +
		" * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n\n" +
		"  System load:  0.31              Processes:             141\n  Usage of /:   65.2% of 97.87GB  Users logged in:       1\n  Memory usage: 57%               IPv4 address for eth0: 10.0.4.31\n\n" +
		"*** System restart required ***\n" +
		"Last login: Thu Jan 11 17:52:10 2024 from 10.0.4.7\n"
}

func (w *World) handleSSH(ctx context.Context, c net.Conn, cfg *ssh.ServerConfig) {
	g := w.newGuard(c)
	defer g.Stop()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	rec := w.newRecorder("ssh", c.RemoteAddr())
	defer rec.finish()
	st := NewState(sc.User())
	go ssh.DiscardRequests(reqs)

	var wg sync.WaitGroup
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported channel")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.sshSession(ctx, c, ch, creqs, st, rec, g)
		}()
	}
	wg.Wait()
}

type term struct {
	ch  ssh.Channel
	rec *recorder
	pty bool
	mu  sync.Mutex
}

func (t *term) write(s string) {
	if s == "" {
		return
	}
	if t.pty {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
	}
	t.mu.Lock()
	_, _ = io.WriteString(t.ch, s)
	t.mu.Unlock()
	t.rec.out(s)
}

func (t *term) exit(code uint32) {
	_, _ = t.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
	t.ch.Close()
}

func (w *World) sshSession(ctx context.Context, c net.Conn, ch ssh.Channel, reqs <-chan *ssh.Request, st *State, rec *recorder, g *guard) {
	defer ch.Close()
	t := &term{ch: ch, rec: rec}
	started := false
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			t.pty = true
			_ = req.Reply(true, nil)
		case "env", "window-change", "signal":
			_ = req.Reply(req.Type == "env", nil)
		case "shell":
			if started {
				_ = req.Reply(false, nil)
				continue
			}
			started = true
			_ = req.Reply(true, nil)
			go func() {
				w.shell(ctx, c, t, st, rec, g)
				ch.Close()
			}()
		case "exec":
			if started {
				_ = req.Reply(false, nil)
				continue
			}
			started = true
			var p struct{ Command string }
			if ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			cmd := p.Command
			if len(cmd) > MaxLineBytes {
				cmd = cmd[:MaxLineBytes]
			}
			rec.in(cmd + "\n")
			w.event("ssh", c.RemoteAddr(), cmd)
			st.AddHistory(cmd)
			go func() {
				// exec output is never a tty stream; do not rewrite newlines.
				t.write(w.o.Improviser.Respond(ctx, "ssh", st, cmd))
				t.exit(0)
			}()
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// shell runs the line-editing prompt until exit, EOF or timeout.
func (w *World) shell(ctx context.Context, c net.Conn, t *term, st *State, rec *recorder, g *guard) {
	t.write(motd(st.User) + "\n" + st.Prompt())
	var line []byte
	buf := make([]byte, 1024)
	esc := 0 // bytes of an escape sequence still to swallow state
	for {
		n, err := t.ch.Read(buf)
		if n > 0 {
			g.Touch()
			rec.in(string(buf[:n]))
		}
		for _, b := range buf[:n] {
			switch {
			case esc == 1: // after ESC
				if b == '[' || b == 'O' {
					esc = 2
				} else {
					esc = 0
				}
			case esc == 2:
				if b >= 0x40 && b <= 0x7e {
					esc = 0
				}
			case b == 0x1b:
				esc = 1
			case b == '\r' || b == '\n':
				cmd := strings.TrimSpace(string(line))
				line = line[:0]
				if t.pty {
					t.write("\n")
				}
				if cmd != "" {
					w.event("ssh", c.RemoteAddr(), cmd)
					if cmd == "exit" || cmd == "logout" {
						t.write("logout\n")
						t.exit(0)
						return
					}
					st.AddHistory(cmd)
					t.write(w.o.Improviser.Respond(ctx, "ssh", st, cmd))
				}
				t.write(st.Prompt())
			case b == 0x7f || b == 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
					if t.pty {
						t.write("\b \b")
					}
				}
			case b == 0x03: // ctrl-c
				line = line[:0]
				t.write("^C\n" + st.Prompt())
			case b == 0x04: // ctrl-d
				if len(line) == 0 {
					t.write("logout\n")
					t.exit(0)
					return
				}
			case b == 0x0c: // ctrl-l
				t.write("\x1b[H\x1b[2J" + st.Prompt() + string(line))
			case b >= 0x20 && b != 0x7f:
				if len(line) < MaxLineBytes {
					line = append(line, b)
					if t.pty {
						t.write(string([]byte{b}))
					}
				}
			}
		}
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}
