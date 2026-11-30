package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/brandongraff-dev/paddock/internal/card"
	"github.com/brandongraff-dev/paddock/internal/config"
	"github.com/brandongraff-dev/paddock/internal/fakeworld"
	"github.com/brandongraff-dev/paddock/internal/store"
)

// DashOptions configures the built-in dashboard.
type DashOptions struct {
	Addr   string
	Token  string
	Store  *store.Store
	Config func() config.Config
	Info   func() Info
}

// ServeDashboard serves the dashboard on a loopback address behind the
// per-install token until ctx ends. ready (may be nil) is closed once bound.
func ServeDashboard(ctx context.Context, o DashOptions, ready chan<- struct{}) error {
	if err := fakeworld.CheckLoopback(o.Addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: o.handler(), ReadHeaderTimeout: 5 * time.Second}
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

func (o DashOptions) authed(w http.ResponseWriter, r *http.Request) bool {
	// Reject DNS-rebinding: the Host must be a loopback name.
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if host != "127.0.0.1" && host != "localhost" && host != "[::1]" && host != "::1" {
		http.Error(w, "bad host", http.StatusForbidden)
		return false
	}
	tok := r.URL.Query().Get("token")
	if tok == "" {
		tok = r.Header.Get("X-Paddock-Token")
	}
	if tok == "" {
		if c, err := r.Cookie("paddock_token"); err == nil {
			tok = c.Value
		}
	}
	if o.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(o.Token)) != 1 {
		http.Error(w, "this stable door needs the token: run `paddock ui`", http.StatusUnauthorized)
		return false
	}
	if r.URL.Query().Get("token") != "" {
		http.SetCookie(w, &http.Cookie{Name: "paddock_token", Value: o.Token, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	return true
}

func (o DashOptions) handler() http.Handler {
	mux := http.NewServeMux()
	hdr := func(w http.ResponseWriter) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	}
	js := func(w http.ResponseWriter, v any) {
		hdr(w)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("neigh\n"))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if !o.authed(w, r) {
			return
		}
		st, _ := o.Store.Stats()
		n, verr := o.Store.Verify()
		resp := map[string]any{"stats": st, "entries": n, "chain_ok": verr == nil}
		if o.Info != nil {
			resp["daemon"] = o.Info()
		}
		js(w, resp)
	})
	mux.HandleFunc("/api/catches", func(w http.ResponseWriter, r *http.Request) {
		if !o.authed(w, r) {
			return
		}
		cs, _ := o.Store.List(200)
		js(w, cs)
	})
	mux.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) {
		if !o.authed(w, r) {
			return
		}
		ss, _ := o.Store.Sessions()
		js(w, ss)
	})
	mux.HandleFunc("/api/session/", func(w http.ResponseWriter, r *http.Request) {
		if !o.authed(w, r) {
			return
		}
		s, ok, _ := o.Store.GetSession(strings.TrimPrefix(r.URL.Path, "/api/session/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		js(w, s)
	})
	mux.HandleFunc("/card/", func(w http.ResponseWriter, r *http.Request) {
		if !o.authed(w, r) {
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/card/"), ".svg")
		c, ok, _ := o.Store.Get(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		opt := card.Options{Redact: true}
		if o.Config != nil {
			opt.Redact = o.Config().Redact
		}
		if u, err := user.Current(); err == nil {
			opt.Username = u.Username
		}
		opt.Home = config.UserHome()
		opt.Hostname, _ = os.Hostname()
		hdr(w)
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(card.SVG(c, opt)))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !o.authed(w, r) {
			return
		}
		hdr(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashHTML))
	})
	return mux
}

// The page builds all DOM with textContent, never innerHTML: process names
// and command lines are thief-controlled.
const dashHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Paddock</title>
<style>
:root{--bg:#0e0d0c;--ink:#f1ead8;--dim:#9a937f;--acc:#a9c4e8;--ember:#ff6a3d;--card:#181614}
@media(prefers-color-scheme:light){:root{--bg:#f6f0e0;--ink:#1c1a17;--dim:#6b6558;--card:#fffaf0}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:24px 16px}
h1{font-family:Georgia,serif;font-weight:600;margin:0 0 4px}
.dim{color:var(--dim)}.row{background:var(--card);border-left:4px solid var(--acc);padding:12px 14px;margin:10px 0;border-radius:6px}
.row.high{border-color:var(--ember)}.row.medium{border-color:#e6b422}
code{font:13px ui-monospace,Menlo,Consolas,monospace;color:var(--acc)}
.pill{font-size:12px;padding:1px 8px;border-radius:99px;background:var(--acc);color:#111;margin-right:6px}
a{color:var(--acc)}
</style></head><body><main>
<h1>Paddock</h1><p class="dim" id="sub">checking the stable door...</p>
<div id="list"></div></main>
<script>
const $=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
history.replaceState(null,'','/');
async function j(u){const r=await fetch(u,{credentials:'same-origin'});if(!r.ok)throw new Error(r.status);return r.json()}
async function load(){
 try{
  const s=await j('/api/status'),cs=await j('/api/catches');
  const st=s.stats||{};
  document.getElementById('sub').textContent=(st.total||0)+' catches ('+(st.simulated||0)+' drills, '+(st.learning||0)+' learning) - log '+(s.chain_ok?'intact':'TAMPERED')+(s.daemon?' - watcher: '+s.daemon.watcher:'');
  const l=document.getElementById('list');l.replaceChildren();
  if(!cs.length){l.append($('p','dim','Nothing caught yet. The horses are calm. Try: paddock test'))}
  for(const c of cs){
   const d=$('div','row '+c.severity);
   const h=$('div');h.append($('span','pill',c.severity));
   if(c.simulated)h.append($('span','pill','drill'));if(c.learning)h.append($('span','pill','learning'));
   h.append($('strong','',c.summary));d.append(h);
   d.append($('div','dim',new Date(c.time).toLocaleString()+' - '+c.id));
   const ch=(c.chain||[]).slice().reverse().map(p=>p.name).join(' > ');
   if(ch)d.append($('code','',ch));
   const a=$('a','','card');a.href='/card/'+encodeURIComponent(c.id)+'.svg';a.target='_blank';
   d.append($('div','',''));d.lastChild.append(a);
   l.append(d);
  }
 }catch(e){document.getElementById('sub').textContent='Could not load: '+e.message+' (open it with: paddock ui)'}
}
load();setInterval(load,4000);
</script></body></html>`
