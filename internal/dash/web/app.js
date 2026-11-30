// Paddock dashboard. Vanilla JS, no network beyond this origin.
// Every string that came from a process (names, command lines, paths, session
// bytes) is put in the page with textContent / createTextNode, never innerHTML.
(function () {
  'use strict';

  var main = document.getElementById('main');
  var state = { catches: [], status: null, fresh: null };
  var cleanup = null;

  // ---------- helpers ----------
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === false || v == null) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function api(path, opts) {
    opts = opts || {};
    opts.credentials = 'same-origin';
    return fetch(path, opts).then(function (r) {
      if (r.status === 401) throw new Error('Not signed in. Open the link printed by `paddock dash`.');
      if (!r.ok) return r.json().catch(function () { return {}; }).then(function (j) { throw new Error(j.error || ('HTTP ' + r.status)); });
      return r;
    });
  }
  function getJSON(path) { return api(path).then(function (r) { return r.json(); }); }
  function postJSON(path, body) {
    return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(function (r) { return r.json(); });
  }

  function ago(iso) {
    var t = new Date(iso).getTime();
    if (!t || t < 1e11) return '';
    var s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 45) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  }
  function when(iso) { var d = new Date(iso); return isNaN(d) ? '' : d.toLocaleString(); }
  function clock(sec) { sec = Math.max(0, sec); var m = Math.floor(sec / 60), s = Math.floor(sec % 60); return m + ':' + (s < 10 ? '0' : '') + s; }

  function copy(text, label) {
    function done() { toast(label || 'Copied'); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else fallback();
    function fallback() {
      var ta = h('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); done(); } catch (e) { toast('Copy failed'); }
      document.body.removeChild(ta);
    }
  }
  function toast(msg, href) {
    var box = document.getElementById('toasts');
    var t = h('div', { class: 'toast', role: 'status' }, href ? h('a', { href: href, text: msg }) : msg);
    box.appendChild(t);
    setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, 5000);
  }

  function sevPill(c) { return h('span', { class: 'pill ' + c.severity, text: c.severity }); }
  function catchPills(c) {
    return [sevPill(c), c.simulated ? h('span', { class: 'pill drill', text: 'drill' }) : null, c.learning ? h('span', { class: 'pill learn', text: 'learning' }) : null];
  }
  function cmdBox(text) {
    return h('span', { class: 'cmd' }, h('span', { text: text }), h('button', { class: 'btn sm', type: 'button', text: 'Copy', onclick: function () { copy(text); } }));
  }
  function emptyState(title, body, cmd) {
    return h('div', { class: 'empty' }, h('img', { src: '/horse.svg', alt: '' }), h('h3', { text: title }), h('div', { text: body }), cmd ? cmdBox(cmd) : null);
  }
  function errorView(e) { return h('div', { class: 'empty' }, h('h3', { text: 'Neigh. Something went wrong.' }), h('div', { text: e.message || String(e) })); }

  // ---------- theme ----------
  var root = document.documentElement;
  try { var t0 = localStorage.getItem('paddock-theme'); if (t0) root.setAttribute('data-theme', t0); } catch (e) {}
  document.getElementById('theme').addEventListener('click', function () {
    var dark = root.getAttribute('data-theme') ? root.getAttribute('data-theme') === 'dark' : !window.matchMedia('(prefers-color-scheme: light)').matches;
    var next = dark ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('paddock-theme', next); } catch (e) {}
  });

  // ---------- router ----------
  function route() {
    if (cleanup) { cleanup(); cleanup = null; }
    var p = (location.hash || '#/').slice(1).split('/').filter(Boolean);
    document.querySelectorAll('[data-nav]').forEach(function (a) {
      a.classList.toggle('on', (p[0] === 'settings') === (a.dataset.nav === 'settings'));
    });
    clear(main);
    var v;
    if (p[0] === 'catch' && p[1]) v = viewCatch(decodeURIComponent(p[1]));
    else if (p[0] === 'session' && p[1]) v = viewSession(decodeURIComponent(p[1]));
    else if (p[0] === 'settings') v = viewSettings();
    else v = viewHome();
    v.catch(function (e) { clear(main); main.appendChild(errorView(e)); });
    window.scrollTo(0, 0);
  }
  window.addEventListener('hashchange', route);

  // ---------- home ----------
  function viewHome() {
    return Promise.all([getJSON('/api/status'), getJSON('/api/catches?limit=50'), getJSON('/api/sessions')]).then(function (r) {
      var st = r[0], catches = r[1], sessions = r[2];
      state.status = st; state.catches = catches;
      var ver = document.getElementById('ver'); ver.textContent = 'paddock ' + (st.status.version || '');
      clear(main);
      main.appendChild(hero(st, catches));
      main.appendChild(tiles(st));
      main.appendChild(h('h2', { text: 'Catches' }));
      main.appendChild(catchList(catches));
      if (sessions.length) {
        main.appendChild(h('h2', { text: 'Fake world sessions' }));
        main.appendChild(h('ul', { class: 'list' }, sessions.map(function (s) {
          return h('li', null, h('a', { class: 'item', href: '#/session/' + encodeURIComponent(s.id) },
            h('span', { class: 'pill', text: s.service }),
            h('span', { class: 't', text: 'from ' + s.remote + ' · ' + s.frames + ' frames' }),
            h('span', { class: 'when', text: ago(s.started) })));
        })));
      }
    });
  }

  // learningLeft: "5h 12m" while learning mode is on, else "".
  function learningLeft(st) {
    var t = st && st.learning_until ? Date.parse(st.learning_until) : 0;
    var ms = t - Date.now();
    if (!(ms > 0)) return '';
    var m = Math.round(ms / 60000);
    return m >= 60 ? Math.floor(m / 60) + 'h ' + (m % 60) + 'm' : m + 'm';
  }

  function hero(st, catches) {
    var real = catches.filter(function (c) { return !c.learning; });
    var c = real[0];
    var armed = st.status.armed;
    var img = h('img', { class: 'horse', src: '/horse.svg', alt: 'Pixel horse', id: 'horse' });
    img.addEventListener('click', function () { neigh(); });
    if (c) {
      return h('section', { class: 'hero caught', 'aria-label': 'Latest catch' }, img, h('div', null,
        h('p', { class: 'eyebrow', text: 'Latest catch · ' + ago(c.time) }),
        h('h1', { text: c.simulated ? 'Drill complete.' : 'Caught.' }),
        h('p', { class: 'sum', text: c.summary }),
        h('div', { class: 'row' }, catchPills(c), h('a', { class: 'btn primary', href: '#/catch/' + encodeURIComponent(c.id), text: 'See the full story' }))));
    }
    if (!armed) {
      return h('section', { class: 'hero' }, img, h('div', null,
        h('p', { class: 'eyebrow', text: 'Not armed' }), h('h1', { text: 'The stable door is open.' }),
        h('p', { text: 'No decoys are planted yet. Plant some bait and let thieves walk right into it.' }),
        h('div', { class: 'row' }, cmdBox('paddock arm'))));
    }
    var quietReads = catches.filter(function (c) { return c.learning; });
    if (quietReads.length) {
      var left = learningLeft(st);
      return h('section', { class: 'hero' }, img, h('div', null,
        h('p', { class: 'eyebrow', text: left ? 'Learning mode · ' + left + ' left' : 'Learning finished' }),
        h('h1', { text: quietReads.length + (quietReads.length === 1 ? ' read' : ' reads') + ' logged quietly.' }),
        h('p', { text: 'Something opened your decoys while Paddock was still learning what is normal. Most are probably your own tools, but a thief would look the same: review them below. High-severity reads still alert during learning.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#/catch/' + encodeURIComponent(quietReads[0].id), text: 'Review the latest' }))));
    }
    var lleft = learningLeft(st);
    return h('section', { class: 'hero' }, img, h('div', null,
      h('p', { class: 'eyebrow', text: lleft ? 'All quiet · learning mode, ' + lleft + ' left' : 'All quiet' }), h('h1', { text: 'The paddock is quiet.' }),
      h('p', { text: lleft ? 'Your decoys are out and nobody has touched them yet. For now Paddock only alerts on high-severity reads; routine ones are logged quietly. Want to see what a catch looks like?' : 'Your decoys are out and nobody has touched them. Want to see what a catch looks like?' }),
      h('div', { class: 'row' }, cmdBox('paddock test'))));
  }

  function neigh() {
    var el = document.getElementById('horse');
    if (el) { el.classList.add('neigh'); setTimeout(function () { el.classList.remove('neigh'); }, 400); }
    toast('Neigh.');
  }

  function tile(k, v, n, dot) {
    return h('div', { class: 'tile' }, h('div', { class: 'k', text: k }),
      h('div', { class: 'v' }, dot ? h('span', { class: 'dot ' + dot }) : null, v), n ? h('div', { class: 'n', text: n }) : null);
  }
  function tiles(st) {
    var s = st.status, stats = st.stats || {}, integ = st.integrity;
    var real = (stats.total || 0) - (stats.simulated || 0) - (stats.learning || 0);
    var wnote = s.degraded ? s.degraded : (s.service ? 'service: ' + s.service : '');
    return h('div', { class: 'tiles' },
      tile('Decoys', s.armed ? st.decoys + ' armed' : 'not armed', s.armed && st.armed_at ? 'since ' + ago(st.armed_at) : 'run paddock arm', s.armed ? 'ok' : 'bad'),
      tile('Watcher', s.watcher || 'idle', wnote, !s.watcher ? 'bad' : (s.degraded ? 'warn' : 'ok')),
      tile('Fake world', s.fake_world ? 'on' : 'off', s.fake_world ? 'thieves get a pretend machine' : 'enable in Settings', s.fake_world ? 'ok' : null),
      tile('Catches', String(Math.max(0, real)), (stats.simulated || 0) + ((stats.simulated || 0) === 1 ? ' drill' : ' drills')+ ' · ' + (stats.learning || 0) + ' learning'),
      tile('Log integrity', integ ? (integ.ok ? 'verified' : 'BROKEN') : '—', integ ? (integ.ok ? integ.entries + ' entries chained' : integ.error) : '', integ ? (integ.ok ? 'ok' : 'bad') : null));
  }

  function catchItem(c) {
    return h('li', null, h('a', { class: 'item' + (state.fresh === c.id ? ' fresh' : ''), href: '#/catch/' + encodeURIComponent(c.id) },
      h('span', null, catchPills(c)),
      h('span', { class: 't', text: c.summary }),
      h('span', { class: 'when', text: ago(c.time) })));
  }
  function catchList(catches) {
    if (!catches.length) return emptyState('Nothing caught yet.', 'The paddock is quiet. Run:', 'paddock test');
    return h('ul', { class: 'list', id: 'catchlist' }, catches.map(catchItem));
  }

  // ---------- catch detail ----------
  function viewCatch(id) {
    return getJSON('/api/catches/' + encodeURIComponent(id)).then(function (d) {
      var c = d.catch, base = '/api/catches/' + encodeURIComponent(c.id);
      clear(main);
      main.appendChild(h('a', { class: 'crumb', href: '#/', text: '← all catches' }));
      main.appendChild(h('p', { class: 'eyebrow', text: when(c.time) }));
      main.appendChild(h('h1', { text: c.simulated ? 'Drill: caught.' : 'Caught.' }));
      main.appendChild(h('p', { class: 'sum', text: c.summary }));
      main.appendChild(h('div', { class: 'btns' }, catchPills(c)));

      var chain = (c.chain || []).slice().reverse();
      var tree = h('ul', { class: 'tree' }, chain.map(function (p, i) {
        var reader = i === chain.length - 1;
        return h('li', { class: 'd' + Math.min(i, 8) + (reader ? ' reader' : '') },
          h('span', { class: 'pn', text: p.name || '(unknown)' }),
          h('span', { class: 'mono muted', text: ' pid ' + p.pid + (p.user ? ' · ' + p.user : '') }),
          reader ? h('span', { class: 'tag', text: '← read the decoy' }) : null,
          p.cmdline && p.cmdline.length ? h('span', { class: 'cl', text: p.cmdline.join(' ') }) : null);
      }));
      if (!chain.length) tree = h('p', { class: 'muted', text: 'No process information was available for this read.' });

      var cardUrl = base + '/card.svg';
      var cardPanel = h('div', { class: 'panel' }, h('h3', { text: 'The caught card' }),
        h('div', { class: 'cardwrap' }, h('img', { src: cardUrl, alt: 'Caught card for ' + c.id, width: 1200, height: 630 })),
        h('div', { class: 'btns' },
          h('button', { class: 'btn sm', type: 'button', text: 'Copy SVG', onclick: function () { api(cardUrl).then(function (r) { return r.text(); }).then(function (t) { copy(t, 'Card SVG copied'); }).catch(function (e) { toast(e.message); }); } }),
          h('a', { class: 'btn sm', href: cardUrl + '?download=1', text: 'Download SVG' }),
          h('a', { class: 'btn sm', href: base + '/card.html', target: '_blank', rel: 'noopener', text: 'Open page' })));

      main.appendChild(h('div', { class: 'cols', id: 'cols' },
        h('div', { class: 'panel' }, h('h3', { text: 'Process tree' }), tree,
          c.package ? h('dl', { class: 'kv' }, h('dt', { text: 'package' }), h('dd', { text: c.package })) : null),
        cardPanel));

      // timeline
      var ev = [];
      if (d.armed_at && new Date(d.armed_at).getTime() > 1e11) ev.push({ t: d.armed_at, text: 'Decoys planted', sub: 'The stable door was shut.' });
      ev.push({ t: c.time, text: c.decoy_kind ? 'A decoy ' + c.decoy_kind + ' credential was read' : 'A decoy was read', sub: c.decoy_path, hot: true });
      (d.sessions || []).forEach(function (s) {
        ev.push({ t: s.started, text: 'Thief wandered into the fake ' + s.service, sub: 'from ' + s.remote, hot: true });
        if (s.ended && new Date(s.ended).getTime() > 1e11) ev.push({ t: s.ended, text: 'Session ended', sub: s.frames + ' frames recorded' });
      });
      ev.sort(function (a, b) { return new Date(a.t) - new Date(b.t); });
      main.appendChild(h('h2', { text: 'Decoy timeline' }));
      main.appendChild(h('ul', { class: 'tl' }, ev.map(function (e) {
        return h('li', { class: e.hot ? 'hot' : '' }, h('div', { text: e.text }), h('div', { class: 'tt', text: when(e.t) + (e.sub ? ' · ' + e.sub : '') }));
      })));

      // evidence
      main.appendChild(h('h2', { text: 'Evidence' }));
      main.appendChild(h('div', { class: 'panel' },
        h('p', { class: 'muted', text: 'A factual bundle for the package registry or your security team: the catch, process chain, hash-chain proof and a ready-to-send report. It states what was observed, nothing more.' }),
        h('dl', { class: 'kv' }, h('dt', { text: 'catch' }), h('dd', { text: c.id }), h('dt', { text: 'hash' }), h('dd', { text: c.hash })),
        h('div', { class: 'btns' },
          h('a', { class: 'btn sm primary', href: base + '/export?download=1', text: 'Download evidence (JSON)' }),
          h('button', { class: 'btn sm', type: 'button', text: 'Copy report text', onclick: function () { getJSON(base + '/export').then(function (b) { copy(b.report || '', 'Report copied'); }).catch(function (e) { toast(e.message); }); } }))));

      // replay
      var sess = d.sessions || [];
      if (sess.length) {
        main.appendChild(h('h2', { text: 'Replay' }));
        sess.forEach(function (s) {
          var holder = h('div', { class: 'panel' }, h('p', { class: 'muted', text: 'Loading recording…' }));
          main.appendChild(holder);
          getJSON('/api/sessions/' + encodeURIComponent(s.id)).then(function (full) { clear(holder); holder.appendChild(player(full)); }).catch(function (e) { clear(holder); holder.appendChild(errorView(e)); });
        });
      }
    });
  }

  function viewSession(id) {
    return getJSON('/api/sessions/' + encodeURIComponent(id)).then(function (s) {
      clear(main);
      main.appendChild(h('a', { class: 'crumb', href: s.catch_id ? '#/catch/' + encodeURIComponent(s.catch_id) : '#/', text: '← back' }));
      main.appendChild(h('h1', { text: 'Fake world replay' }));
      main.appendChild(h('div', { class: 'pad' }, player(s)));
    });
  }

  // ---------- replay player ----------
  // Screen models. ssh: a tiny terminal (CR/LF/BS/erase) fed with the world's output.
  // http/db: transcript blocks, thief input in ember.
  function TermScreen() {
    var lines = [[]], row = 0, col = 0, esc = null, osc = false;
    function ln() { while (lines.length <= row) lines.push([]); return lines[row]; }
    function put(ch) { var l = ln(); while (l.length < col) l.push(' '); l[col++] = ch; if (l.length > 400) l.length = 400; }
    function csi(params, fin) {
      var n = parseInt(params, 10);
      if (fin === 'K') { var l = ln(); if (n === 2) l.length = 0; else l.length = Math.min(l.length, col); }
      else if (fin === 'J') { if (n === 2 || n === 3) { lines = [[]]; row = 0; col = 0; } }
      else if (fin === 'H' || fin === 'f') { if (!params) { row = 0; col = 0; } }
      else if (fin === 'D') col = Math.max(0, col - (n || 1));
      else if (fin === 'C') col += (n || 1);
    }
    return {
      reset: function () { lines = [[]]; row = 0; col = 0; esc = null; osc = false; },
      feed: function (f) {
        if (f.dir !== 'out') return;
        var d = String(f.data || '');
        for (var i = 0; i < d.length; i++) {
          var ch = d[i];
          if (osc) { if (ch === '\x07' || ch === '\x1b') osc = false; continue; }
          if (esc !== null) {
            if (esc === '' && ch === '[') { esc = '['; continue; }
            if (esc === '' && ch === ']') { esc = null; osc = true; continue; }
            if (esc === '') { esc = null; continue; }
            if (/[0-9;?]/.test(ch)) { esc += ch; continue; }
            csi(esc.slice(1).replace('?', ''), ch); esc = null; continue;
          }
          if (ch === '\x1b') esc = '';
          else if (ch === '\r') col = 0;
          else if (ch === '\n') { row++; col = 0; if (row > 2000) { lines.splice(0, 500); row -= 500; } }
          else if (ch === '\b' || ch === '\x7f') col = Math.max(0, col - 1);
          else if (ch >= ' ' || ch === '\t') put(ch === '\t' ? ' ' : ch);
        }
      },
      paint: function (pre) { pre.textContent = lines.map(function (l) { return l.join(''); }).join('\n'); }
    };
  }
  function BlockScreen() {
    var blocks = [];
    return {
      reset: function () { blocks = []; },
      feed: function (f) { blocks.push({ dir: f.dir, text: String(f.data || '') }); if (blocks.length > 3000) blocks.shift(); },
      paint: function (pre) {
        clear(pre);
        blocks.forEach(function (b) {
          var t = b.dir === 'in' ? '> ' + b.text.replace(/\r?\n$/, '') + '\n' : b.text.replace(/\r\n/g, '\n');
          pre.appendChild(h('span', { class: b.dir === 'in' ? 'in' : 'out', text: t }));
        });
      }
    };
  }

  function player(s) {
    var frames = (s.frames || []).slice().sort(function (a, b) { return a.t - b.t; });
    var vt = [], acc = 0;
    frames.forEach(function (f, i) { if (i) { var gap = f.t - frames[i - 1].t; acc += gap > 1.5 ? 0.5 : Math.max(0, gap); } vt.push(acc); });
    var total = acc + 0.5;
    var screen = s.service === 'ssh' ? TermScreen() : BlockScreen();
    var pre = h('pre', { class: 'screen', tabindex: '0', 'aria-label': 'Session replay' });
    var pos = 0, shown = 0, playing = false, speed = 1, last = 0, raf = 0;
    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    var playBtn = h('button', { class: 'btn sm primary', type: 'button', 'aria-label': 'Play or pause', onclick: function () { toggle(); } }, 'Play');
    var scrub = h('input', { type: 'range', min: '0', max: '1000', value: '0', 'aria-label': 'Scrub replay' });
    var time = h('span', { class: 'time', text: '0:00 / ' + clock(total) });
    var spd = h('button', { class: 'btn sm', type: 'button', 'aria-label': 'Playback speed', onclick: function () { speed = speed === 1 ? 2 : speed === 2 ? 4 : speed === 4 ? 8 : 1; spd.textContent = speed + 'x'; } }, '1x');

    function seek(p) {
      pos = Math.min(Math.max(0, p), total);
      var n = 0; while (n < frames.length && vt[n] <= pos) n++;
      if (n < shown) { screen.reset(); shown = 0; }
      for (; shown < n; shown++) screen.feed(frames[shown]);
      screen.paint(pre);
      pre.scrollTop = pre.scrollHeight;
      scrub.value = String(Math.round(pos / total * 1000));
      time.textContent = clock(pos) + ' / ' + clock(total);
    }
    function tick(now) {
      if (!playing) return;
      pos += (now - last) / 1000 * speed; last = now;
      if (pos >= total) { seek(total); setPlaying(false); return; }
      seek(pos);
      raf = requestAnimationFrame(tick);
    }
    function setPlaying(v) {
      playing = v; playBtn.textContent = v ? 'Pause' : (pos >= total ? 'Replay' : 'Play');
      if (v) { if (pos >= total) seek(0); last = performance.now(); raf = requestAnimationFrame(tick); } else cancelAnimationFrame(raf);
    }
    function toggle() { setPlaying(!playing); }
    scrub.addEventListener('input', function () { var was = playing; setPlaying(false); seek(scrub.value / 1000 * total); if (was) setPlaying(true); });
    pre.addEventListener('keydown', function (e) {
      if (e.key === ' ') { e.preventDefault(); toggle(); }
      else if (e.key === 'ArrowRight') seek(pos + 5);
      else if (e.key === 'ArrowLeft') seek(pos - 5);
    });
    var prevCleanup = cleanup;
    cleanup = function () { playing = false; cancelAnimationFrame(raf); if (prevCleanup) prevCleanup(); };

    var el = h('div', { class: 'term' },
      h('div', { class: 'bar' }, h('i'), h('i'), h('i'), h('span', { text: s.service + ' · ' + (s.remote || '?') + ' · ' + when(s.started) })),
      pre,
      h('div', { class: 'ctl' }, playBtn, spd, scrub, time),
      h('div', { class: 'ctl' },
        h('span', { class: 'muted', text: 'Nothing here ever ran: the fake world only answers with text. Long pauses are shortened.' }),
        h('a', { class: 'btn sm', href: '/api/sessions/' + encodeURIComponent(s.id) + '.cast', text: 'Download .cast' })));
    if (!frames.length) { pre.textContent = '(no frames were recorded for this session)'; playBtn.disabled = true; }
    else { seek(0); if (!reduce) setPlaying(true); else seek(total); }
    return el;
  }

  // ---------- settings ----------
  function viewSettings() {
    return getJSON('/api/settings').then(function (s) {
      clear(main);
      main.appendChild(h('p', { class: 'eyebrow', text: 'Settings' }));
      main.appendChild(h('h1', { text: 'Tack room.' }));

      main.appendChild(h('h2', { text: 'Decoys' }));
      if (!s.decoys.length) main.appendChild(emptyState('No decoys planted.', 'Plant some bait first:', 'paddock arm'));
      else main.appendChild(h('div', { class: 'panel tw' }, h('table', null,
        h('thead', null, h('tr', null, h('th', { text: 'Kind' }), h('th', { text: 'Path' }), h('th', { text: 'Points at' }))),
        h('tbody', null, s.decoys.map(function (d) {
          return h('tr', null, h('td', null, h('span', { class: 'pill', text: d.kind })), h('td', { class: 'p', text: d.path }), h('td', { class: 'p', text: d.breadcrumb || '—' }));
        })))));

      function toggle(key, title, desc) {
        var cb = h('input', { class: 'switch', type: 'checkbox', role: 'switch', 'aria-label': title });
        cb.checked = !!s[key];
        cb.addEventListener('change', function () {
          var body = {}; body[key] = cb.checked;
          postJSON('/api/settings', body).then(function (r) { s = r; toast(title + ': ' + (cb.checked ? 'on' : 'off')); }).catch(function (e) { cb.checked = !cb.checked; toast(e.message); });
        });
        return h('div', { class: 'row2' }, h('div', null, h('div', { text: title }), h('div', { class: 'd', text: desc })), cb);
      }

      main.appendChild(h('h2', { text: 'Alerts' }));
      var wh = h('input', { type: 'url', placeholder: 'https://hooks.slack.com/… or Discord webhook', 'aria-label': 'Webhook URL', autocomplete: 'off', spellcheck: 'false' });
      wh.value = s.webhook_url || '';
      main.appendChild(h('div', { class: 'panel rows' },
        toggle('quiet', 'Quiet mode', 'No desktop notifications. Catches are still recorded.'),
        h('div', { class: 'row2' }, h('div', { style: false }, h('div', { text: 'Webhook' }), h('div', { class: 'd', text: 'Slack or Discord. Messages are redacted (no username, home path or hostname).' })),
          h('div', { class: 'inline' }, wh, h('button', { class: 'btn sm primary', type: 'button', text: 'Save', onclick: function () {
            postJSON('/api/settings', { webhook_url: wh.value }).then(function () { toast('Webhook saved'); }).catch(function (e) { toast(e.message); });
          } }))),
        toggle('redact', 'Redact shared cards', 'Hide username, home path and hostname on cards.')));

      main.appendChild(h('h2', { text: 'Fake world' }));
      main.appendChild(h('div', { class: 'panel rows' }, toggle('fake_world', 'Let thieves rob a pretend machine', 'Serves a fake SSH, cloud API and database on localhost and records everything. Restart the daemon to apply.')));

      main.appendChild(h('h2', { text: 'Ignore list' }));
      var names = s.ignore.slice();
      var chipBox = h('div', { class: 'chips' });
      var input = h('input', { type: 'text', placeholder: 'process name, e.g. backup-agent', 'aria-label': 'Process name to ignore', autocomplete: 'off' });
      function save() { return postJSON('/api/settings', { ignore: names }).then(function (r) { names = r.ignore; paint(); }).catch(function (e) { toast(e.message); }); }
      function paint() {
        clear(chipBox);
        if (!names.length) chipBox.appendChild(h('span', { class: 'muted', text: 'Nothing ignored. Every read gets a card.' }));
        names.forEach(function (n, i) {
          chipBox.appendChild(h('span', { class: 'chip' }, n, h('button', { type: 'button', 'aria-label': 'Remove ' + n, text: '×', onclick: function () { names.splice(i, 1); save(); } })));
        });
      }
      function addName() { var v = input.value.trim(); if (v) { names.push(v); input.value = ''; save(); } }
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter') addName(); });
      paint();
      main.appendChild(h('div', { class: 'panel' },
        h('p', { class: 'muted', text: 'Processes you trust to read decoys (a backup tool that scans your home folder, say).' }),
        chipBox, h('div', { class: 'inline' }, input, h('button', { class: 'btn sm', type: 'button', text: 'Add', onclick: addName }))));
    });
  }

  // ---------- live feed ----------
  function live(cls, text) {
    var el = document.getElementById('live'); el.className = 'live ' + cls; el.querySelector('b').textContent = text;
  }
  function connect() {
    if (!window.EventSource) return live('off', 'no live feed');
    var es = new EventSource('/api/stream');
    es.onopen = function () { live('on', 'live'); };
    es.onerror = function () { live('off', 'reconnecting'); };
    es.addEventListener('catch', function (m) {
      var c; try { c = JSON.parse(m.data); } catch (e) { return; }
      state.catches.unshift(c); state.fresh = c.id;
      toast((c.simulated ? 'Drill: ' : 'Caught: ') + c.summary, '#/catch/' + encodeURIComponent(c.id));
      var p = (location.hash || '#/').slice(1);
      if (p === '/' || p === '') { if (cleanup) { cleanup(); cleanup = null; } viewHome().catch(function () {}); }
    });
  }

  route();
  connect();
})();
