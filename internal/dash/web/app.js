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

  function cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1); }
  function badge(cls, text) { return h('span', { class: 'badge ' + (cls || ''), text: text }); }
  function catchBadges(c) {
    return h('span', { class: 'badges' }, badge(c.severity, cap(c.severity)),
      c.simulated ? badge('', 'Drill') : null, c.learning ? badge('', 'Learning') : null);
  }
  function cmdBox(text) {
    return h('code', { class: 'cmd' }, h('span', { text: text }),
      h('button', { class: 'secondary outline sm', type: 'button', text: 'Copy', onclick: function () { copy(text); } }));
  }
  function emptyState(title, cmd) {
    return h('div', { class: 'empty' }, h('p', { text: title }), cmd ? cmdBox(cmd) : null);
  }
  function card(title, sub, body, extra) {
    return h('article', null,
      title ? h('header', null, h('h2', { text: title }), sub ? h('p', { class: 'muted', text: sub }) : null) : null,
      body, extra);
  }
  function tableWrap(t) { return h('div', { class: 'table-wrap' }, t); }
  function errorView(e) {
    return h('article', null, h('h2', { text: 'Something went wrong' }), h('p', { class: 'muted', text: e.message || String(e) }),
      h('a', { href: '#/', role: 'button', class: 'secondary outline sm', text: 'Back to Home' }));
  }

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
      var on = (p[0] === 'settings') === (a.dataset.nav === 'settings');
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    clear(main);
    main.appendChild(h('p', { 'aria-busy': 'true', text: 'Loading…' }));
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
      document.getElementById('ver').textContent = 'Paddock ' + (st.status.version || '');
      clear(main);
      main.appendChild(statusCard(st, catches));
      main.appendChild(stats(st));
      main.appendChild(card('Catches', catches.length ? 'Every time something opened a decoy. Newest first.' : null, catchTable(catches)));
      if (sessions.length) {
        main.appendChild(card('Fake world sessions', 'Recorded visits to the pretend machine.', tableWrap(h('table', { class: 'striped' },
          h('thead', null, h('tr', null, h('th', { text: 'Service' }), h('th', { text: 'From' }), h('th', { text: 'Frames' }), h('th', { text: 'Started' }))),
          h('tbody', null, sessions.map(function (s) {
            return h('tr', null,
              h('td', null, h('a', { href: '#/session/' + encodeURIComponent(s.id), text: s.service })),
              h('td', { class: 'mono wrap', text: s.remote }),
              h('td', { text: String(s.frames) }),
              h('td', { class: 'nowrap muted', title: when(s.started), text: ago(s.started) }));
          }))))));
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

  function statusCard(st, catches) {
    var c = catches.filter(function (x) { return !x.learning; })[0];
    var quiet = catches.filter(function (x) { return x.learning; });
    var left = learningLeft(st);
    var tone, label, title, body, actions;
    if (c) {
      tone = c.simulated ? 'warn' : 'bad';
      label = (c.simulated ? 'Drill' : 'Caught') + ' · ' + ago(c.time);
      title = c.simulated ? 'Test catch recorded' : 'Something read a decoy';
      body = h('p', { class: 'summary', text: c.summary });
      actions = [catchBadges(c), h('a', { role: 'button', class: 'sm', href: '#/catch/' + encodeURIComponent(c.id), text: 'View details' })];
    } else if (!st.status.armed) {
      tone = ''; label = 'Not armed'; title = 'No decoys planted';
      body = h('p', { text: 'Paddock is not watching anything yet. Plant the decoys to start.' });
      actions = [cmdBox('paddock arm')];
    } else if (quiet.length) {
      tone = 'warn'; label = left ? 'Learning · ' + left + ' left' : 'Learning finished';
      title = quiet.length + (quiet.length === 1 ? ' read' : ' reads') + ' logged while learning';
      body = h('p', { text: 'Something opened your decoys while Paddock was still learning what is normal. Most are likely your own tools, but review them. High-severity reads still alert during learning.' });
      actions = [h('a', { role: 'button', class: 'sm', href: '#/catch/' + encodeURIComponent(quiet[0].id), text: 'Review latest' })];
    } else {
      tone = 'ok'; label = left ? 'Protected · learning, ' + left + ' left' : 'Protected';
      title = 'All quiet';
      body = h('p', { text: left ? 'Your decoys are in place and nothing has touched them. While learning, only high-severity reads alert.' : 'Your decoys are in place and nothing has touched them.' });
      actions = [cmdBox('paddock test')];
    }
    return h('article', { class: 'status', 'aria-label': 'Status' },
      h('div', { class: 'text' }, badge(tone, label), h('h1', { text: title }), body),
      h('div', { class: 'actions' }, actions));
  }

  function stat(label, value, note, dot) {
    return h('article', null, h('span', { class: 'stat-label', text: label }),
      h('div', { class: 'stat-value' }, dot ? h('span', { class: 'dot ' + dot }) : null, value),
      note ? h('span', { class: 'stat-note', text: note }) : null);
  }
  function stats(st) {
    var s = st.status, n = st.stats || {}, integ = st.integrity;
    var real = (n.total || 0) - (n.simulated || 0) - (n.learning || 0);
    var wnote = s.degraded ? s.degraded : (s.service ? 'Service: ' + s.service : '');
    return h('section', { class: 'stats', 'aria-label': 'Overview' },
      stat('Decoys', s.armed ? String(st.decoys) : 'None', s.armed && st.armed_at ? 'Planted ' + ago(st.armed_at) : 'Run paddock arm', s.armed ? 'ok' : 'bad'),
      stat('Watcher', s.watcher || 'Idle', wnote, !s.watcher ? 'bad' : (s.degraded ? 'warn' : 'ok')),
      stat('Fake world', s.fake_world ? 'On' : 'Off', s.fake_world ? 'Thieves get a pretend machine' : 'Turn on in Settings', s.fake_world ? 'ok' : null),
      stat('Catches', String(Math.max(0, real)), (n.simulated || 0) + ((n.simulated || 0) === 1 ? ' drill' : ' drills') + ' · ' + (n.learning || 0) + ' learning'),
      stat('Log integrity', integ ? (integ.ok ? 'Verified' : 'Broken') : '—', integ ? (integ.ok ? integ.entries + ' entries chained' : integ.error) : '', integ ? (integ.ok ? 'ok' : 'bad') : null));
  }

  function catchRow(c) {
    return h('tr', { class: state.fresh === c.id ? 'fresh' : '' },
      h('td', null, catchBadges(c)),
      h('td', { class: 'wrap' }, h('a', { class: 'mono', href: '#/catch/' + encodeURIComponent(c.id), text: c.summary })),
      h('td', { class: 'nowrap muted', title: when(c.time), text: ago(c.time) }));
  }
  function catchTable(catches) {
    if (!catches.length) return emptyState('Nothing has touched a decoy yet. To see what a catch looks like, run:', 'paddock test');
    return tableWrap(h('table', { id: 'catchlist' },
      h('thead', null, h('tr', null, h('th', { text: 'Severity' }), h('th', { text: 'What happened' }), h('th', { text: 'When' }))),
      h('tbody', null, catches.map(catchRow))));
  }

  // ---------- catch detail ----------
  function viewCatch(id) {
    return getJSON('/api/catches/' + encodeURIComponent(id)).then(function (d) {
      var c = d.catch, base = '/api/catches/' + encodeURIComponent(c.id);
      clear(main);
      main.appendChild(h('a', { class: 'back', href: '#/', text: '← Home' }));
      main.appendChild(h('div', { class: 'page-head' },
        h('div', null, h('h1', { text: c.simulated ? 'Test catch' : 'Catch' }), h('p', { text: when(c.time) })),
        catchBadges(c)));
      main.appendChild(h('article', null, h('p', { class: 'summary', text: c.summary })));

      var chain = (c.chain || []).slice().reverse();
      var tree = h('ul', { class: 'tree' }, chain.map(function (p, i) {
        var reader = i === chain.length - 1;
        return h('li', { class: 'd' + Math.min(i, 8) + (reader ? ' reader' : '') },
          h('span', { class: 'pn', text: p.name || '(unknown)' }),
          h('span', { class: 'muted', text: ' pid ' + p.pid + (p.user ? ' · ' + p.user : '') }),
          reader ? h('span', { class: 'tag', text: '← read the decoy' }) : null,
          p.cmdline && p.cmdline.length ? h('span', { class: 'cl', text: p.cmdline.join(' ') }) : null);
      }));
      if (!chain.length) tree = h('p', { class: 'muted', text: 'No process information was available for this read.' });

      var cardUrl = base + '/card.svg';
      main.appendChild(h('div', { class: 'grid2', id: 'cols' },
        card('Process tree', 'The program that read the decoy and what launched it.', tree,
          c.package ? h('dl', { class: 'kv' }, h('dt', { text: 'Package' }), h('dd', { text: c.package })) : null),
        card('Shareable card', null,
          h('div', { class: 'cardimg' }, h('img', { src: cardUrl, alt: 'Caught card for ' + c.id, width: 1200, height: 630 })),
          h('footer', { class: 'actions' },
            h('button', { class: 'secondary outline sm', type: 'button', text: 'Copy SVG', onclick: function () { api(cardUrl).then(function (r) { return r.text(); }).then(function (t) { copy(t, 'Card SVG copied'); }).catch(function (e) { toast(e.message); }); } }),
            h('a', { role: 'button', class: 'secondary outline sm', href: cardUrl + '?download=1', text: 'Download SVG' }),
            h('a', { role: 'button', class: 'secondary outline sm', href: base + '/card.html', target: '_blank', rel: 'noopener', text: 'Open page' })))));

      // timeline
      var ev = [];
      if (d.armed_at && new Date(d.armed_at).getTime() > 1e11) ev.push({ t: d.armed_at, text: 'Decoys planted' });
      ev.push({ t: c.time, text: c.decoy_kind ? 'Decoy ' + c.decoy_kind + ' credential was read' : 'A decoy was read', sub: c.decoy_path, hot: true });
      (d.sessions || []).forEach(function (s) {
        ev.push({ t: s.started, text: 'Fake ' + s.service + ' session started', sub: 'from ' + s.remote, hot: true });
        if (s.ended && new Date(s.ended).getTime() > 1e11) ev.push({ t: s.ended, text: 'Session ended', sub: s.frames + ' frames recorded' });
      });
      ev.sort(function (a, b) { return new Date(a.t) - new Date(b.t); });
      main.appendChild(card('Timeline', null, h('ul', { class: 'tl' }, ev.map(function (e) {
        return h('li', { class: e.hot ? 'hot' : '' }, h('div', null, h('div', { text: e.text }), h('div', { class: 'tt', text: when(e.t) + (e.sub ? ' · ' + e.sub : '') })));
      }))));

      // evidence
      main.appendChild(card('Evidence', 'A factual bundle for the package registry or your security team: the catch, process chain, hash-chain proof and a ready-to-send report.',
        h('dl', { class: 'kv' }, h('dt', { text: 'Catch' }), h('dd', { text: c.id }), h('dt', { text: 'Hash' }), h('dd', { text: c.hash })),
        h('footer', { class: 'actions' },
          h('a', { role: 'button', class: 'sm', href: base + '/export?download=1', text: 'Download evidence (JSON)' }),
          h('button', { class: 'secondary outline sm', type: 'button', text: 'Copy report text', onclick: function () { getJSON(base + '/export').then(function (b) { copy(b.report || '', 'Report copied'); }).catch(function (e) { toast(e.message); }); } }))));

      // replay
      (d.sessions || []).forEach(function (s) {
        var holder = h('div', null, h('p', { 'aria-busy': 'true', text: 'Loading recording…' }));
        main.appendChild(card('Replay', null, holder));
        getJSON('/api/sessions/' + encodeURIComponent(s.id)).then(function (full) { clear(holder); holder.appendChild(player(full)); }).catch(function (e) { clear(holder); holder.appendChild(h('p', { class: 'muted', text: e.message || String(e) })); });
      });
    });
  }

  function viewSession(id) {
    return getJSON('/api/sessions/' + encodeURIComponent(id)).then(function (s) {
      clear(main);
      main.appendChild(h('a', { class: 'back', href: s.catch_id ? '#/catch/' + encodeURIComponent(s.catch_id) : '#/', text: '← Back' }));
      main.appendChild(h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Fake world replay' }), h('p', { text: s.service + ' · ' + when(s.started) }))));
      main.appendChild(h('article', null, player(s)));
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

    var playBtn = h('button', { class: 'sm', type: 'button', 'aria-label': 'Play or pause', onclick: function () { toggle(); } }, 'Play');
    var scrub = h('input', { type: 'range', min: '0', max: '1000', value: '0', 'aria-label': 'Scrub replay' });
    var time = h('span', { class: 'time', text: '0:00 / ' + clock(total) });
    var spd = h('button', { class: 'secondary outline sm', type: 'button', 'aria-label': 'Playback speed', onclick: function () { speed = speed === 1 ? 2 : speed === 2 ? 4 : speed === 4 ? 8 : 1; spd.textContent = speed + 'x'; } }, '1x');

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
      h('div', { class: 'bar', text: s.service + ' · ' + (s.remote || '?') + ' · ' + when(s.started) }),
      pre,
      h('div', { class: 'ctl' }, playBtn, spd, scrub, time),
      h('div', { class: 'ctl' },
        h('span', { class: 'muted', text: 'Nothing here ran for real: the fake world only answers with text. Long pauses are shortened.' }),
        h('a', { class: 'secondary outline sm', href: '/api/sessions/' + encodeURIComponent(s.id) + '.cast', text: 'Download .cast' })));
    if (!frames.length) { pre.textContent = '(no frames were recorded for this session)'; playBtn.disabled = true; }
    else { seek(0); if (!reduce) setPlaying(true); else seek(total); }
    return el;
  }

  // ---------- settings ----------
  function viewSettings() {
    return getJSON('/api/settings').then(function (s) {
      clear(main);
      var page = h('div', { class: 'settings' });
      main.appendChild(page);
      page.appendChild(h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Settings' }), h('p', { text: 'Changes save as you make them.' }))));

      function setting(title, desc, control) {
        return h('div', { class: 'setting' }, h('div', null, h('div', { class: 'label', text: title }), desc ? h('div', { class: 'desc', text: desc }) : null), control);
      }
      function toggle(key, title, desc) {
        var cb = h('input', { type: 'checkbox', role: 'switch', 'aria-label': title });
        cb.checked = !!s[key];
        cb.addEventListener('change', function () {
          var body = {}; body[key] = cb.checked;
          cb.disabled = true;
          postJSON('/api/settings', body).then(function (r) { s = r; toast(title + ': ' + (cb.checked ? 'on' : 'off')); })
            .catch(function (e) { cb.checked = !cb.checked; toast(e.message); })
            .then(function () { cb.disabled = false; });
        });
        return setting(title, desc, cb);
      }

      // Alerts
      var wh = h('input', { type: 'url', name: 'webhook', placeholder: 'https://hooks.slack.com/…', 'aria-label': 'Webhook URL', autocomplete: 'off', spellcheck: 'false' });
      wh.value = s.webhook_url || '';
      var whSave = h('button', { type: 'button', text: 'Save', onclick: function () {
        whSave.setAttribute('aria-busy', 'true');
        postJSON('/api/settings', { webhook_url: wh.value }).then(function () { toast(wh.value ? 'Webhook saved' : 'Webhook removed'); })
          .catch(function (e) { toast(e.message); })
          .then(function () { whSave.removeAttribute('aria-busy'); });
      } });
      wh.addEventListener('keydown', function (e) { if (e.key === 'Enter') whSave.click(); });
      page.appendChild(card('Alerts', 'How Paddock tells you about a catch.', h('div', null,
        toggle('quiet', 'Quiet mode', 'No desktop notifications. Catches are still recorded.'),
        h('div', { class: 'setting stack' },
          h('div', null, h('div', { class: 'label', text: 'Webhook' }), h('div', { class: 'desc', text: 'Post catches to Slack or Discord. Messages leave out your username, home path and hostname.' })),
          h('fieldset', { role: 'group' }, wh, whSave)),
        toggle('redact', 'Redact shared cards', 'Hide username, home path and hostname on catch cards.'))));

      // Fake world
      page.appendChild(card('Fake world', null, toggle('fake_world', 'Serve a pretend machine', 'Runs a fake SSH server, cloud API and database on localhost and records what a thief does there. Restart the guard to apply.')));

      // Ignore list
      var names = s.ignore.slice();
      var list = h('ul', { class: 'ignore-list' });
      var input = h('input', { type: 'text', name: 'ignore', placeholder: 'Process name, e.g. backup-agent', 'aria-label': 'Process name to ignore', autocomplete: 'off', spellcheck: 'false' });
      function save() { return postJSON('/api/settings', { ignore: names }).then(function (r) { names = r.ignore; paint(); }).catch(function (e) { toast(e.message); }); }
      function paint() {
        clear(list);
        if (!names.length) list.appendChild(h('li', { class: 'muted', text: 'No trusted programs. Every read is reported.' }));
        names.forEach(function (n, i) {
          list.appendChild(h('li', null, h('span', { class: 'mono', text: n }),
            h('button', { class: 'secondary outline sm', type: 'button', 'aria-label': 'Remove ' + n, text: 'Remove', onclick: function () { names.splice(i, 1); save(); } })));
        });
      }
      function addName() { var v = input.value.trim(); if (v && names.indexOf(v) < 0) { names.push(v); save(); } input.value = ''; }
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter') addName(); });
      paint();
      page.appendChild(card('Trusted programs', 'Programs allowed to read decoys without a catch, such as a backup tool that scans your home folder.',
        list, h('fieldset', { role: 'group' }, input, h('button', { class: 'secondary', type: 'button', text: 'Add', onclick: addName }))));

      // Decoys
      page.appendChild(card('Decoys', s.decoys.length ? s.decoys.length + ' fake credentials are planted on this machine.' : null,
        s.decoys.length ? tableWrap(h('table', null,
          h('thead', null, h('tr', null, h('th', { text: 'Kind' }), h('th', { text: 'Path' }), h('th', { text: 'Points at' }))),
          h('tbody', null, s.decoys.map(function (d) {
            return h('tr', null, h('td', { class: 'mono', text: d.kind }), h('td', { class: 'mono wrap', text: d.path }), h('td', { class: 'mono nowrap muted', text: d.breadcrumb || '—' }));
          })))) : emptyState('No decoys are planted yet. Plant them with:', 'paddock arm')));
    });
  }

  // ---------- live feed ----------
  function live(cls, text) {
    var el = document.getElementById('live'); el.className = 'live ' + cls; el.querySelector('small').textContent = text;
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
