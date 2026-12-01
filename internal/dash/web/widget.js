/* Paddock widget. No inline script, no external requests. Anything a thief
   can influence (process names, command lines, summaries) goes in through
   textContent only. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var body = document.body;
  var SVGNS = 'http://www.w3.org/2000/svg';
  var st = null;            // last status from the server
  var live = false;         // SSE connected
  var announced = {};       // catch id -> ms when its flare played
  var HEADLINE_MS = 6000;   // how long the "just caught" wording stays before it settles
  var testing = false;
  var sheet = null;         // 'details' | 'settings' | 'confirm' | null
  var toastT = 0, confirmT = 0, headT = 0, closeT = 0;
  var art = null;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- tiny helpers ---------- */
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function icon(id, cls) {
    var s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('class', cls || 'ic');
    s.setAttribute('aria-hidden', 'true');
    var u = document.createElementNS(SVGNS, 'use');
    u.setAttribute('href', '#' + id);
    s.appendChild(u);
    return s;
  }
  function api(path, opt) {
    opt = opt || {};
    opt.credentials = 'same-origin';
    opt.cache = 'no-store';
    return fetch(path, opt).then(function (r) {
      return r.text().then(function (t) {
        var j = null;
        try { j = t ? JSON.parse(t) : null; } catch (e) { /* not JSON */ }
        if (!r.ok) {
          var err = new Error((j && j.error) || (r.status === 401 ? 'Session expired. Reopen the widget.' : 'Error ' + r.status));
          err.status = r.status;
          throw err;
        }
        return j;
      });
    });
  }
  function post(path, obj) {
    return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj || {}) });
  }
  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }

  function toast(msg, ms) {
    var t = $('toast');
    t.textContent = msg;
    t.classList.toggle('in-sheet', sheet === 'details' || sheet === 'settings');
    t.hidden = false;
    clearTimeout(toastT);
    toastT = setTimeout(function () { t.hidden = true; }, ms || 2600);
  }

  function ago(ageS) {
    if (ageS < 8) return 'just now';
    if (ageS < 60) return ageS + 's ago';
    var m = Math.floor(ageS / 60);
    if (m < 60) return m + ' min ago';
    var h = Math.floor(m / 60);
    if (h < 24) return h + ' h ago';
    var d = Math.floor(h / 24);
    return d === 1 ? 'yesterday' : d + ' days ago';
  }
  function count(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function cap1(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }

  /* ---------- what the widget says and shows ---------- */
  // The server says "caught" for 20 s. The wording stays for a few seconds,
  // the art flares once; then both settle to what the server says comes next.
  function headlineActive() {
    if (!st || st.mood !== 'caught' || !st.last) return false;
    var t = announced[st.last.id];
    return !!t && Date.now() - t < HEADLINE_MS;
  }
  function artMood() {
    if (!st) return 'calm';
    var m = st.mood === 'caught' ? (st.settled_mood || 'calm') : st.mood;
    return m === 'caught' ? 'alert' : m;
  }
  function words() {
    var s = st;
    if (!s) return { h: 'Connecting…', c: ' ' };
    var facts = count(s.decoys, 'decoy', 'decoys') + ' armed · ' + count(s.catches_today, 'catch', 'catches') + ' today';
    var m = headlineActive() ? 'caught' : (s.mood === 'caught' ? (s.settled_mood || 'calm') : s.mood);
    if (testing) return { h: 'Testing…', c: 'Releasing a harmless fake thief' };
    if (!live) { var w = words0(m, s, facts); w.c = 'Reconnecting…'; w.warn = true; return w; }
    return words0(m, s, facts);
  }
  function words0(m, s, facts) {
    switch (m) {
      case 'caught':
        return s.last && s.last.simulated ? { h: 'Drill caught.', c: 'The test thief was caught. Nothing was taken.' } : { h: 'Caught.', c: facts };
      case 'alert': return { h: 'Something took the bait.', c: facts };
      case 'degraded': return { h: 'Limited.', c: 'Can’t name processes without admin rights', title: s.degraded_hint };
      case 'off':
        return s.paused ? { h: 'Paused.', c: count(s.decoys, 'decoy', 'decoys') + ' planted · not watching' } : { h: 'Not armed.', c: 'Run paddock arm to plant decoys' };
    }
    return { h: 'All quiet.', c: facts };
  }

  function render() {
    var s = st;
    var m = artMood();
    body.dataset.mood = m;
    if (art) art.set(m);
    var w = words();
    $('headline').textContent = w.h;
    var fact = $('fact');
    fact.textContent = w.c;
    fact.title = w.title || '';
    fact.classList.toggle('warn', !!w.warn);

    // title-row indicator: one dot and one word
    var cls = 'dot', label, tip;
    if (!s) { label = 'Connecting'; tip = 'Connecting'; }
    else if (!live) { cls += ' hollow'; label = 'Reconnecting'; tip = 'Live feed disconnected, retrying'; }
    else if (s.mood === 'off') { label = s.paused ? 'Paused' : 'Off'; tip = s.paused ? 'Paused: not watching' : 'Not armed'; }
    else if (s.degraded) { cls += ' hollow'; label = 'Limited'; tip = s.degraded_hint; }
    else if (m === 'alert') { cls += ' hot'; label = 'Armed'; tip = 'Guarding: something took the bait'; }
    else { cls += ' ok'; label = 'Armed'; tip = 'Guarding' + (s.version ? ' · paddock ' + s.version : ''); }
    $('dot').className = cls;
    $('state-t').textContent = label;
    $('state').title = tip;
    renderLast();
    renderButtons();
    renderSettings();
  }

  function renderLast() {
    var s = st, box = $('b-last');
    if (!s || !s.last) { box.hidden = true; if (sheet === 'details') closeSheet(); return; }
    var l = s.last;
    box.hidden = false;
    var chain = $('l-chain');
    chain.textContent = '';
    if (l.unnamed) {
      chain.appendChild(el('span', 'p rd dim', 'unknown process'));
    } else {
      // the card has room for the last three; the details sheet lists them all
      var shown = l.chain.slice(-3), hidden = l.chain.length > shown.length;
      if (hidden) { chain.appendChild(el('span', 'p dim', '\u2026')); chain.appendChild(icon('i-chev', 'sep')); }
      shown.forEach(function (name, i) {
        if (i) chain.appendChild(icon('i-chev', 'sep'));
        chain.appendChild(el('span', i === shown.length - 1 ? 'p rd' : 'p', name));
      });
    }
    $('l-meta').textContent = (cap1(l.kind_label) || 'Credential') + ' · ' + ago(l.age_s);
    var tag = $('l-tag');
    tag.textContent = l.simulated ? 'Drill' : cap1(l.severity);
    tag.className = 'tag ' + (l.simulated ? 'drill' : l.severity);
    box.title = l.summary;
    box.setAttribute('aria-label', 'Last catch: ' + (l.unnamed ? 'unknown process' : l.chain.join(', then ')) + '. ' + (cap1(l.kind_label)) + ', ' + ago(l.age_s) + '. ' + (l.simulated ? 'Drill.' : cap1(l.severity) + ' severity.'));
    if (sheet === 'details') fillDetails();
  }

  function renderButtons() {
    var s = st;
    var can = !!(s && s.prefs && s.prefs.can_act);
    var off = !s || s.mood === 'off';
    var test = $('b-test'), armBtn = $('b-arm');
    test.disabled = off || !can || testing;
    test.title = !can && s ? 'The guard is not running in this process: start it with `paddock arm`' : 'Run a harmless fake thief and watch Paddock catch it';
    $('t-test').textContent = testing ? 'Testing…' : 'Test';
    var paused = !!(s && s.paused);
    var unarmed = !!(s && !s.armed && !s.paused);
    $('t-arm').textContent = paused || unarmed ? 'Arm' : 'Pause';
    $('u-arm').setAttribute('href', paused || unarmed ? '#i-shield' : '#i-pause');
    armBtn.disabled = !s || unarmed || !can;
    armBtn.title = unarmed ? 'Nothing is planted yet. Run `paddock arm` (it asks for admin rights once).'
      : paused ? 'Start watching the decoys again' : 'Pause: stop watching (decoys stay planted)';
  }

  /* ---------- data ---------- */
  var first = true;
  function refresh() {
    return api('/api/widget/status').then(function (s) {
      st = s;
      if (s.mood === 'caught' && s.last && !announced[s.last.id]) {
        // a catch we have not announced yet: flare unless it is already old news
        if (!first || s.last.age_s < 8) {
          announced[s.last.id] = Date.now();
          if (art) art.flare();
          clearTimeout(headT);
          headT = setTimeout(render, HEADLINE_MS + 50);
        } else announced[s.last.id] = -1e12;
      }
      first = false;
      render();
    }).catch(function (e) {
      if (!st) {
        body.dataset.mood = 'off';
        if (art) art.set('off');
        $('headline').textContent = 'Can’t reach Paddock.';
        $('fact').textContent = e.message || 'Is the guard running? Try: paddock arm';
        $('dot').className = 'dot hollow';
        $('state-t').textContent = 'Offline';
      } else {
        live = false; render();
      }
    });
  }

  function connect() {
    if (!window.EventSource) return;
    var es = new EventSource('/api/stream');
    es.onopen = function () { live = true; render(); };
    es.addEventListener('catch', function () { refresh(); });
    es.onerror = function () { live = false; render(); };
  }

  /* ---------- sheets ---------- */
  var lastFocus = null;
  function openSheet(name) {
    if (sheet) closeSheet(true, true);
    clearTimeout(closeT);
    lastFocus = document.activeElement;
    sheet = name;
    var node = $(name), scrim = $('scrim');
    node.style.transform = '';
    node.hidden = false; scrim.hidden = false;
    $('main').inert = true;
    if (name === 'details') { fillDetails(); $('b-last').setAttribute('aria-expanded', 'true'); }
    if (name === 'settings') $('b-set').setAttribute('aria-expanded', 'true');
    void node.offsetWidth; // start the slide from where it is hidden
    node.classList.add('open'); scrim.classList.add('open');
    var first = node.querySelector(name === 'confirm' ? '#c-no' : '.done');
    if (first) first.focus();
  }
  function closeSheet(quiet, swap) {
    if (!sheet) return;
    var name = sheet, node = $(name), scrim = $('scrim');
    sheet = null;
    node.classList.remove('open'); node.classList.remove('dragging'); node.style.transform = '';
    scrim.classList.remove('open');
    $('b-last').setAttribute('aria-expanded', 'false');
    $('b-set').setAttribute('aria-expanded', 'false');
    clearTimeout(confirmT);
    var finish = function () { node.hidden = true; if (!sheet) scrim.hidden = true; };
    if (swap || reduce) finish(); else closeT = setTimeout(finish, 320);
    if (!swap) $('main').inert = false;
    if (!quiet && lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) { /* gone */ } }
  }

  function fillDetails() {
    var l = st && st.last;
    $('d-kv').title = l ? l.summary : '';
    var g = $('d-kv');
    g.textContent = '';
    if (!l) return;
    function row(k, v, cls) {
      var r = el('div', 'kv');
      r.appendChild(el('dt', null, k));
      var dd = el('dd', cls || null, v);
      r.appendChild(dd);
      g.appendChild(r);
      return dd;
    }
    var when = new Date(l.time);
    row('When', (isNaN(when) ? '' : when.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + ' · ') + ago(l.age_s));
    row('Decoy', cap1(l.kind_label));
    row('Severity', l.simulated ? 'None (drill)' : cap1(l.severity), !l.simulated && l.severity === 'high' ? 'hi' : '');
    var dd = row('Process', '', l.unnamed ? '' : 'mono');
    if (!l.unnamed) dd.parentNode.classList.add('stack');
    if (l.unnamed) {
      dd.textContent = 'Not named: needs admin rights';
    } else {
      var ol = el('ol');
      l.chain.forEach(function (n, i) {
        if (i) ol.appendChild(icon('i-chev', 'sep'));
        ol.appendChild(el('li', null, n));
      });
      dd.appendChild(ol);
    }
    var note = $('d-note');
    note.hidden = false;
    if (l.simulated) note.textContent = 'A drill: the harmless fake thief from Test. Nothing was stolen.';
    else if (l.severity === 'high') note.textContent = 'High severity: launched by an installer, an install script or an odd location. If you did not just install something, treat this as real.';
    else note.hidden = true;
  }

  /* ---------- actions ---------- */
  function copyCard() {
    var l = st && st.last;
    if (!l) return;
    var btn = $('d-copy');
    btn.disabled = true;
    fetch('/api/catches/' + encodeURIComponent(l.id) + '/card.svg', { credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { if (!r.ok) throw new Error('card unavailable'); return r.text(); })
      .then(function (svg) {
        return toPNG(svg).then(function (blob) {
          return navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]).then(function () { toast('Card copied as an image'); });
        }).catch(function () {
          return navigator.clipboard.writeText(svg).then(function () { toast('Card copied as SVG'); });
        });
      })
      .catch(function (e) { toast('Couldn’t copy: ' + (e && e.message ? e.message : 'clipboard blocked')); })
      .then(function () { btn.disabled = false; });
  }
  function toPNG(svg) {
    return new Promise(function (resolve, reject) {
      if (!window.ClipboardItem || !navigator.clipboard || !navigator.clipboard.write) return reject(new Error('no image clipboard'));
      var img = new Image();
      img.onload = function () {
        var w = img.naturalWidth || 1200, h = img.naturalHeight || 630;
        var c = document.createElement('canvas');
        c.width = w * 2; c.height = h * 2;
        var g = c.getContext('2d');
        g.scale(2, 2); g.drawImage(img, 0, 0, w, h);
        c.toBlob(function (b) { b ? resolve(b) : reject(new Error('render failed')); }, 'image/png');
      };
      img.onerror = function () { reject(new Error('render failed')); };
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    });
  }
  function exportEvidence() {
    var l = st && st.last;
    if (!l) return;
    var a = document.createElement('a');
    a.href = '/api/catches/' + encodeURIComponent(l.id) + '/export?download=1';
    a.download = 'paddock-evidence-' + l.id + '.json';
    document.body.appendChild(a); a.click(); a.remove();
    toast('Evidence saved to your downloads');
  }

  function runTest() {
    if (testing) return;
    testing = true; render();
    post('/api/widget/test').then(function () { return refresh(); })
      .catch(function (e) { toast(e.message || 'The test failed'); })
      .then(function () { testing = false; render(); });
  }

  function askConfirm() {
    openSheet('confirm');
    confirmT = setTimeout(function () { if (sheet === 'confirm') closeSheet(); }, 10000);
  }
  function setArmed(armed) {
    post('/api/widget/arm', { armed: armed }).then(function (s) {
      st = s; toast(armed ? 'Armed' : 'Paused. Decoys stay planted.'); return refresh();
    }).catch(function (e) { toast(e.message || 'Could not change that'); });
  }

  function openFull() { window.open('/', '_blank', 'noopener'); }

  /* ---------- settings ---------- */
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t === 'light' || t === 'dark' ? t : 'auto');
    if (art) art.theme();
  }
  function renderSettings() {
    var th = store('paddock_widget_theme') || 'auto';
    document.querySelectorAll('[data-theme]').forEach(function (b) { if (b.dataset.theme) b.setAttribute('aria-pressed', String(b.dataset.theme === th)); });
    var p = st && st.prefs;
    if (!p) return;
    document.querySelectorAll('[data-corner]').forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.corner === p.corner)); });
    $('s-top').checked = !!p.topmost;
    $('s-top').disabled = !p.topmost_supported;
    $('s-login').checked = !!p.at_login;
    $('s-hint').textContent = p.topmost_supported
      ? 'Corner and keep on top apply the next time the widget opens.'
      : 'Corner applies the next time the widget opens. Keep on top works on Windows only.';
  }
  function saveSetting(obj) {
    post('/api/widget/settings', obj).then(function (s) { st = s; render(); toast('Saved'); })
      .catch(function (e) { toast(e.message || 'Could not save'); render(); });
  }

  /* ---------- remember where the window sits ---------- */
  var lastGeo = '';
  function reportGeometry() {
    var g = { x: window.screenX | 0, y: window.screenY | 0, w: window.outerWidth | 0, h: window.outerHeight | 0 };
    var key = [g.x, g.y, g.w, g.h].join(',');
    if (key === lastGeo || g.w < 240 || g.h < 300) return;
    lastGeo = key;
    post('/api/widget/geometry', g).catch(function () { /* best effort */ });
  }

  /* ---------- drag a sheet down to dismiss ---------- */
  function wireDrag(grab) {
    var node = grab.parentNode, y0 = 0, dy = 0, on = false;
    grab.addEventListener('pointerdown', function (e) {
      on = true; y0 = e.clientY; dy = 0; node.classList.add('dragging');
      try { grab.setPointerCapture(e.pointerId); } catch (x) { /* ignore */ }
    });
    grab.addEventListener('pointermove', function (e) {
      if (!on) return;
      dy = Math.max(0, e.clientY - y0);
      node.style.transform = 'translateY(' + dy + 'px)';
    });
    function end() {
      if (!on) return;
      on = false; node.classList.remove('dragging');
      if (dy > 64) closeSheet(); else node.style.transform = '';
    }
    grab.addEventListener('pointerup', end);
    grab.addEventListener('pointercancel', end);
    grab.addEventListener('click', function () { if (Math.abs(dy) < 4) closeSheet(); });
  }

  /* ---------- wire up ---------- */
  function wire() {
    $('b-last').addEventListener('click', function () { openSheet('details'); });
    $('b-set').addEventListener('click', function () { sheet === 'settings' ? closeSheet() : openSheet('settings'); });
    $('d-done').addEventListener('click', function () { closeSheet(); });
    $('s-done').addEventListener('click', function () { closeSheet(); });
    $('scrim').addEventListener('click', function () { closeSheet(); });
    document.querySelectorAll('[data-grab]').forEach(wireDrag);
    $('b-test').addEventListener('click', runTest);
    $('b-full').addEventListener('click', openFull);
    $('s-all').addEventListener('click', function () { window.open('/#/settings', '_blank', 'noopener'); });
    $('b-arm').addEventListener('click', function () {
      if (st && (st.paused || !st.armed)) setArmed(true); else askConfirm();
    });
    $('c-yes').addEventListener('click', function () { closeSheet(); setArmed(false); });
    $('c-no').addEventListener('click', function () { closeSheet(); });
    $('d-copy').addEventListener('click', copyCard);
    $('d-export').addEventListener('click', exportEvidence);
    document.querySelectorAll('[data-theme]').forEach(function (b) {
      if (!b.dataset.theme || b.tagName !== 'BUTTON') return;
      b.addEventListener('click', function () { store('paddock_widget_theme', b.dataset.theme); applyTheme(b.dataset.theme); renderSettings(); });
    });
    document.querySelectorAll('[data-corner]').forEach(function (b) {
      b.addEventListener('click', function () { saveSetting({ corner: b.dataset.corner }); });
    });
    $('s-top').addEventListener('change', function (e) { saveSetting({ topmost: e.target.checked }); });
    $('s-login').addEventListener('change', function (e) { saveSetting({ at_login: e.target.checked }); });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && sheet) { e.preventDefault(); closeSheet(); }
      else if (e.key === 'Tab' && sheet) trapTab(e);
    });
  }
  // keep Tab inside the open sheet
  function trapTab(e) {
    var node = $(sheet);
    var f = Array.prototype.filter.call(node.querySelectorAll('button,input,[href]'), function (n) { return !n.disabled && n.offsetParent !== null; });
    if (!f.length) return;
    var a = f[0], z = f[f.length - 1];
    if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); }
    else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
  }

  try { art = window.PaddockArt ? window.PaddockArt.create($('art')) : null; } catch (e) { art = null; }
  applyTheme(store('paddock_widget_theme') || 'auto');
  wire();
  render();
  refresh();
  connect();
  setInterval(refresh, 15000);
  // keep "2 min ago" honest between server polls
  setInterval(function () { if (st && st.last) { st.last.age_s += 5; renderLast(); } }, 5000);
  setInterval(reportGeometry, 3000);
})();
