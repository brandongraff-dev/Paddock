/* Paddock widget. No inline script, no external requests. Anything a thief
   can influence (process names, command lines, summaries) goes in through
   textContent only. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var body = document.body;
  var st = null;            // last status from the server
  var live = false;         // SSE connected
  var stamped = {};         // catch id -> ms when its stamp started
  var stampMS = 4200;       // how long CAUGHT stays before the horse settles
  var testing = false;
  var sheet = null;         // 'details' | 'settings' | null
  var toastT = 0, confirmT = 0, stampT = 0;
  var haveHorse = false;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- tiny helpers ---------- */
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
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
          var err = new Error((j && j.error) || (r.status === 401 ? 'session expired: reopen the widget' : 'error ' + r.status));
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

  /* ---------- the horse ---------- */
  var SVGNS = 'http://www.w3.org/2000/svg';
  function buildHorse(data) {
    var svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.setAttribute('aria-hidden', 'true');
    var gBody = document.createElementNS(SVGNS, 'g');
    var gHead = document.createElementNS(SVGNS, 'g'); gHead.setAttribute('class', 'head');
    var gTail = document.createElementNS(SVGNS, 'g'); gTail.setAttribute('class', 'tail');
    var gEye = document.createElementNS(SVGNS, 'g'); gEye.setAttribute('class', 'eye');
    data.rects.forEach(function (r) {
      var x = r[0], y = r[1];
      var rc = document.createElementNS(SVGNS, 'rect');
      rc.setAttribute('x', x); rc.setAttribute('y', y);
      rc.setAttribute('width', 1); rc.setAttribute('height', 1);
      rc.setAttribute('fill', r[2]);
      var isEye = (x === 11 && y === 3);
      if (isEye) gEye.appendChild(rc);
      else if (x <= 2 && y >= 8 && y <= 10 && x === 0) gTail.appendChild(rc);
      else if (y <= 6 || (y === 7 && x >= 11)) {
        gHead.appendChild(rc);
        // a copy of the neck row sits behind the head, so the head can lift or
        // drop one pixel without opening a gap
        if (y === 6) gBody.appendChild(rc.cloneNode(false));
      } else gBody.appendChild(rc);
    });
    gHead.appendChild(gEye);
    svg.appendChild(gBody); svg.appendChild(gTail); svg.appendChild(gHead);
    $('horse').textContent = '';
    $('horse').appendChild(svg);
    haveHorse = true;
  }
  function loadHorse() {
    api('/api/widget/horse').then(buildHorse).catch(function () {
      // sprite unavailable: fall back to the static one
      var img = document.createElement('img');
      img.src = '/horse.svg'; img.alt = ''; img.width = 128; img.height = 128;
      $('horse').textContent = ''; $('horse').appendChild(img);
    });
  }

  /* ---------- visual mood ---------- */
  function stampActive() {
    if (!st || st.mood !== 'caught' || !st.last) return false;
    var t = stamped[st.last.id];
    return !!t && Date.now() - t < stampMS;
  }
  // The server says "caught" for 20 s; the widget only plays the stamp for a
  // few seconds and then settles to what the server says comes next.
  function visual() {
    if (!st) return { mood: 'calm', headline: 'Saddling up…' };
    if (st.mood === 'caught' && !stampActive()) return { mood: st.settled_mood || 'calm', headline: st.settled_headline || st.headline };
    return { mood: st.mood, headline: st.headline };
  }

  var GLYPH = { alert: '!', caught: '!', degraded: '?', off: 'z' };
  var DESC = {
    calm: 'The horse is calm: armed and nothing has happened.',
    alert: 'The horse has its head up: something took the bait.',
    caught: 'The horse is startled: a catch just now.',
    degraded: 'The horse is squinting: guarding without admin rights.',
    off: 'The horse is asleep: not guarding.'
  };

  function render() {
    var v = visual();
    var s = st;
    body.dataset.mood = v.mood;
    $('headline').textContent = testing ? 'Releasing the test thief…' : v.headline;
    var fact = $('fact');
    fact.classList.remove('warn');
    if (s && !live) { fact.textContent = 'reconnecting to the guard…'; fact.classList.add('warn'); }
    else fact.textContent = s ? s.fact : ' ';
    var dot = $('dot');
    var cls = 'dot', tip;
    if (!s) { tip = 'connecting'; }
    else if (!live) { cls += ' bad'; tip = 'live feed disconnected, retrying'; }
    else if (s.mood === 'off') { cls += ' bad'; tip = s.paused ? 'stood down: not watching' : 'not armed'; }
    else if (s.degraded) { cls += ' warn'; tip = s.degraded_hint; }
    else if (v.mood === 'alert' || v.mood === 'caught') { cls += ' hot'; tip = 'guarding: something was caught'; }
    else { cls += ' ok'; tip = 'guarding' + (s.version ? ' · paddock ' + s.version : ''); }
    dot.className = cls; dot.title = tip; dot.setAttribute('aria-label', tip);
    $('horse').setAttribute('aria-label', DESC[v.mood] || 'Paddock horse');
    $('horse').title = (s && s.degraded) ? s.degraded_hint : '';
    $('bubble').textContent = GLYPH[v.mood] || '';
    renderLast();
    renderButtons();
    renderSettings();
  }

  function renderLast() {
    var s = st, box = $('last');
    body.classList.toggle('nolast', !s || !s.last);
    if (!s || !s.last) { box.hidden = true; if (sheet === 'details') closeSheet(); return; }
    var l = s.last;
    box.hidden = false;
    var chain = $('l-chain');
    chain.textContent = '';
    if (l.unnamed) {
      chain.appendChild(el('span', 'p rd', 'unknown process'));
    } else {
      l.chain.forEach(function (name, i) {
        if (i) chain.appendChild(el('span', 'arr', '›'));
        chain.appendChild(el('span', i === l.chain.length - 1 ? 'p rd' : 'p', name));
      });
    }
    var kindText = l.kind_label || 'credential';
    $('l-meta').textContent = kindText + ' · ' + ago(l.age_s);
    $('l-drill').hidden = !l.simulated;
    var pill = $('l-pill');
    pill.hidden = l.simulated;
    pill.textContent = l.severity;
    pill.className = 'pill ' + l.severity;
    $('l-sev').className = 'sev ' + (l.simulated ? 'drill' : l.severity);
    $('b-last').title = l.summary;
    if (sheet === 'details') fillDetails();
  }

  function renderButtons() {
    var s = st;
    var can = !!(s && s.prefs && s.prefs.can_act);
    var armBtn = $('b-arm'), test = $('b-test');
    var off = !s || s.mood === 'off';
    test.disabled = !s || off || !can || testing;
    test.title = !can && s ? 'The guard is not running in this process: start it with `paddock arm`' : 'Run a harmless fake thief and watch Paddock catch it';
    test.classList.toggle('busy', testing);
    $('b-test').querySelector('span').textContent = testing ? 'Testing…' : 'Test it';
    var paused = !!(s && s.paused);
    var unarmed = !!(s && !s.armed && !s.paused);
    $('t-arm').textContent = paused ? 'Arm' : (unarmed ? 'Not armed' : 'Disarm');
    armBtn.classList.toggle('arm', paused);
    armBtn.disabled = !s || unarmed || !can;
    armBtn.title = unarmed ? 'Nothing is planted yet. Run `paddock arm` (it asks for admin rights once).'
      : paused ? 'Start watching the decoys again' : 'Stand down: stop watching (decoys stay planted)';
  }

  /* ---------- stamp ---------- */
  function playStamp(id) {
    stamped[id] = Date.now();
    var sp = $('stamp');
    sp.classList.remove('on');
    void sp.offsetWidth;
    sp.classList.add('on');
    if (!reduce) { body.classList.remove('shake'); void body.offsetWidth; body.classList.add('shake'); }
    clearTimeout(stampT);
    stampT = setTimeout(function () {
      sp.classList.remove('on'); body.classList.remove('shake');
      render();
    }, stampMS);
  }

  /* ---------- data ---------- */
  var first = true;
  function refresh() {
    return api('/api/widget/status').then(function (s) {
      var prevId = st && st.last && st.last.id;
      st = s;
      if (s.mood === 'caught' && s.last && !stamped[s.last.id]) {
        // a catch we have not announced yet: stamp it unless it is already old news
        if (!first || s.last.age_s < 8) playStamp(s.last.id);
        else stamped[s.last.id] = -1e12;
      }
      if (prevId && s.last && s.last.id !== prevId) { /* new catch id */ }
      first = false;
      render();
    }).catch(function (e) {
      if (!st) {
        body.dataset.mood = 'off';
        $('headline').textContent = "Can't reach Paddock.";
        $('fact').textContent = e.message || 'is the guard running? try: paddock arm';
        $('dot').className = 'dot bad';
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
    closeSheet(true);
    lastFocus = document.activeElement;
    sheet = name;
    var node = $(name);
    node.hidden = false;
    (name === 'details' ? $('b-last') : $('b-set')).setAttribute('aria-expanded', 'true');
    if (name === 'details') fillDetails();
    var back = $(name === 'details' ? 'd-back' : 's-back');
    back.focus();
  }
  function closeSheet(quiet) {
    if (!sheet) return;
    $(sheet).hidden = true;
    $('b-last').setAttribute('aria-expanded', 'false');
    $('b-set').setAttribute('aria-expanded', 'false');
    sheet = null;
    if (!quiet && lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) { /* gone */ } }
  }

  function fillDetails() {
    var l = st && st.last;
    var b = $('d-body');
    b.textContent = '';
    if (!l) return;
    b.appendChild(el('p', 'sum', l.summary));
    var dl = el('dl', 'kv');
    function row(k, v) { dl.appendChild(el('dt', null, k)); var dd = el('dd', null, v); dl.appendChild(dd); return dd; }
    var when = new Date(l.time);
    row('When', isNaN(when) ? '' : when.toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' }) + ' · ' + ago(l.age_s));
    row('Decoy', l.kind_label);
    row('Severity', l.simulated ? 'none: this was a drill' : l.severity);
    var dd = row('Chain', '');
    if (l.unnamed) {
      dd.textContent = 'Paddock saw the decoy read but could not name the process (it needs admin rights).';
    } else {
      var ol = el('ol');
      l.chain.forEach(function (n) { ol.appendChild(el('li', null, n)); });
      dd.appendChild(ol);
    }
    b.appendChild(dl);
    if (l.simulated) b.appendChild(el('p', 'note', 'A drill: the harmless fake thief from "Test it". Nothing was actually stolen.'));
    else if (l.severity === 'high') b.appendChild(el('p', 'note', 'High severity: launched by an installer, an install script or an odd location. If you did not just install something, treat this as real.'));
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
      .catch(function (e) { toast("Couldn't copy: " + (e && e.message ? e.message : 'clipboard blocked')); })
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
    testing = true; body.classList.add('testing'); render();
    post('/api/widget/test').then(function () { return refresh(); })
      .catch(function (e) { toast(e.message || 'the test failed'); })
      .then(function () { testing = false; body.classList.remove('testing'); render(); });
  }

  function askConfirm() {
    $('row').classList.add('veil');
    $('confirm').hidden = false;
    $('c-no').focus();
    clearTimeout(confirmT);
    confirmT = setTimeout(endConfirm, 8000);
  }
  function endConfirm(refocus) {
    clearTimeout(confirmT);
    $('confirm').hidden = true;
    $('row').classList.remove('veil');
    if (refocus) $('b-arm').focus();
  }
  function setArmed(armed) {
    post('/api/widget/arm', { armed: armed }).then(function (s) {
      st = s; toast(armed ? 'Armed. The horse is on watch.' : 'Standing down. Decoys stay planted.'); return refresh();
    }).catch(function (e) { toast(e.message || 'could not change that'); });
  }

  function openFull() { window.open('/', '_blank', 'noopener'); }

  /* ---------- settings sheet ---------- */
  function applyTheme(t) {
    var r = document.documentElement;
    r.setAttribute('data-theme', t === 'light' || t === 'auto' ? t : 'dark'); // 'auto' follows the system
  }
  function renderSettings() {
    var th = store('paddock_widget_theme') || 'dark';
    document.querySelectorAll('[data-theme]').forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.theme === th)); });
    var p = st && st.prefs;
    if (!p) return;
    document.querySelectorAll('[data-corner]').forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.corner === p.corner)); });
    $('s-top').checked = !!p.topmost;
    $('s-top').disabled = !p.topmost_supported;
    $('s-login').checked = !!p.at_login;
    $('s-hint').textContent = p.topmost_supported
      ? 'Corner and always-on-top apply the next time the widget opens.'
      : 'Corner applies the next time the widget opens. Always-on-top works on Windows only.';
  }
  function saveSetting(obj) {
    post('/api/widget/settings', obj).then(function (s) { st = s; render(); toast('Saved'); })
      .catch(function (e) { toast(e.message || 'could not save'); render(); });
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

  /* ---------- wire up ---------- */
  function wire() {
    $('b-last').addEventListener('click', function () { sheet === 'details' ? closeSheet() : openSheet('details'); });
    $('d-back').addEventListener('click', function () { closeSheet(); });
    $('s-back').addEventListener('click', function () { closeSheet(); });
    $('b-set').addEventListener('click', function () { sheet === 'settings' ? closeSheet() : openSheet('settings'); });
    $('b-x').addEventListener('click', function () {
      window.close();
      setTimeout(function () { toast('Close this window with the X in its title bar.'); }, 350);
    });
    $('b-test').addEventListener('click', runTest);
    $('b-full').addEventListener('click', openFull);
    $('s-all').addEventListener('click', function () { window.open('/#/settings', '_blank', 'noopener'); });
    $('b-arm').addEventListener('click', function () {
      if (st && st.paused) setArmed(true); else askConfirm();
    });
    $('c-yes').addEventListener('click', function () { endConfirm(true); setArmed(false); });
    $('c-no').addEventListener('click', function () { endConfirm(true); });
    $('d-copy').addEventListener('click', copyCard);
    $('d-export').addEventListener('click', exportEvidence);
    document.querySelectorAll('[data-theme]').forEach(function (b) {
      b.addEventListener('click', function () { store('paddock_widget_theme', b.dataset.theme); applyTheme(b.dataset.theme); renderSettings(); });
    });
    document.querySelectorAll('[data-corner]').forEach(function (b) {
      b.addEventListener('click', function () { saveSetting({ corner: b.dataset.corner }); });
    });
    $('s-top').addEventListener('change', function (e) { saveSetting({ topmost: e.target.checked }); });
    $('s-login').addEventListener('change', function (e) { saveSetting({ at_login: e.target.checked }); });
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (!$('confirm').hidden) endConfirm(true);
      else if (sheet) closeSheet();
    });
  }

  applyTheme(store('paddock_widget_theme') || 'dark');
  wire();
  loadHorse();
  refresh();
  connect();
  setInterval(refresh, 15000);
  // keep "2 min ago" honest between server polls
  setInterval(function () { if (st && st.last) { st.last.age_s += 5; renderLast(); } }, 5000);
  setInterval(reportGeometry, 3000);
})();
