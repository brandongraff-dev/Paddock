/* Paddock widget. No inline script, no external requests. Anything a thief
   can influence (process names, command lines, summaries) goes in through
   textContent only. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var body = document.body;
  var SVGNS = 'http://www.w3.org/2000/svg';
  var st = null;            // last status from the server
  var announced = {};       // catch id -> ms when its flare played
  var HEADLINE_MS = 6000;   // how long the "just caught" wording stays before it settles
  var testing = false;
  var sheet = null;         // 'details' | 'settings' | 'history' | 'welcome' | 'confirm' | null
  var toastT = 0, confirmT = 0, headT = 0, closeT = 0;
  var art = null;
  var live = false;         // the last status request succeeded
  var detail = null;        // the catch the details sheet is showing
  // First-run setup and the "Fix" for limited protection.
  var setupBusy = false;    // setup was asked for; waiting for the guard to appear
  var setupErr = '';        // why the last run failed (shown on the setup screen)
  var fixing = false;       // upgrading a limited guard
  var firstCatch = 0;       // ms deadline while we wait for the first drill after setup
  var busyT = 0, fastT = 0;
  // The native window (Windows) injects __paddockHost; there the page draws
  // the window buttons and asks the host to drag, minimise and close.
  var hostPort = window.chrome && window.chrome.webview;
  var hosted = !!(window.__paddockHost && hostPort);
  function hostSend(cmd) { try { hostPort.postMessage(cmd); } catch (e) { /* no host */ } }
  if (hosted) {
    // "ready": this script is running. "painted": a frame reached the screen
    // (animation frames only fire for a page that is actually visible). The
    // host waits for the second and falls back to a browser window without it.
    hostSend('ready');
    window.addEventListener('error', function (e) { hostSend('page:error ' + (e && e.message ? e.message : 'unknown')); });
    requestAnimationFrame(function () { requestAnimationFrame(function () { hostSend('painted'); }); });
  }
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
    t.classList.toggle('in-sheet', !!sheet && sheet !== 'confirm');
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
    if (!s) return { h: 'Connecting…', c: ' ' };
    var facts = count(s.decoys, 'decoy', 'decoys') + ' armed · ' + count(s.catches_today, 'catch', 'catches') + ' today';
    var m = headlineActive() ? 'caught' : (s.mood === 'caught' ? (s.settled_mood || 'calm') : s.mood);
    if (testing || firstCatch) return { h: 'Testing…', c: 'A harmless fake thief is on the loose' };
    if (fixing) return { h: 'One moment…', c: 'Approve the permission prompt to finish' };
    if (!live) { var w = words0(m, s, facts); w.c = 'Reconnecting…'; w.warn = true; return w; }
    return words0(m, s, facts);
  }
  function words0(m, s, facts) {
    switch (m) {
      case 'caught':
        return s.last && s.last.simulated ? { h: 'Caught the test thief.', c: 'A drill. Nothing was taken.' } : { h: 'Caught.', c: facts };
      case 'alert': return { h: 'Something took the bait.', c: facts, stats: true };
      case 'degraded': return { h: 'Limited protection.', c: 'Paddock can’t name programs yet', title: s.degraded_reason || s.degraded_hint };
      case 'off':
        return s.paused ? { h: 'Paused.', c: count(s.decoys, 'decoy', 'decoys') + ' planted · not watching' } : { h: 'Not guarding.', c: 'Nothing is planted yet' };
    }
    return { h: 'All quiet.', c: facts, stats: true };
  }

  // the stats line: two numbers and a week of activity as seven bars
  function renderStats(show) {
    var s = st, box = $('stats');
    box.hidden = !show; $('fact').hidden = !!show;
    if (!show || !s) return;
    $('st-decoys').textContent = s.decoys;
    $('st-decoys-l').textContent = s.decoys === 1 ? 'decoy armed' : 'decoys armed';
    $('st-catches').textContent = s.catches_today;
    $('st-catches-l').textContent = s.catches_today === 1 ? 'catch today' : 'catches today';
    var days = s.activity || [], spark = $('spark'), max = 1, total = 0, i;
    for (i = 0; i < days.length; i++) { if (days[i] > max) max = days[i]; total += days[i]; }
    while (spark.children.length > days.length) spark.removeChild(spark.lastChild);
    while (spark.children.length < days.length) spark.appendChild(el('i'));
    for (i = 0; i < days.length; i++) {
      var bar = spark.children[i], n = days[i];
      // a quiet day is a short bar, any activity stands clearly above it, the busiest day is full height
      bar.style.height = (n ? Math.max(8, Math.round(14 * n / max)) : 4) + 'px';
      bar.className = (n ? 'on' : '') + (i === days.length - 1 ? ' today' : '');
    }
    var tip = total ? count(total, 'decoy read', 'decoy reads') + ' in the last 7 days, tests and quiet reads included (' + days[days.length - 1] + ' today)'
      : 'No decoy has been read in the last 7 days';
    spark.title = tip; spark.setAttribute('aria-label', tip);
    spark.hidden = !days.length;
  }

  function needSetup() { return !!st && !st.guard; }

  function render() {
    var s = st;
    var m = artMood();
    var setup = needSetup();
    if (setup) m = 'off';
    body.dataset.mood = m;
    if (art) { art.set(m, { decoys: s && !setup ? s.decoys : 0 }); art.run(testing || !!firstCatch); }
    $('setup').hidden = !setup;
    $('live').hidden = setup;
    if (setup) renderSetup();
    var w = words();
    $('headline').textContent = w.h;
    var fact = $('fact');
    fact.textContent = w.c;
    fact.title = w.title || '';
    fact.classList.toggle('warn', !!w.warn);
    renderStats(!!w.stats && live && !testing && !firstCatch && !fixing);

    // title-strip indicator: one dot and one word
    var cls = 'dot', label, tip;
    if (!s) { label = 'Connecting'; tip = 'Connecting'; }
    else if (setup) { label = 'Off'; tip = 'Not guarding yet'; }
    else if (!live) { cls += ' hollow'; label = 'Reconnecting'; tip = 'Lost touch with the guard, retrying'; }
    else if (s.mood === 'off') { label = s.paused ? 'Paused' : 'Off'; tip = s.paused ? 'Paused: not watching' : 'Not guarding'; }
    else if (s.degraded) { cls += ' hollow'; label = 'Limited'; tip = s.degraded_reason || s.degraded_hint; }
    else if (m === 'alert') { cls += ' hot'; label = 'Guarding'; tip = 'Guarding: something took the bait'; }
    else { cls += ' ok'; label = 'Guarding'; tip = 'Guarding' + (s.version ? ' · Paddock ' + s.version : ''); }
    $('dot').className = cls;
    $('state-t').textContent = label;
    $('state').title = tip || '';
    $('b-fix').hidden = !(s && !setup && s.degraded && !testing && !firstCatch);
    $('b-fix').disabled = fixing;
    renderLast();
    renderButtons();
    renderSettings();
  }

  /* ---------- first run ---------- */
  function renderSetup() {
    var s = st, busy = setupBusy || s.setup_state === 'running';
    var can = hosted || s.can_setup;
    var err = setupErr || (s.setup_state === 'failed' ? s.setup_error : '');
    $('su-title').textContent = s.planted ? 'Start the guard' : 'Guard this ' + (s.os === 'darwin' ? 'Mac' : 'PC');
    var go = $('su-go');
    go.disabled = busy || !can;
    go.classList.toggle('busy', busy);
    $('su-go-t').textContent = busy ? 'Waiting for permission…' : err ? 'Try again' : s.planted ? 'Start guarding' : 'Set up Paddock';
    var e = $('su-err');
    e.hidden = !err || busy;
    e.textContent = err || '';
    var why = $('su-why');
    if (!can) why.textContent = 'Open a terminal and run: paddock arm';
    else if (busy) why.textContent = s.os === 'windows' ? 'Choose Yes in the Windows prompt. It can hide behind other windows.' : 'Enter your password in the prompt to continue.';
    else why.textContent = 'You’ll be asked for permission once. That is what lets Paddock name the program.';
    $('su-limited').hidden = !err || busy || !can;
  }
  function fast(on) {
    clearInterval(fastT); fastT = 0;
    if (on) fastT = setInterval(refresh, 900);
  }
  function startSetup(limited) {
    setupErr = '';
    if (needSetup()) setupBusy = true; else fixing = true;
    render();
    fast(true);
    clearTimeout(busyT);
    // a prompt nobody answers: stop waiting after two minutes and let them retry
    busyT = setTimeout(function () { if (setupBusy || fixing) setupFailed('That took too long. Try again.'); }, 120000);
    if (hosted) { hostSend(limited ? 'setup-limited' : 'setup'); return; }
    post('/api/widget/setup', { limited: !!limited }).catch(function (e) {
      setupFailed(e.status === 501 ? 'Open a terminal and run: paddock arm' : (e.message || 'Setup could not start'));
    });
  }
  function setupFailed(msg) {
    clearTimeout(busyT);
    var wasFix = fixing;
    setupBusy = false; fixing = false; firstCatch = 0;
    fast(false);
    if (wasFix || !needSetup()) toast(msg, 4200); else setupErr = msg;
    render();
  }
  window.paddockSetupFailed = setupFailed; // the native host reports a failed run here
  // called after every status: has what we were waiting for happened?
  function settleSetup(prev) {
    var s = st;
    if (setupBusy) {
      if (s.guard) {
        // the guard is up; its first act is a harmless drill
        setupBusy = false; setupErr = ''; clearTimeout(busyT);
        firstCatch = Date.now() + 25000;
      } else if (s.setup_state === 'failed') setupFailed(s.setup_error || 'Setup did not finish.');
    }
    if (fixing && s.guard && !s.degraded && live) {
      fixing = false; clearTimeout(busyT); fast(false);
      toast('Full protection is on');
    }
    if (firstCatch) {
      var got = s.last && (!prev || !prev.last || prev.last.id !== s.last.id || s.last.age_s < 20);
      if ((s.guard && got) || Date.now() > firstCatch) {
        firstCatch = 0; fast(false);
        setTimeout(maybeWelcome, 1900); // after the flare
      }
    }
  }
  function maybeWelcome() {
    if (!st || !st.guard || sheet || store('paddock_welcomed')) return;
    var s = st, l = s.last;
    $('w-sub').textContent = s.degraded ? 'Limited for now: Paddock sees reads but can’t name programs.'
      : count(s.decoys, 'fake credential is', 'fake credentials are') + ' planted and watched.';
    $('w-1').textContent = l && l.simulated && l.age_s < 600
      ? 'That first catch was a drill. A real one shows up here, by name.'
      : 'If a program reads a decoy, it shows up here by name.';
    $('w-3').textContent = hosted ? 'Closing this window keeps Paddock guarding. It waits in the tray.'
      : 'Closing this window does not stop the guard.';
    openSheet('welcome');
  }

  function renderLast() {
    var s = st, box = $('b-last');
    if (!s || !s.last) { box.hidden = true; return; }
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
    if (sheet === 'details' && detail && detail.id === l.id) { detail = l; fillDetails(); }
  }

  function renderButtons() {
    var s = st;
    var can = !!(s && s.guard);
    var off = !s || s.mood === 'off';
    var test = $('b-test'), armBtn = $('b-arm');
    var busy = testing || !!firstCatch || fixing;
    test.disabled = off || !can || busy;
    test.title = 'Release a harmless fake thief and watch Paddock catch it';
    $('t-test').textContent = testing || firstCatch ? 'Testing…' : 'Run a test';
    var paused = !!(s && s.paused);
    $('t-arm').textContent = paused ? 'Resume' : 'Pause';
    $('u-arm').setAttribute('href', paused ? '#i-shield' : '#i-pause');
    armBtn.disabled = !can || busy;
    armBtn.title = paused ? 'Start watching the decoys again' : 'Stop watching for now (decoys stay planted)';
  }

  /* ---------- data ---------- */
  var first = true;
  function refresh() {
    return api('/api/widget/status').then(function (s) {
      var prev = st;
      st = s; live = true;
      if (s.mood === 'caught' && s.last && !announced[s.last.id]) {
        // a catch we have not announced yet: flare unless it is already old news
        if (!first || s.last.age_s < 8) {
          announced[s.last.id] = Date.now();
          if (art) art.flare();
          clearTimeout(headT);
          headT = setTimeout(render, HEADLINE_MS + 50);
        } else announced[s.last.id] = -1e12;
      }
      settleSetup(prev);
      if (first && s.guard) setTimeout(maybeWelcome, 700);
      first = false;
      render();
      if (!es || es.readyState === 2) connect();
    }).catch(function (e) {
      live = false;
      if (setupBusy || fixing) { render(); return; } // the page's server is handing over to the guard
      if (!st) {
        body.dataset.mood = 'off';
        if (art) art.set('off');
        $('headline').textContent = 'Can’t reach Paddock.';
        $('fact').textContent = e.message || 'The guard is not answering';
        $('dot').className = 'dot hollow';
        $('state-t').textContent = 'Offline';
      } else render();
    });
  }

  var es = null;
  function connect() {
    if (!window.EventSource) return;
    if (es) { try { es.close(); } catch (e) { /* gone */ } }
    es = new EventSource('/api/stream');
    es.addEventListener('catch', function () { refresh(); });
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
    if (name === 'history') fillHistory();
    if (name === 'settings') $('b-set').setAttribute('aria-expanded', 'true');
    void node.offsetWidth; // start the slide from where it is hidden
    node.classList.add('open'); scrim.classList.add('open');
    var first = node.querySelector(name === 'confirm' ? '#c-no' : '.done');
    if (name === 'welcome') { node.tabIndex = -1; first = node; } // no control pre-selected: nothing to undo here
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
    var l = detail;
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
    if (l.simulated) note.textContent = 'A drill: the harmless fake thief from Run a test. Nothing was stolen.';
    else if (l.severity === 'high') note.textContent = 'High severity: launched by an installer, an install script or an odd location. If you did not just install something, treat this as real.';
    else note.hidden = true;
  }

  function catchRow(l) {
    var b = el('button', 'row hrow');
    b.type = 'button';
    var chain = el('span', 'chain');
    chain.appendChild(el('span', 'p rd' + (l.unnamed ? ' dim' : ''), l.unnamed ? 'unknown process' : l.chain[l.chain.length - 1]));
    b.appendChild(chain);
    var meta = el('span', 'meta');
    meta.appendChild(el('span', 'cap', (cap1(l.kind_label) || 'Credential') + ' · ' + ago(l.age_s)));
    meta.appendChild(el('span', 'tag ' + (l.simulated ? 'drill' : l.severity), l.simulated ? 'Drill' : cap1(l.severity)));
    b.appendChild(meta);
    b.appendChild(icon('i-chev', 'ic chev'));
    b.addEventListener('click', function () { detail = l; openSheet('details'); });
    return b;
  }
  function fillHistory() {
    var list = $('h-list'), empty = $('h-empty');
    list.textContent = ''; list.hidden = true; empty.hidden = true;
    api('/api/widget/history').then(function (rows) {
      if (sheet !== 'history') return;
      rows = rows || [];
      list.hidden = !rows.length; empty.hidden = !!rows.length;
      rows.forEach(function (l) { list.appendChild(catchRow(l)); });
    }).catch(function (e) { empty.hidden = false; empty.textContent = e.message || 'Could not load the catches'; });
  }

  /* ---------- actions ---------- */
  function copyCard() {
    var l = detail;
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
    var l = detail;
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
      st = s; toast(armed ? 'Watching again' : 'Paused. Decoys stay planted.'); return refresh();
    }).catch(function (e) { toast(e.message || 'Could not change that'); });
  }

  // The browser dashboard holds the rarely-needed extras (webhook, trusted
  // programs, session replays); the widget only links to it from Settings.
  function openAdvanced() {
    if (hosted) hostSend('open:/#/settings'); else window.open('/#/settings', '_blank', 'noopener');
  }

  /* ---------- settings ---------- */
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t === 'light' || t === 'dark' ? t : 'auto');
    if (art) art.theme();
  }
  function renderSettings() {
    var th = store('paddock_widget_theme') || 'auto';
    document.querySelectorAll('[data-theme]').forEach(function (b) { if (b.dataset.theme) b.setAttribute('aria-pressed', String(b.dataset.theme === th)); });
    $('s-motion').checked = store('paddock_widget_still') !== '1';
    var s = st, p = s && s.prefs;
    if (!p) return;
    // protection: the one line that says whether Paddock can name programs
    var v = $('s-prot-v'), note = $('s-prot-note'), fix = $('s-fix');
    var limited = s.guard && s.degraded;
    v.textContent = !s.guard ? 'Off' : s.paused ? 'Paused' : limited ? 'Limited' : 'Full';
    v.className = 'val' + (limited ? ' warn' : s.guard && !s.paused ? ' ok' : '');
    fix.hidden = !limited;
    fix.disabled = fixing;
    fix.textContent = fixing ? 'Waiting…' : 'Fix';
    note.hidden = !limited;
    if (limited) note.textContent = 'Paddock sees that a decoy was read but can’t name the program. Fix asks for permission once.' + (s.degraded_reason ? ' (' + cap1(s.degraded_reason) + '.)' : '');
    $('s-notify').checked = !s.quiet;
    document.querySelectorAll('[data-corner]').forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.corner === p.corner)); });
    $('s-top').checked = !!p.topmost;
    $('s-top').disabled = !p.topmost_supported;
    $('s-login').checked = !!p.at_login;
    var hint = $('s-hint');
    hint.hidden = hosted; // the native window moves and pins itself at once
    hint.textContent = p.topmost_supported
      ? 'Corner and keep on top apply the next time the widget opens.'
      : 'Corner applies the next time the widget opens. Keep on top works on Windows only.';
    $('s-ver').textContent = 'Paddock' + (s.version ? ' ' + s.version : '');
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
    $('b-last').addEventListener('click', function () { detail = st && st.last; if (detail) openSheet('details'); });
    $('b-set').addEventListener('click', function () { sheet === 'settings' ? closeSheet() : openSheet('settings'); });
    $('d-done').addEventListener('click', function () { closeSheet(); });
    $('s-done').addEventListener('click', function () { closeSheet(); });
    $('h-done').addEventListener('click', function () { closeSheet(); });
    $('w-done').addEventListener('click', function () { store('paddock_welcomed', '1'); closeSheet(); });
    $('scrim').addEventListener('click', function () { if (sheet === 'welcome') store('paddock_welcomed', '1'); closeSheet(); });
    document.querySelectorAll('[data-grab]').forEach(wireDrag);
    $('b-test').addEventListener('click', runTest);
    $('s-all').addEventListener('click', openAdvanced);
    $('s-history').addEventListener('click', function () { openSheet('history'); });
    $('b-arm').addEventListener('click', function () {
      if (st && st.paused) setArmed(true); else askConfirm();
    });
    $('c-yes').addEventListener('click', function () { closeSheet(); setArmed(false); });
    $('c-no').addEventListener('click', function () { closeSheet(); });
    $('d-copy').addEventListener('click', copyCard);
    $('d-export').addEventListener('click', exportEvidence);
    // setup, and the fix for limited protection
    $('su-go').addEventListener('click', function () { startSetup(false); });
    $('su-limited').addEventListener('click', function () { startSetup(true); });
    $('b-fix').addEventListener('click', function () { startSetup(false); });
    $('s-fix').addEventListener('click', function () { closeSheet(); startSetup(false); });
    document.querySelectorAll('[data-theme]').forEach(function (b) {
      if (!b.dataset.theme || b.tagName !== 'BUTTON') return;
      b.addEventListener('click', function () { store('paddock_widget_theme', b.dataset.theme); applyTheme(b.dataset.theme); renderSettings(); });
    });
    document.querySelectorAll('[data-corner]').forEach(function (b) {
      b.addEventListener('click', function () { saveSetting({ corner: b.dataset.corner }); if (hosted) hostSend('corner:' + b.dataset.corner); });
    });
    $('s-top').addEventListener('change', function (e) { saveSetting({ topmost: e.target.checked }); if (hosted) hostSend('topmost:' + (e.target.checked ? 1 : 0)); });
    $('s-login').addEventListener('change', function (e) { saveSetting({ at_login: e.target.checked }); });
    $('s-notify').addEventListener('change', function (e) { saveSetting({ quiet: !e.target.checked }); });
    // Animation off holds the picture still (the same as the system's reduce-motion setting)
    $('s-motion').addEventListener('change', function (e) {
      store('paddock_widget_still', e.target.checked ? '0' : '1');
      if (art && art.still) art.still(!e.target.checked);
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && sheet) { e.preventDefault(); if (sheet === 'welcome') store('paddock_welcomed', '1'); closeSheet(); }
      else if (e.key === 'Tab' && sheet) trapTab(e);
    });
    wireWindow();
  }
  // The title strip is the window's handle when Paddock owns the window.
  function wireWindow() {
    if (!hosted) return;
    body.classList.add('hosted');
    $('wb').hidden = false;
    $('top').addEventListener('mousedown', function (e) {
      if (e.button !== 0 || (e.target.closest && e.target.closest('button'))) return;
      e.preventDefault();
      hostSend('drag');
    });
    $('b-min').addEventListener('click', function () { hostSend('min'); });
    $('b-close').addEventListener('click', function () {
      if (store('paddock_tray_hint')) { hostSend('close'); return; }
      // the first time, say where it went
      store('paddock_tray_hint', '1');
      toast('Paddock keeps guarding. Find it in the tray.', 1700);
      setTimeout(function () { hostSend('close'); }, 1500);
    });
    document.addEventListener('contextmenu', function (e) { e.preventDefault(); });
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
  if (art && art.still && store('paddock_widget_still') === '1') art.still(true);
  applyTheme(store('paddock_widget_theme') || 'auto');
  wire();
  render();
  refresh();
  setInterval(refresh, 15000);
  // keep "2 min ago" honest between server polls
  setInterval(function () { if (st && st.last) { st.last.age_s += 5; renderLast(); } }, 5000);
  if (!hosted) setInterval(reportGeometry, 3000); // the native window remembers its own spot
})();
