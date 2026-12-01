/* Paddock widget art: the brand mark, alive.
   One horse (Muybridge's 1878 gallop, public domain; the same 132x49 one-bit
   plates as web/src/brand/horseFrames.ts) standing still inside a thin guard
   ring, like the logo. Stillness means quiet: the only motion at rest is a
   slow sweep travelling round the ring past one post per decoy. The horse
   runs only when something happens (a test in flight, a catch), and the ring
   answers with a ripple. Moods are changes of this one picture:
   PaddockArt.create(canvas).set(mood, {decoys}) / .run(on) / .flare().
   Dependency-free canvas; pauses when hidden; a single still frame under
   prefers-reduced-motion. */
(function () {
  'use strict';
  var COLS = 132, ROWS = 49, CELLS = COLS * ROWS;
  var B64 = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADwAAAAAAAAAAAAAAAAAAAAP/AAAAAAAAAAAAAAAAAAAAf/4AAAAAAAAAAAAAAAAAAB///AAAAAAAAAAAAAAAAAAH///4AAAAAAAAAAAAAAAAAP///+AAAAAAAAAAAAAAAAAP////gAAAAAAAAAAAAAAAAP////gAAAAAAAAAAAAAAAAP/4D/AAAAAAAAAAAAAAAAA//gAAAAAAAAAAA/8AAAAP///AAAAAAAAAAD///////////AAAAAAAAAD///////////+AAAAAAAAB////////////+AAAAAAAAH/n//////////8AAAAABAH//P//////////8AAAAAB4H/4P//////////4AAAAAB///gP//////////wAAAAAA//+AH//////////AAAAAAA//gAD/////////+AAAAAAAP8AAD/////////8AAAAAAAAAAAB/////////4AAAAAAAAAAAD/////////4AAAAAAAAAAf///g//////4AAAAAAAAAAf///AH/////wAAAAAAAAAAf//4AAf////wAAAAAAAAAAc/AAAAAP///AAAAAAAAAAAYOAAAAAAB/4AAAAAAAAAAAYGAAAAAAB/AAAAAAAAAAAAYBwAAAAAB+AAAAAAAAAAAAYA4AAAAAB4AAAAAAAAAAAA4AeAAAAADwAAAAAAAAAAAA4AHAADgADgAAAAAAAAAAAPgADAAH8AHAAAAAAAAAAAAPgADAAAfgPAAAAAAAAAAAAAAADgAAB/+AAAAAAAAAAAAAAABAAAAB+AAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAA/gAAAAAAAAAAAAAAAAAAAAfwAAAAAAAAAAAAAAAAAAAAD/AAAAAAAAAAAAAAAAAAAAD/gAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB/wAAAAAAAAAAAAAAAAAAAH/+AAAAAAAAAAAAAAAAAAAf//gAAAAAAAAAAAAAAAAAA///wAAAAAAAAAAAAAAAAAB///8AAAAAAAAAAAAAAAAAD////AAAAAAAAAAAAAAAAAD////wAAAAAAAAAAAAAAAAD////8AAAAAAAAAAAAAAAAP/+D/8AAAAAAAAD/wAAAB///4AH4AAAAAAAAf/////////wAAAAAAAAAAD//////////gAAAAAAAAAAP//////////gAAAAAAAAD////////////AAAAAAAA/////////////+AAAAAAAD//8f/////////8AAAAAAAf//8f/////////8AAAAAAA//j4f/////////8AAAAAAB/4AAP/////////8AAAAAAD/gAAP/////////8AAAAAB/8AAAH/////////4AAAAAB/wAAAB/////////wAAAAAA/AAAAA//////////wAAAAAcAAAAAH//////////wAAAAAAAAAAB//////////wAAAAAAAAAAAf/h/////4A4AAAAAAAAAAAH/gAf//+AA4AAAAAAAAAAAD/wAAAD/gA4AAAAAAAAAAAB/wAAAAPwA4AAAAAAAAAAAB/8AAAAA4AAAAAAAAAAAAAB/wAAAAB4AAAAAAAAAAAAAA+AAAAADgAAAAAAAAAAAAAA+AAAAAAAAAAAAAAAAAAAAAfAAAAAAAAAAAAAAAAAAAAAPwAAAAAAAAAAAAAAAAAAAAD4AAAAAAAAAAAAAAAAAAAAA+AAAAAAAAAAAAAAAAAAAAAPgAAAAAAAAAAAAAAAAAAAAH4AAAAAAAAAAAAAAAAAAAAB8AAAAAAAAAAAAAAAAAAAAA/gAAAAAAAAAAAAAAAAAAAAD4AAAAAAAAAAAAAAAAAAAAD4AAAAAAAAAAAAAAAAAAAAB4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAAAAAAAAAAAAAAf+AAAAAAAAAAAAAAAAAAAA//gAAAAAAAAAAAAAAAAAAH//4AAAAAAAAAAAAAAAAAAP//+AAAAAAAAAAAAAAAAAAf///AAAAAAAAAAAAAAAAAA////gAAAAAAAAAAAAAAAAA////4AAAAAAAAAAAAAAAAA////+AAAAAAAAAAAAAAAAf//A//AAAAAAAAD//hwP////8AB+AAAAAAAAf/////////4AAAAAAAAAAD//////////wAAAAAAAP/////////////gAAAAAAB//////////////AAAAAAAH//4P/////////+AAAAAAAf//wP/////////+AAAAAAB/+GAf/////////+AAAAAAB/4AAf/////////+AAAAAAB/gAAP/////////+AAAAAAD/AAAP/////////8AAAAAAH8AAAH/////////8AAAAAAHgAAAD///////////wAAAAEAAAAB///////////4AAAAAAAAAB///////////4AAAAAAAAAAf//////////+AAAAAAAAAAP8PwAAH+AB//gAAAAAAAAAPwH4AAAAAAcBgAAAAAAAAAfwB4AAAAAAYAAAAAAAAAAAfgB8AAAAABwAAAAAAAAAAA/AA/AAAAADwAAAAAAAAAAB+AAfwAAAB/gAAAAAAAAAAD8AAB+AAAB8AAAAAAAAAAAD4AAAP4AAAAAAAAAAAAAAAD4AAAB+AAAAAAAAAAAAAAAB4AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAeAAAAAAAAAAAAAAAAAAAAAOAAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAAD/gAAAAAAAAAAAAAAAAAAAD/gAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB/gAAAAAAAAAAAAAAAAAAAH/8AAAAAAAAAAAAAAAAAAB//+AAAAAAAAAAAAAAAAAAD///gAAAAAAAAAAAAAAAAAH///wAAAAAAAAAAAAAAAAAH///4AAAAAAAAAAAAAAAAAH///8AAAAAAAAAAAAAAAAAH////AAAAAAAAAAAAAAAAAf////gAAAAAAAA+AAAAAB///AP/wAAAAAAAf//z//////+AA/wAAAAAAH//////////8AAPgAAA//////////////4AAAAAAH//////////////wAAAAAAf//+f//////////gAAAAAH//8A///////////AAAAAAH/wAB//////////+AAAAAAf8AAD//////////+AAAAAA/wAAD///////////AAAAAB/AAAD///////////AAAAAB+AAAD///////////AAAAAB4AAAB////////////+AAADgAAAB/////////////AAAAAAAAB///j/////////AAAAAAAAB///gD////////AAAAAAAAD/h/gAA//4AD//AAAAAAAAP8A/gAAAAAAAP+AAAAAAAA/wA/gAAAAAAAB/AAAAAAAH/AAfgAAAAAAAAfgAAAAAAP8AAfgAAAAAAAAPwAAAAAAPwAAPgAAAAAAAAH8AAAAAAfgAAPgAAAAAAAAeHgAAAAAcAAAPgAAAAAAAAcB+AAAAA4AAAHgAAAAAAAAAAf+AAAB4AAADwAAAAAAAAAAAcAAABwAAAB4AAAAAAAAAAAAAAADgAAAA8AAAAAAAAAAAAAAAHgAAAAeAAAAAAAAAAAAAAAHgAAAAHAAAAAAAAAAAAAAAH8AAAAH4AAAAAAAAAAAAAAA+AAAAB/gAAAAAAAAAAAAAA/AAAAB/wAAAAAAAAAAAAAAAAAAAAbgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB+AAAAAAAAAAAAAAAAAAAB//AAAAAAAAAAAAAAAAAAAH//wAAAAAAAAAAAAAAAAAAP//4AAAAAAAAAAAAAAAAAD///+AAAAAAAAAAAAAAAAAH////AAAAAAAAAAAAAAAAAH////wAAAAAAAAAAAAAAAAH////4AAAAAAAAAAAAAAAAH/+f/4AAAAAAAAAAAAAAAH//4B/+AAAAAAP///gH//////wAH+AAAAAH////////////gAB8AAAAH////////////+AAAAAAA///P//////////8AAAAAA///wP//////////4AAAAAH//8Af//////////wAAAAAP/+AA///////////wAAAAH//AAA///////////wAAAAH+AAAB///////////wAAAABgAAAB///////////gAAAAAAAAAB///////////wAAAAAAAAAB////////////AAAAAAAAAH//wD////////8AAAAAAAAP//AAH////////8AAAAAAB//+AAAH///5/wf/AAAAAAP//8AAAAAAAAPwAPgAAAAB/w/wAAAAAAAAH4AAAAAAAD8D+AAAAAAAAAD4AAAAAAAPwP8AAAAAAAAAA8AAAAAAAfAf4AAAAAAAAAAeAAAAAAA8A/AAAAAAAAAAAPAAAAAAHgA8AAAAAAAAAAAHgAAAAB+AA4AAAAAAAAAAADwAAAB/4AA4AAAAAAAAAAAA4AAAD/gAA4AAAAAAAAAAAAeAAAAAAAA4AAAAAAAAAAAAHAAAAAAAA4AAAAAAAAAAAADgAAAAAAA4AAAAAAAAAAAABwAAAAAAA8AAAAAAAAAAAAB8AAAAAAA/gAAAAAAAAAAAAHgAAAAAA/wAAAAAAAAAAAAHwAAAAH//wAAAAAAAAAAAAH4AAAAD//wAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAAB8AAAAAAAAAAAAAAAAAAAH//AAAAAAAAAAAAAAAAAAAP//wAAAAAAAAAAAAAAAAAD///4AAAAAAAAAAAAAAAAAH///8AAAAAAAAAAAAAAAAAP///+AAAAAAAAAAAAAAAAAP////gAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAD///+D/4AAAAAD///+AA//////wAf8AAAAA/////////////gAB8AAAAP8P///////////AAAAAAAB/4f//////////+AAAAB////g///////////8AAAAP///8B///////////4AAAAH///gB///////////wAAAAH//gAB///////////gAAAAAAAAAD///////////wAAAAAAAAAD///////////wAAAAAAAAAD///////////wAAAAAAAAAH///////////4AAAAAAAAAf/+AH///////+AAAAAAAAf//wAAP///////gAAAAAAD//8AAAA///////4AAAAAAf//wAAAAAAA8fwD/AAAAAA/h/AAAAAAAAAPwAfwAAAAPwH8AAAAAAAAAHgAB+AAAA+APwAAAAAAAAAHgAAOAAAAAAfAAAAAAAAAAHgAAAAAAAAA8AAAAAAAAAAHgAAAAAAAABwAAAAAAAAAAHgAAAAAAAADgAAAAAAAAAAHgAAAAAAAAPAAAAAAAAAAADwAAAAAAAAcAAAAAAAAAAADwAAAAAAAB4AAAAAAAAAAABwAAAAAAADwAAAAAAAAAAABwAAAAAAA/AAAAAAAAAAAAAwAAAAAAA4AAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAAf4AAAAAAAAAAAAAAAAAAAAP8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAH/8AAAAAAAAAAAAAAAAAAAf//AAAAAAAAAAAAAAAAAAA///gAAAAAAAAAAAAAAAAAD///wAAAAAAAAAAAAAAAAAH///8AAAAAAAAAAAAAAAAAH///+AAAAAAAAAAAAAAAAAH////gAAAAAAAAAAAAAAAAH////4AAAAAAAAAAAAAAB///+H/8AAAAAH///4AAf/////4A/+AAAAD/////////////wAB8AAAAf/////////////gAAAHDAD/w////////////AAAAH///+B///////////+AAAAA///4D///////////8AAAAAP//gD///////////4AAAAAH/4AD///////////gAAAAAAAAAD///////////AAAAAAAAAAD//////////+AAAAAAAAAAD//////////+AAAAAAAAAAD///////////AAAAAAAAB////gH///////AAAAAAAAD///+AA///////AAAAAAAAH///4AAH//////wAAAAAAAP//gAAAAP/////8AAAAAAAf/wAAAAAAAH/AP+AAAAAAB/8AAAAAAAAD8AB/AAAAAAD/wAAAAAAAAH4AAfgAAAAH/8AAAAAAAAAPgAAHwAAAA//gAAAAAAAAAPAAAB8AAAD/8AAAAAAAAAA+AAAAeAAAAHgAAAAAAAAAB8AAAAPAAAAAAAAAAAAAAAB4AAAABwAAAAAAAAAAAAAABgAAAAA8AAAAAAAAAAAAAAAAAAAAAPAAAAAAAAAAAAAAAAAAAAADwAAAAAAAAAAAAAAAAAAAAD/wAAAAAAAAAAAAAAAAAAAAHwAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAfAAAAAAAAAAAAAAAAAAAAB/wAAAAAAAAAAAAAAAAAAAf/8AAAAAAAAAAAAAAAAAAB///AAAAAAAAAAAAAAAAAAH///gAAAAAAAAAAAAAAAAAH///4AAAAAAAAAAAAAAAAAP////AAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAAH//8//wAAAAAAAf/8AD//////wP/wAAAAAA/////n//////gAHAAAAAA/////////////AAAAAHgAP////////////+AAAAAH/P//P//////////+AAAAAB///8P//////////8AAAAAA///wf//////////4AAAAAA//+Af//////////gAAAAAAf/wAP//////////AAAAAAAH4AAP/////////+AAAAAAAAAAAH/////////8AAAAAAAAAAAD/////////8AAAAAAAAAD///////////8AAAAAAAAAH////h//////4AAAAAAAAAH///8AP/////wAAAAAAAAAP///gAB/////gAAAAAAAAAcHgAAAAAB//+AAAAAAAAAA4DgAAAAAAH/8AAAAAAAAABwBwAAAAAAP/8AAAAAAAAADwA4AAAAAAf74AAAAAAAAD/gA4AAAAAAfj4AAAAAAAAH/AA8AAAAAA/D4AAAAAAAADAAB4AAAAAB8B4AAAAAAAAAAADwAAAAAB4B4AAAAAAAAAAABgAAAAADwB4AAAAAAAAAAAAAAAAAABgB4AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAAYAAAAAAAAAAAAAAAAAAAAAeAAAAAAAAAAAAAAAAAAAAAf4AAAAAAAAAAAAAAAAAAAAP4AAAAAAAAAAAAAAAAAAAAP4AAAAAAAAAAAAAAAAAAAAH4AAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB/AAAAAAAAAAAAAAAAAAAAP/4AAAAAAAAAAAAAAAAAAB//+AAAAAAAAAAAAAAAAAAH///AAAAAAAAAAAAAAAAAAH///wAAAAAAAAAAAAAAAAAP///8AAAAAAAAAAAAAAAAAP////AAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAAf//wP/wAAAAAAAB//4D//////gACAAAAAAAAP//////////gAAAAAAAAAP///////////AAAAAA/f/////////////+AAAAAB///////////////+AAAAAB////7//////////8AAAAAB////D//////////8AAAAAB///4D//////////4AAAAAAf//gD//////////gAAAAAAP/wAD//////////AAAAAAAH8AAB/////////+AAAAAAAAAAAAf////////8AAAAAAAAAAAAP////////8AAAAAAAAAAAH/////////8AAAAAAAAAAB///4B/////4AAAAAAAAAAB///gAD////wAAAAAAAAAAA//+AAAB///AAAAAAAAAAAAP/4AAAAD/wAAAAAAAAAAAAD/wAAAAH/gAAAAAAAAAAAAB/4AAAAf/gAAAAAAAAAAAAA//gAAA//gAAAAAAAAAAAAAcH+AAP//gAAAAAAAAAAAAAeAfAAH//gAAAAAAAAAAAAAeAHgAH//gAAAAAAAAAAAAA+ADwAOH/gAAAAAAAAAAAAAeADwA8AAAAAAAAAAAAAAAAEAAwD4AAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAAeAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAYAAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
  var REST = 6, HOLD = 3; // full stride (the pose of the logo) and head up, forelegs gathered
  var N = B64.length;
  var TAU = Math.PI * 2;

  var PLATES = B64.map(function (s) {
    var bin = atob(s), out = new Uint8Array(CELLS);
    for (var i = 0; i < CELLS; i++) out[i] = (bin.charCodeAt(i >> 3) >> (7 - (i & 7))) & 1;
    return out;
  });

  // What each mood does to the one picture.
  //   tone   which colour the ring takes (accent, ember or neutral)
  //   ring   ring brightness            sweep  revolutions per second (0 = none)
  //   dash   a broken ring (limited)    pulse  slow ripples (something took the bait)
  //   horse  horse brightness           plate  the pose at rest
  var MOODS = {
    calm: { tone: 'accent', ring: 1, sweep: 1 / 10, dash: 0, pulse: 0, horse: 1, plate: REST },
    alert: { tone: 'ember', ring: 1, sweep: 1 / 6, dash: 0, pulse: 1, horse: 1, plate: HOLD },
    degraded: { tone: 'neutral', ring: .75, sweep: 1 / 14, dash: 1, pulse: 0, horse: .8, plate: REST },
    off: { tone: 'neutral', ring: .32, sweep: 0, dash: 0, pulse: 0, horse: .34, plate: REST }
  };
  var BLEED = 40;        // the canvas overhangs the hero by this much, top and bottom (widget.css)
  var GALLOP_FPS = 13;   // plates per second while running
  var FLARE_MS = 1500;

  function parseRGB(s, fallback) {
    var m = /^#([0-9a-f]{6})$/i.exec((s || '').trim());
    if (m) { var n = parseInt(m[1], 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
    m = /(\d+)[ ,]+(\d+)[ ,]+(\d+)/.exec(s || '');
    return m ? [+m[1], +m[2], +m[3]] : fallback;
  }
  function rgba(c, a) { return 'rgba(' + (c[0] | 0) + ',' + (c[1] | 0) + ',' + (c[2] | 0) + ',' + Math.max(0, Math.min(1, a)).toFixed(3) + ')'; }
  function ease(t) { return t < 0 ? 0 : t > 1 ? 1 : 1 - Math.pow(1 - t, 3); }

  function create(canvas) {
    var ctx = canvas.getContext('2d');
    if (!ctx) return null;
    var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)');
    var w = 0, h = 0, dpr = 1;
    var cx = 0, cy = 0, R = 60, hw = 1, hh = 1;       // ring centre/radius, horse size (CSS px)
    var light = false;
    var COL = { accent: [159, 194, 216], ember: [230, 115, 80], neutral: [165, 159, 148], ink: [239, 233, 221], bg: [11, 10, 9] };
    var tgt = MOODS.calm;
    var cur = { r: 159, g: 194, b: 216, ring: 1, dash: 0, horse: 1, pulse: 0 };
    var sweepOn = 1;                 // 0..1, fades the sweep in and out
    var angle = -Math.PI / 2;        // sweep head
    var decoys = 6;
    var wts = new Float32Array(N); wts[REST] = 1;
    var running = false, runPhase = 0;      // gallop
    var flareT = -1, pulseT = 0;
    var raf = 0, last = 0, live = false, visible = true;
    var sprites = null;              // one smooth silhouette per plate

    function isStatic() { return !!(reduce && reduce.matches); }

    function readTheme() {
      var cs = getComputedStyle(document.documentElement);
      light = cs.getPropertyValue('--art-mode').trim() === 'light';
      COL.accent = parseRGB(cs.getPropertyValue('--accent'), COL.accent);
      COL.ember = parseRGB(cs.getPropertyValue('--ember'), COL.ember);
      COL.neutral = parseRGB(cs.getPropertyValue('--text-2'), COL.neutral);
      COL.ink = parseRGB(cs.getPropertyValue('--art-ink'), COL.ink);
      COL.bg = parseRGB(cs.getPropertyValue('--bg'), COL.bg);
      sprites = null;
    }

    function layout() {
      var r = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 3);
      w = Math.max(1, r.width); h = Math.max(1, r.height);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      R = Math.max(34, Math.min(w * 0.28, (h - 2 * BLEED) * 0.5 - 12)); // h includes the bleed
      cx = w / 2; cy = h / 2;
      hw = R * 1.52; hh = hw * ROWS / COLS;
      sprites = null;
    }

    // The plates are one-bit and 132 cells wide. Scaled up as they are they
    // would be blocky; blurred and re-thresholded they become a clean,
    // anti-aliased silhouette at any size, lit gently from above.
    function buildSprites() {
      var pw = Math.max(8, Math.round(hw * dpr)), ph = Math.max(4, Math.round(hh * dpr));
      var cell = pw / COLS;
      sprites = PLATES.map(function (p) {
        var src = document.createElement('canvas'); src.width = COLS; src.height = ROWS;
        var sg = src.getContext('2d'), id = sg.createImageData(COLS, ROWS);
        for (var i = 0; i < CELLS; i++) if (p[i]) { id.data[i * 4] = id.data[i * 4 + 1] = id.data[i * 4 + 2] = 255; id.data[i * 4 + 3] = 255; }
        sg.putImageData(id, 0, 0);
        var c = document.createElement('canvas'); c.width = pw; c.height = ph;
        var g = c.getContext('2d');
        g.imageSmoothingEnabled = true; g.imageSmoothingQuality = 'high';
        if ('filter' in g) g.filter = 'blur(' + (cell * 0.42).toFixed(2) + 'px)';
        g.drawImage(src, 0, 0, pw, ph);
        if ('filter' in g) g.filter = 'none';
        var im = g.getImageData(0, 0, pw, ph), d = im.data;
        var lo = 0.26, hi = 0.56; // below the midpoint, so the thin legs survive
        for (var y = 0; y < ph; y++) {
          var shade = 1 - 0.3 * (y / ph); // bright back, softer legs
          for (var x = 0; x < pw; x++) {
            var o = (y * pw + x) * 4, a = d[o + 3] / 255;
            a = a <= lo ? 0 : a >= hi ? 1 : (a - lo) / (hi - lo);
            a = a * a * (3 - 2 * a);
            d[o] = COL.ink[0]; d[o + 1] = COL.ink[1]; d[o + 2] = COL.ink[2];
            d[o + 3] = Math.round(a * shade * 255);
          }
        }
        g.putImageData(im, 0, 0);
        return c;
      });
    }

    function ringColour(a) { return rgba([cur.r, cur.g, cur.b], a); }

    function drawRing(now, fl) {
      var lw = 1.75;
      // a breath of light inside the ring
      var glow = ctx.createRadialGradient(cx, cy, R * 0.15, cx, cy, R * 1.5);
      var ga = (light ? 0.10 : 0.13) * cur.ring + 0.16 * fl;
      glow.addColorStop(0, ringColour(ga));
      glow.addColorStop(0.62, ringColour(ga * 0.42));
      glow.addColorStop(1, ringColour(0));
      ctx.fillStyle = glow;
      ctx.beginPath(); ctx.arc(cx, cy, R * 1.5, 0, TAU); ctx.fill();

      // the ring itself: a quiet track...
      ctx.lineWidth = lw; ctx.lineCap = 'round';
      if (cur.dash > 0.5) ctx.setLineDash([3, 7]);
      ctx.strokeStyle = ringColour((light ? 0.34 : 0.26) * cur.ring + 0.5 * fl);
      ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.stroke();
      ctx.setLineDash([]);

      // ...and the sweep: a comet of light going round, the guard doing its rounds
      if (sweepOn > 0.01 && ctx.createConicGradient) {
        var cg = ctx.createConicGradient(angle, cx, cy);
        var top = 0.95 * cur.ring * sweepOn;
        cg.addColorStop(0, ringColour(0));
        cg.addColorStop(0.55, ringColour(0));
        cg.addColorStop(0.9, ringColour(top * 0.45));
        cg.addColorStop(1, ringColour(top));
        ctx.strokeStyle = cg;
        if (cur.dash > 0.5) ctx.setLineDash([3, 7]);
        ctx.beginPath(); ctx.arc(cx, cy, R, angle + 0.02, angle + TAU - 0.02); ctx.stroke();
        ctx.setLineDash([]);
        // the head of the sweep
        var hx = cx + Math.cos(angle) * R, hy = cy + Math.sin(angle) * R;
        var hg = ctx.createRadialGradient(hx, hy, 0, hx, hy, 9);
        hg.addColorStop(0, ringColour(0.55 * sweepOn * cur.ring));
        hg.addColorStop(1, ringColour(0));
        ctx.fillStyle = hg; ctx.beginPath(); ctx.arc(hx, hy, 9, 0, TAU); ctx.fill();
        ctx.fillStyle = ringColour(sweepOn * cur.ring);
        ctx.beginPath(); ctx.arc(hx, hy, 2.1, 0, TAU); ctx.fill();
      }

      // one post per decoy; each lights as the sweep passes it
      var n = Math.max(0, Math.min(12, decoys));
      for (var i = 0; i < n; i++) {
        var a = -Math.PI / 2 + (i / n) * TAU;
        var d = ((angle - a) % TAU + TAU) % TAU;          // how far the sweep is past this post
        var hit = sweepOn * Math.exp(-d * 2.4);
        var pa = Math.min(1, (0.42 + 0.58 * hit) * cur.ring + fl);
        var px = cx + Math.cos(a) * R, py = cy + Math.sin(a) * R;
        ctx.fillStyle = rgba(COL.bg, 1);
        ctx.beginPath(); ctx.arc(px, py, 3.2, 0, TAU); ctx.fill();   // a gap in the ring
        ctx.fillStyle = ringColour(pa);
        ctx.beginPath(); ctx.arc(px, py, 1.6 + 0.6 * hit, 0, TAU); ctx.fill();
      }
    }

    function ripple(t, strength) {
      if (t <= 0 || t >= 1) return;
      var e = ease(t);
      ctx.lineWidth = 1.5 * (1 - t) + 0.4;
      ctx.strokeStyle = ringColour(strength * (1 - t) * (1 - t));
      ctx.beginPath(); ctx.arc(cx, cy, R * (1 + 0.42 * e), 0, TAU); ctx.stroke();
    }

    function drawHorse() {
      if (!sprites) buildSprites();
      var x = cx - hw / 2, y = cy - hh / 2 + R * 0.04;
      ctx.imageSmoothingEnabled = true;
      for (var k = 0; k < N; k++) {
        if (wts[k] < 0.01) continue;
        ctx.globalAlpha = Math.min(1, wts[k]) * cur.horse * (light ? 0.92 : 1);
        ctx.drawImage(sprites[k], x, y, hw, hh);
      }
      ctx.globalAlpha = 1;
    }

    function draw(now) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var fl = 0, ft = -1;
      if (flareT >= 0) {
        ft = (now - flareT) / FLARE_MS;
        if (ft >= 1) { flareT = -1; ft = -1; }
        else fl = ft < 0.12 ? ft / 0.12 : Math.pow(1 - (ft - 0.12) / 0.88, 2);
      }
      drawRing(now, fl * 0.8);
      if (ft >= 0) { ripple(ft * 1.25, 0.9); ripple(ft * 1.25 - 0.22, 0.6); }
      if (cur.pulse > 0.02 && !isStatic()) ripple(((now - pulseT) % 2800) / 1700, 0.5 * cur.pulse);
      drawHorse();
    }

    // ---- animation ----
    function step(dt, snap) {
      var k = snap ? 1 : 1 - Math.exp(-dt / 0.28);
      var flaring = flareT >= 0;
      // a catch is ember for as long as the flare lasts, whatever the mood
      var c = COL[flaring ? 'ember' : tgt.tone];
      cur.r += (c[0] - cur.r) * k; cur.g += (c[1] - cur.g) * k; cur.b += (c[2] - cur.b) * k;
      cur.ring += ((flaring ? 1 : tgt.ring) - cur.ring) * k;
      cur.horse += ((flaring || running ? 1 : tgt.horse) - cur.horse) * k;
      cur.pulse += (tgt.pulse - cur.pulse) * k;
      cur.dash = running || flaring ? 0 : tgt.dash;
      var speed = running ? 0.55 : tgt.sweep;
      sweepOn += ((speed > 0 ? 1 : 0) - sweepOn) * k;
      angle = (angle + dt * speed * TAU) % TAU;

      // the pose: galloping while a test is in flight or a catch flares, else the mood's plate
      var tw = new Float32Array(N), kw;
      if (running || flaring) {
        runPhase += dt * GALLOP_FPS;
        var f = Math.floor(runPhase), frac = runPhase - f;
        tw[f % N] = 1 - frac; tw[(f + 1) % N] = frac;
        kw = 1;
      } else {
        tw[tgt.plate] = 1;
        kw = snap ? 1 : 1 - Math.exp(-dt / 0.16);
      }
      var sum = 0, i;
      for (i = 0; i < N; i++) { wts[i] += (tw[i] - wts[i]) * kw; if (wts[i] < 0.004) wts[i] = 0; sum += wts[i]; }
      for (i = 0; i < N; i++) wts[i] /= sum || 1;
    }
    function settled() {
      var c = COL[tgt.tone];
      if (Math.abs(cur.r - c[0]) + Math.abs(cur.g - c[1]) + Math.abs(cur.b - c[2]) > 1.5) return false;
      if (Math.abs(cur.ring - tgt.ring) > 0.004 || Math.abs(cur.horse - tgt.horse) > 0.004) return false;
      if (Math.abs(wts[tgt.plate] - 1) > 0.004) return false;
      return sweepOn < 0.01;
    }
    function animating() {
      if (isStatic()) return false;
      return running || flareT >= 0 || tgt.sweep > 0 || tgt.pulse > 0 || !settled();
    }
    function frame(now) {
      raf = 0;
      if (!live || !visible || document.hidden) return;
      // rest is drawn at ~30 fps; a run or a flare at the display's rate
      var gap = running || flareT >= 0 ? 12 : 30;
      if (last && now - last < gap) { raf = requestAnimationFrame(frame); return; }
      var dt = last ? Math.min(0.1, (now - last) / 1000) : 0;
      last = now;
      step(dt, false);
      draw(now);
      if (animating()) raf = requestAnimationFrame(frame); else live = false;
    }
    function still() { step(1, true); angle = -Math.PI / 2 + 0.9; draw(performance.now()); }
    function kick() {
      if (isStatic()) { still(); return; }
      if (!live) { live = true; last = 0; }
      if (!raf && visible && !document.hidden) raf = requestAnimationFrame(frame);
    }

    readTheme(); layout();
    step(1, true); draw(0);
    var ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(function () { layout(); if (isStatic()) still(); else { draw(performance.now()); kick(); } }) : null;
    if (ro) ro.observe(canvas);
    var io = typeof IntersectionObserver !== 'undefined' ? new IntersectionObserver(function (e) { visible = e[0].isIntersecting; if (visible) kick(); }) : null;
    if (io) io.observe(canvas);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) kick(); });
    if (reduce && reduce.addEventListener) reduce.addEventListener('change', kick);
    var scheme = window.matchMedia && matchMedia('(prefers-color-scheme: light)');
    if (scheme && scheme.addEventListener) scheme.addEventListener('change', function () { readTheme(); kick(); });
    kick();

    return {
      // mood: calm | alert | degraded | off.  opt.decoys: how many posts the ring carries.
      set: function (mood, opt) {
        var m = MOODS[mood] || MOODS.calm;
        if (m.pulse && !tgt.pulse) pulseT = performance.now();
        tgt = m;
        if (opt && typeof opt.decoys === 'number') decoys = opt.decoys;
        kick();
      },
      // the horse runs while something is in flight (a test thief on the loose)
      run: function (on) { running = !!on && !isStatic(); kick(); },
      // a catch: the ring flashes ember and ripples, the horse takes a stride
      flare: function () { if (isStatic()) return; flareT = performance.now(); kick(); },
      theme: function () { readTheme(); kick(); },
      // test hooks, so screenshots are deterministic
      _flareAt: function (ms) { flareT = performance.now() - ms; kick(); },
      _freeze: function (a) { live = false; if (raf) cancelAnimationFrame(raf); raf = 0; step(1, true); if (typeof a === 'number') angle = a; draw(performance.now()); }
    };
  }
  window.PaddockArt = { create: create };
})();
