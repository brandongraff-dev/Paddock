/* Paddock widget art: the landing page's hero in miniature.
   Muybridge's 1878 gallop (public domain), thresholded to 132x49 one-bit
   plates (same data as web/src/brand/horseFrames.ts, nine plates kept),
   drawn as drifting digits over a soft body, with the dithered pixel-aurora
   wake streaming from the tail (web/src/brand/PixelField.tsx, wake mode).
   Dependency-free; the only illustration in the widget. Moods are changes of
   this one picture: PaddockArt.create(canvas).set(mood) / .flare().
   (.run() is accepted and ignored: the horse is already in motion.) */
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
  var REST = 2, HOLD = 5; // plate 4 (mid stride) and plate 7 (head up) of the original eleven
  var N = B64.length;

  var PLATES = B64.map(function (s) {
    var bin = atob(s), out = new Uint8Array(CELLS);
    for (var i = 0; i < CELLS; i++) out[i] = (bin.charCodeAt(i >> 3) >> (7 - (i & 7))) & 1;
    return out;
  });
  // where the tail leaves the body, averaged over the plates (columns, rows)
  var TAIL = (function () {
    var cx = 0, cy = 0;
    PLATES.forEach(function (p) {
      var min = COLS;
      for (var r = 6; r < 30; r++) for (var c = 0; c < COLS; c++) if (p[r * COLS + c]) { if (c < min) min = c; break; }
      var sy = 0, n = 0;
      for (r = 4; r < 34; r++) for (c = min; c < min + 6; c++) if (p[r * COLS + c]) { sy += r; n++; }
      cx += min; cy += n ? sy / n : 14;
    });
    return { c: cx / N, r: cy / N };
  })();

  var BAYER = [0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54, 22,
    3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29, 53, 21];
  function hash(x, y) {
    var h = (x * 374761393 + y * 668265263) | 0;
    h = Math.imul(h ^ (h >>> 13), 1274126177);
    return (((h ^ (h >>> 16)) >>> 0) % 100000) / 100000;
  }
  var NZ = new Float32Array(65536);
  for (var yy = 0; yy < 256; yy++) for (var xx = 0; xx < 256; xx++) NZ[yy * 256 + xx] = hash(xx, yy);
  function vnoise(x, y) {
    var xi = Math.floor(x), yi = Math.floor(y), xf = x - xi, yf = y - yi;
    var u = xf * xf * (3 - 2 * xf), v = yf * yf * (3 - 2 * yf);
    var x0 = xi & 255, x1 = (xi + 1) & 255, y0 = (yi & 255) * 256, y1 = ((yi + 1) & 255) * 256;
    var a = NZ[y0 + x0], b = NZ[y0 + x1], c = NZ[y1 + x0], d = NZ[y1 + x1];
    return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
  }

  // Daguerreotype ramp: patina blue -> cream -> ember -> sepia. The light
  // ramp is the same hues, deepened so they read on a pale background.
  var RAMPS = {
    dark: [[0, 18, 16, 14], [.18, 48, 82, 108], [.34, 95, 135, 160], [.46, 182, 211, 227], [.54, 236, 222, 196], [.64, 233, 160, 110], [.78, 213, 73, 60], [.92, 92, 28, 22], [1, 18, 16, 14]],
    light: [[0, 90, 130, 160], [.18, 70, 118, 152], [.34, 58, 112, 150], [.46, 96, 128, 148], [.54, 168, 138, 104], [.64, 208, 132, 84], [.78, 196, 66, 40], [.92, 140, 40, 28], [1, 120, 40, 30]]
  };
  var LUTS = {};
  function lut(mode) {
    if (LUTS[mode]) return LUTS[mode];
    var R = RAMPS[mode], t = new Uint8Array(1024 * 3), k = 1;
    for (var i = 0; i < 1024; i++) {
      var p = i / 1023;
      while (k < R.length - 1 && p > R[k][0]) k++;
      var a = R[k - 1], b = R[k], f = b[0] === a[0] ? 0 : Math.min(1, Math.max(0, (p - a[0]) / (b[0] - a[0])));
      for (var j = 0; j < 3; j++) t[i * 3 + j] = a[j + 1] + (b[j + 1] - a[j + 1]) * f;
    }
    return (LUTS[mode] = t);
  }

  // per-column digit speeds, as on the landing page
  var COL_SPEED = [], COL_PHASE = [], COL_GAIN = [];
  for (var c0 = 0; c0 < COLS; c0++) {
    COL_SPEED.push(2 + hash(c0 + 11, 3) * 7);
    COL_PHASE.push(Math.floor(hash(c0 + 97, 5) * 10));
    COL_GAIN.push(0.55 + hash(c0 + 5, 9) * 0.45);
  }

  // What each mood does to the one picture.
  var MOODS = {
    calm: { heat: 0, sat: 1, gain: .8, drift: 1, cycle: 1, hold: -1, body: 1 },
    alert: { heat: 1, sat: 1, gain: 1, drift: .5, cycle: 0, hold: HOLD, body: 1 },
    degraded: { heat: 0, sat: 0, gain: .85, drift: .5, cycle: 1, hold: -1, body: 1 },
    off: { heat: 0, sat: 0, gain: .34, drift: 0, cycle: 0, hold: REST, body: .5 }
  };
  var FPS = 3.2; // plates per second: a walk through the gallop, not the gallop

  function create(canvas) {
    var ctx = canvas.getContext('2d');
    if (!ctx) return null;
    var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)');
    var dprMax = 2;
    var w = 0, h = 0, dpr = 1, cw = 1, ch = 1, ox = 0, oy = 0;
    var mode = 'dark', ink = '236,230,218';
    var cur = { heat: 0, sat: 1, gain: 1, drift: 1 };
    var tgt = MOODS.calm;
    var wts = new Float32Array(N); wts[REST] = 1;
    var plate = 0, platePhase = 0, tick = 0, flareT = -1;
    var raf = 0, last = 0, running = false, visible = true;
    var atlas = null, gw = 1, gh = 1, bodies = null;
    var wake = null; // offscreen layer the aurora is painted on
    var small = null, smallCtx = null, img = null, THR = null;
    var acc = new Float32Array(CELLS);
    var CELL = 4, GAP = 1;
    var LEVELS = 10;

    function isStatic() { return !!(reduce && reduce.matches); }

    function readTheme() {
      var cs = getComputedStyle(document.documentElement);
      var m = cs.getPropertyValue('--art-mode').trim(), i = cs.getPropertyValue('--art-ink').trim();
      mode = m === 'light' ? 'light' : 'dark';
      if (i) ink = i;
      atlas = null; bodies = null;
    }

    function layout() {
      var r = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, dprMax);
      w = Math.max(1, r.width); h = Math.max(1, r.height);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      var top = 40; // the canvas reaches up under the title strip (widget.css)
      cw = Math.min(w * 0.6 / COLS, (h - top) * 0.6 / (ROWS * 1.61));
      ch = cw * 1.61;
      ox = w - cw * COLS - w * 0.04;
      oy = top + (h - top - ch * ROWS) * 0.72;
      wake = document.createElement('canvas');
      wake.width = canvas.width; wake.height = canvas.height;
      var cols = Math.ceil(w / CELL), rows = Math.ceil(h / CELL);
      small = document.createElement('canvas'); small.width = cols; small.height = rows;
      smallCtx = small.getContext('2d');
      img = smallCtx.createImageData(cols, rows);
      THR = new Float32Array(cols * rows);
      for (var j = 0; j < rows; j++) for (var i = 0; i < cols; i++) THR[j * cols + i] = (BAYER[(j & 7) * 8 + (i & 7)] / 64) * 0.55 + hash(i, j) * 0.45;
      atlas = null;
    }

    function buildAtlas() {
      gw = Math.max(1, Math.ceil(cw * dpr)); gh = Math.max(1, Math.ceil(ch * dpr));
      atlas = document.createElement('canvas');
      atlas.width = gw * 10; atlas.height = gh * LEVELS;
      var g = atlas.getContext('2d');
      g.font = '500 ' + (gh * 0.86) + 'px ui-monospace,"SF Mono","Cascadia Mono",Consolas,monospace';
      g.textAlign = 'center'; g.textBaseline = 'middle';
      for (var l = 0; l < LEVELS; l++) {
        g.fillStyle = 'rgba(' + ink + ',' + ((l + 1) / LEVELS).toFixed(2) + ')';
        for (var d = 0; d < 10; d++) g.fillText(String(d), d * gw + gw / 2, l * gh + gh / 2);
      }
    }
    function buildBodies() {
      bodies = PLATES.map(function (p) {
        var c = document.createElement('canvas'); c.width = COLS; c.height = ROWS;
        var g = c.getContext('2d'), id = g.createImageData(COLS, ROWS), rgb = ink.split(',');
        for (var i = 0; i < CELLS; i++) if (p[i]) {
          var r = (i / COLS) | 0, o = i * 4;
          id.data[o] = +rgb[0]; id.data[o + 1] = +rgb[1]; id.data[o + 2] = +rgb[2];
          id.data[o + 3] = 255 * (0.95 - 0.45 * (r / ROWS)); // lit from above: bright back, shadowed legs
        }
        g.putImageData(id, 0, 0);
        return c;
      });
    }

    // ---- the aurora wake, streaming left from the tail ----
    function paintWake(time, flare) {
      var cols = small.width, rows = small.height, px = img.data, L = lut(mode);
      px.fill(0);
      var wx = (ox + TAIL.c * cw) / w, wy = (oy + TAIL.r * ch) / h;
      var heat = Math.max(cur.heat, flare), sat = cur.sat, gain = cur.gain * (1 + 0.9 * flare);
      var span = 0.56 + 0.44 * heat;
      for (var j = 0; j < rows; j++) {
        var ry = j / rows, rowsp = 0.6 + hash(j, 5) * 1.3;
        for (var i = 0; i < cols; i++) {
          var rx = i / cols, dx = wx - rx;
          if (dx < -0.05) continue;
          var dxc = Math.max(0, dx);
          var sway = (vnoise(dxc * 3.2 - time * 0.0004, 7.3) - 0.5) * 0.09;
          var center = wy - dxc * 0.3 + sway;
          var hw = (0.05 + 0.3 * Math.pow(dxc, 0.66)) * (1 + 0.3 * flare);
          var off = (ry - center) / hw;
          if (Math.abs(off) >= 1.5) continue;
          var core = Math.exp(-off * off * 1.5);
          var head = Math.min(1, (dx + 0.05) / 0.07);
          var streak = vnoise(i * 0.035 + time * 0.0008 * rowsp, j * 0.33);
          var env = core * Math.exp(-dxc * 0.85) * head * (0.45 + 1.1 * streak);
          var lit = env * 1.7 * gain - THR[j * cols + i] * 0.55;
          if (lit <= 0.02) continue;
          var tt = Math.min(0.82, Math.max(0.12, 0.8 - dxc * 0.95 + off * 0.05));
          tt = 0.1 + (tt - 0.1) * span;
          var li = ((tt * 1023) | 0) * 3, r = L[li], g = L[li + 1], b = L[li + 2];
          if (sat < 1) { var y = 0.3 * r + 0.59 * g + 0.11 * b; r = y + (r - y) * sat; g = y + (g - y) * sat; b = y + (b - y) * sat; }
          var o = (j * cols + i) * 4;
          px[o] = r; px[o + 1] = g; px[o + 2] = b; px[o + 3] = Math.min(1, lit * 1.5) * 255;
        }
      }
      smallCtx.putImageData(img, 0, 0);
      var g2 = wake.getContext('2d');
      g2.setTransform(dpr, 0, 0, dpr, 0, 0);
      g2.clearRect(0, 0, w, h);
      g2.imageSmoothingEnabled = false;
      g2.drawImage(small, 0, 0, cols * CELL, rows * CELL);
      g2.globalCompositeOperation = 'destination-out'; // carve the dot gaps
      for (i = 1; i <= cols; i++) g2.fillRect(i * CELL - GAP, 0, GAP, rows * CELL);
      for (j = 1; j <= rows; j++) g2.fillRect(0, j * CELL - GAP, cols * CELL, GAP);
      g2.globalCompositeOperation = 'source-over';
    }

    // ---- the digit horse ----
    function drawHorse(t) {
      if (!atlas) buildAtlas();
      if (!bodies) buildBodies();
      var k, any = [];
      for (k = 0; k < N; k++) if (wts[k] > 0.012) any.push(k);
      // soft body
      ctx.imageSmoothingEnabled = true;
      var bodyA = (mode === 'light' ? 0.42 : 0.34) * cur.gain * tgt.body;
      for (k = 0; k < any.length; k++) {
        ctx.globalAlpha = wts[any[k]] * bodyA;
        ctx.drawImage(bodies[any[k]], ox, oy, cw * COLS, ch * ROWS);
      }
      ctx.globalAlpha = 1;
      // blended occupancy
      acc.fill(0);
      for (k = 0; k < any.length; k++) {
        var p = PLATES[any[k]], wv = wts[any[k]];
        for (var i = 0; i < CELLS; i++) if (p[i]) acc[i] += wv;
      }
      var sat = cur.sat, gainK = cur.gain;
      var ROWLEN = ROWS + 12;
      for (var c = 0; c < COLS; c++) {
        var scroll = Math.floor(t * COL_SPEED[c]), x = ox + c * cw, cg = COL_GAIN[c];
        var headPos = (scroll + COL_PHASE[c] * 3) % ROWLEN;
        for (var r = 0; r < ROWS; r++) {
          var ci = r * COLS + c, a0 = acc[ci];
          if (a0 < 0.04) continue;
          var edge = acc[ci - 1] < 0.5 || acc[ci + 1] < 0.5 || acc[ci - COLS] < 0.5 || acc[ci + COLS] < 0.5;
          var dist = (headPos - r + ROWLEN * 2) % ROWLEN;
          var trail = dist < 10 ? 1 - dist / 12 : 0.28;
          var a = Math.min(1, (edge ? 0.55 : 1) * (0.5 + 0.5 * cg) * (0.5 + 0.6 * trail)) * Math.min(1, a0) * gainK * (mode === 'light' ? 1.3 : 1);
          var lv = Math.min(LEVELS - 1, Math.round(a * LEVELS) - 1);
          if (lv < 0) continue;
          ctx.drawImage(atlas, ((r + scroll + COL_PHASE[c]) % 10) * gw, lv * gh, gw, gh, x, oy + r * ch, cw, ch);
        }
      }
    }

    function draw(now) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var fl = 0;
      if (flareT >= 0) {
        var e = (now - flareT) / 1000;
        if (e > 1.4) flareT = -1;
        else fl = e < 0.2 ? e / 0.2 : Math.pow(Math.max(0, 1 - (e - 0.2) / 1.2), 2);
        fl *= 0.9;
      }
      paintWake(now, fl);
      ctx.drawImage(wake, 0, 0, w, h);
      drawHorse(tick);
    }

    // ---- animation ----
    function settled() {
      return cur.heat === tgt.heat && cur.sat === tgt.sat && cur.gain === tgt.gain && flareT < 0;
    }
    function targetWeights() {
      var t = new Float32Array(N);
      if (tgt.hold >= 0) t[tgt.hold] = 1;
      else t[plate] = 1;
      return t;
    }
    function step(dt, snap) {
      var kk = snap ? 1 : 1 - Math.exp(-dt / 0.35);
      ['heat', 'sat', 'gain'].forEach(function (key) {
        cur[key] += (tgt[key === 'heat' ? 'heat' : key] - cur[key]) * kk;
        if (Math.abs(cur[key] - tgt[key]) < 0.004) cur[key] = tgt[key];
      });
      cur.drift += (tgt.drift - cur.drift) * kk;
      tick += dt * cur.drift * 0.5;
      if (tgt.cycle) { platePhase += dt * FPS; plate = Math.floor(platePhase) % N; }
      var tw = targetWeights(), kw = snap ? 1 : 1 - Math.exp(-dt / 0.1), sum = 0, k;
      for (k = 0; k < N; k++) { wts[k] += (tw[k] - wts[k]) * kw; if (wts[k] < 0.004 && !tw[k]) wts[k] = 0; sum += wts[k]; }
      for (k = 0; k < N; k++) wts[k] /= sum || 1;
    }
    function animating() {
      if (isStatic()) return false;
      if (tgt.cycle || tgt.drift || flareT >= 0 || !settled()) return true;
      for (var k = 0; k < N; k++) if (Math.abs(wts[k] - (k === tgt.hold ? 1 : 0)) > 0.004) return true;
      return cur.drift !== tgt.drift;
    }
    function frame(now) {
      raf = 0;
      if (!running || !visible || document.hidden) return;
      var dt = last ? Math.min(0.1, (now - last) / 1000) : 0;
      if (now - last < 33) { raf = requestAnimationFrame(frame); return; }
      last = now;
      step(dt, false);
      draw(now);
      if (animating()) raf = requestAnimationFrame(frame); else running = false;
    }
    function kick() {
      if (isStatic()) { step(1, true); draw(performance.now()); return; }
      if (!running) { running = true; last = 0; }
      if (!raf && visible && !document.hidden) raf = requestAnimationFrame(frame);
    }
    function redraw() { layoutIfNeeded(); step(0, isStatic()); draw(performance.now()); kick(); }
    var sized = false;
    function layoutIfNeeded() { if (!sized) { layout(); sized = true; } }

    readTheme(); layout(); sized = true;
    step(1, true); draw(0);
    var ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(function () { layout(); draw(performance.now()); }) : null;
    if (ro) ro.observe(canvas);
    var io = typeof IntersectionObserver !== 'undefined' ? new IntersectionObserver(function (e) { visible = e[0].isIntersecting; if (visible) kick(); }) : null;
    if (io) io.observe(canvas);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) kick(); });
    if (reduce && reduce.addEventListener) reduce.addEventListener('change', redraw);
    var dark = window.matchMedia && matchMedia('(prefers-color-scheme: light)');
    if (dark && dark.addEventListener) dark.addEventListener('change', function () { readTheme(); redraw(); });
    kick();

    return {
      set: function (mood) { tgt = MOODS[mood] || MOODS.calm; if (isStatic()) { step(1, true); draw(performance.now()); } else kick(); },
      flare: function () { if (isStatic()) return; flareT = performance.now(); if (tgt.heat > cur.heat) cur.heat = tgt.heat; kick(); },
      run: function () { /* the page says a test is in flight; this picture needs no change for it */ },
      theme: function () { readTheme(); draw(performance.now()); kick(); },
      // test hook: the flare envelope at an explicit age, so screenshots are deterministic
      _flareAt: function (ms) { flareT = performance.now() - ms; kick(); }
    };
  }
  window.PaddockArt = { create: create };
})();
