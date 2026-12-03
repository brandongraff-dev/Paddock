/* Paddock widget art: the paddock at night.
   Ribbons of aurora drift slowly over two hills; in front, a post-and-rail
   fence and the horse standing in its paddock, with a second horse further
   off. It is the only illustration in the widget, and moods are changes of
   this one picture: PaddockArt.create(canvas).set(mood) / .run(on) / .flare().
     calm      a warm amber-and-rose aurora: the everyday sky
     alert     the same sky gone hot red and brighter: something took the bait
     degraded  the sky in grey: Paddock is half-blind
     off       dim and still
   The horse is Muybridge's 1878 gallop (public domain), thresholded to
   132x49 one-bit plates (the data of web/src/brand/horseFrames.ts, nine
   plates kept), plus one standing plate drawn for Paddock.

   Motion is deliberately calm. The sky moves slowly and all of a piece, and
   the horse stands. It gallops, at a real gallop's pace and in clean frames,
   only while something is happening (a test thief on the loose, a catch),
   then gathers its legs and stands again. Dependency-free canvas; pauses
   when hidden; one still frame under prefers-reduced-motion or with
   Animation off. */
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
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB/AAAAAAAAAAAAAAAAAAAAP/4AAAAAAAAAAAAAAAAAAB//+AAAAAAAAAAAAAAAAAAH///AAAAAAAAAAAAAAAAAAH///wAAAAAAAAAAAAAAAAAP///8AAAAAAAAAAAAAAAAAP////AAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAAAP////wAAAAAAAAAAAAAAAf//wP/wAAAAAAAB//4D//////gACAAAAAAAAP//////////gAAAAAAAAAP///////////AAAAAA/f/////////////+AAAAAB///////////////+AAAAAB////7//////////8AAAAAB////D//////////8AAAAAB///4D//////////4AAAAAAf//gD//////////gAAAAAAP/wAD//////////AAAAAAAH8AAB/////////+AAAAAAAAAAAAf////////8AAAAAAAAAAAAP////////8AAAAAAAAAAAH/////////8AAAAAAAAAAB///4B/////4AAAAAAAAAAB///gAD////wAAAAAAAAAAA//+AAAB///AAAAAAAAAAAAP/4AAAAD/wAAAAAAAAAAAAD/wAAAAH/gAAAAAAAAAAAAB/4AAAAf/gAAAAAAAAAAAAA//gAAA//gAAAAAAAAAAAAAcH+AAP//gAAAAAAAAAAAAAeAfAAH//gAAAAAAAAAAAAAeAHgAH//gAAAAAAAAAAAAA+ADwAOH/gAAAAAAAAAAAAAeADwA8AAAAAAAAAAAAAAAAEAAwD4AAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAAAAAAAeAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAYAAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA8AAAAAAAAAAAAAAAAAAAAA4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    // the standing plate: not Muybridge, drawn for Paddock to the same proportions (scripts/gen-stand-plate.py)
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAAcAAAAAAAAAAAAAAAAAAAAAeAAAAAAAAAAAAAAAAAAAAD/4AAAAAAAAAAAAAAAAAAAP/+AAAAAAAAAAAAAAAAAAA///wAAAAAAAAAAAAAAAAAD///8AAAAAAAAAAAAAAAAAH////AAAAAAAAAAAAAAAAAP////gAAAAAAAAAAAAAAAAf////4AAAAAAAAAAAAAAAB/////+AAAAAAAAAAAAAAAH//////AAAAAAAAAAH+AAA///+P//gAAAAAAAAH////////8D//gAAAAAAAB/////////4AB/AAAAAAAAD/////////4AAAAAAAAAAAH/////////wAAAAAAAAAAAP/////////gAAAAAAAAAAAP/////////gAAAAAAAAAAAf/////////AAAAAAAAAAAAf/////////AAAAAAAAAAAAf////////+AAAAAAAAAAAA/////////+AAAAAAAAAAAA+////////8AAAAAAAAAAAA+////////8AAAAAAAAAAAA+f///////4AAAAAAAAAAAA+f///////wAAAAAAAAAAAA+P///////wAAAAAAAAAAAA+P//8AD//wAAAAAAAAAAAA+H//4AD/fwAAAAAAAAAAAA8H//4AB+fwAAAAAAAAAAAA8H+/wAB+fgAAAAAAAAAAAA8H+/wAB+fgAAAAAAAAAAAA8D8fgAB+fgAAAAAAAAAAAA8D8fgAB+PgAAAAAAAAAAAAYD8fgAA+PgAAAAAAAAAAAAYB8PgAA8PAAAAAAAAAAAAAAB8PgAA8PAAAAAAAAAAAAAAA8HgAA8PAAAAAAAAAAAAAAA8HgAA8PAAAAAAAAAAAAAAA8HgAA8PAAAAAAAAAAAAAAA+HwAAeHgAAAAAAAAAAAAAA+HwAA/HwAAAAAAAAAAAAAAMBgAAODgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="];
  var REST = 2;           // plate 4 of the original eleven: legs gathered, the frame the gallop lands on
  var N = B64.length;
  var NG = N - 1;         // the gallop is plates 0..NG-1
  var STAND = NG;         // the last plate: standing, the pose in every mood
  var TAU = Math.PI * 2;

  var PLATES = B64.map(function (s) {
    var bin = atob(s), out = new Uint8Array(CELLS);
    for (var i = 0; i < CELLS; i++) out[i] = (bin.charCodeAt(i >> 3) >> (7 - (i & 7))) & 1;
    return out;
  });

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

  // The aurora's colours, from its bright lower edge (0) up into the rays (1).
  // "quiet" is the everyday sky: warm amber into rose. "alarm" is the same sky
  // when something took the bait: hotter, redder, brighter.
  var RAMPS = {
    dark: {
      quiet: [[0, 255, 222, 170], [.16, 244, 150, 96], [.42, 222, 92, 70], [.7, 150, 52, 62], [1, 92, 40, 70]],
      alarm: [[0, 255, 240, 214], [.16, 255, 112, 72], [.42, 240, 44, 44], [.7, 176, 18, 48], [1, 112, 18, 58]]
    },
    light: {
      quiet: [[0, 216, 104, 60], [.16, 208, 96, 66], [.42, 196, 96, 84], [.7, 190, 124, 120], [1, 200, 160, 160]],
      alarm: [[0, 214, 52, 36], [.16, 208, 40, 40], [.42, 196, 36, 52], [.7, 190, 80, 96], [1, 204, 140, 150]]
    }
  };
  // Everything that is not aurora, per theme: the two hills (top and foot of
  // each), the ink of fence and horses, the stars, and the night behind it all.
  var LAND = {
    dark: { farTop: [15, 28, 40], farFoot: [9, 16, 24], near: [7, 13, 19], ink: [3, 6, 9], star: [226, 232, 236], night: [10, 22, 38] },
    light: { farTop: [206, 216, 226], farFoot: [226, 232, 238], near: [214, 223, 231], ink: [52, 60, 70], star: [120, 136, 150], night: null }
  };
  function buildLUT(R) {
    var t = new Uint8Array(256 * 3), k = 1;
    for (var i = 0; i < 256; i++) {
      var p = i / 255;
      while (k < R.length - 1 && p > R[k][0]) k++;
      var a = R[k - 1], b = R[k], f = b[0] === a[0] ? 0 : Math.min(1, Math.max(0, (p - a[0]) / (b[0] - a[0])));
      for (var j = 0; j < 3; j++) t[i * 3 + j] = a[j + 1] + (b[j + 1] - a[j + 1]) * f;
    }
    return t;
  }

  // What each mood does to the one picture.
  //   heat  0 = the quiet sky, 1 = alarm    sat   colour (0 = grey: limited)
  //   gain  how bright the sky is           flow  how fast the aurora moves (0 = still)
  var MOODS = {
    calm: { heat: 0, sat: 1, gain: 1, flow: 1 },
    alert: { heat: 1, sat: 1, gain: 1.3, flow: 1.5 },
    degraded: { heat: 0, sat: .1, gain: .8, flow: .7 },
    off: { heat: 0, sat: .08, gain: .3, flow: 0 }
  };
  var GALLOP_FPS = 12;   // plates per second while running: the pace of a gallop, shown in clean frames
  // The three ribbons of the aurora, front to back: where each hangs (as a
  // share of the picture's height), how far it sways, and how strong it is.
  var RIBBONS = [
    { base: 0.42, sway: 0.075, strength: 1, tail: 0.03 },   // the front one has a crisp lower edge
    { base: 0.31, sway: 0.05, strength: 0.5, tail: 0.09 },
    { base: 0.48, sway: 0.04, strength: 0.4, tail: 0.09 }
  ];
  // Test hook (window.PaddockArtTune): flow scales the aurora's speed.
  var TUNE = { flow: 1 };
  if (window.PaddockArtTune) for (var tk in window.PaddockArtTune) TUNE[tk] = window.PaddockArtTune[tk];

  function create(canvas) {
    var ctx = canvas.getContext('2d');
    if (!ctx) return null;
    var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)');
    var stillPref = false; // the widget's own Animation switch
    var w = 0, h = 0, dpr = 1;
    var mode = 'dark', luts = null, land = LAND.dark;
    var cur = { heat: 0, sat: 1, gain: 1, flow: 1 };
    var tgt = MOODS.calm;
    var skyT = 0;                        // the aurora's own clock, so its speed can change without a jump
    var plate = REST, platePhase = REST; // the gallop frame behind the standing one
    var standW = 1;                      // how much of the horse is the standing plate (it dissolves in and out)
    var runOn = false, strideUntil = 0, flareT = -1;
    var raf = 0, last = 0, live = false, visible = true;
    var farY = null, nearY = null;       // the two ridgelines, per CSS pixel column
    var horse = null;                    // { fill: [canvas per plate], rim: [...] } at device resolution
    var hw = 1, hh = 1, hx = 0, hy = 0;  // the horse's plate box (CSS px)
    var STARS = [];

    function isStatic() { return stillPref || !!(reduce && reduce.matches); }

    function readTheme() {
      var cs = getComputedStyle(document.documentElement);
      mode = cs.getPropertyValue('--art-mode').trim() === 'light' ? 'light' : 'dark';
      luts = { quiet: buildLUT(RAMPS[mode].quiet), alarm: buildLUT(RAMPS[mode].alarm) };
      land = LAND[mode];
      horse = null;
    }

    // ---- the lie of the land ----
    function ridge(x, base, a1, f1, p1, a2, f2, p2) {
      var u = x / w;
      return h * (base + a1 * Math.sin(u * TAU * f1 + p1) + a2 * Math.sin(u * TAU * f2 + p2));
    }
    function layout() {
      var r = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = Math.max(1, r.width); h = Math.max(1, r.height);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      var n = Math.ceil(w) + 2, x;
      farY = new Float32Array(n); nearY = new Float32Array(n);
      for (x = 0; x < n; x++) {
        farY[x] = ridge(x, 0.565, 0.032, 0.9, 0.5, 0.014, 2.3, 1.7);
        nearY[x] = ridge(x, 0.655, 0.022, 1.25, 2.6, 0.009, 3.1, 0.4);
      }
      // a handful of stars, in the upper sky
      STARS = [];
      for (var s = 0; s < 30; s++) {
        STARS.push({ x: hash(s + 1, 91) * w, y: hash(s + 7, 53) * h * 0.52, b: 0.35 + hash(s, 17) * 0.6, p: hash(s, 29) * TAU, f: 0.25 + hash(s, 31) * 0.5 });
      }
      // the horse: as tall as about a quarter of the picture, standing right of centre in the paddock
      hh = Math.max(30, h * 0.27); hw = hh * COLS / (ROWS * 1.61);
      var feet = nearAt(w * 0.62) + h * 0.105;
      hy = feet - hh * (45.6 / ROWS);
      hx = w * 0.62 - hw * (84 / COLS);   // the standing horse's middle is column 84 of its plate
      horse = null;
    }
    function nearAt(x) { return nearY[Math.max(0, Math.min(nearY.length - 1, Math.round(x)))]; }
    function farAt(x) { return farY[Math.max(0, Math.min(farY.length - 1, Math.round(x)))]; }
    function ridgePath(arr) {
      var n = Math.ceil(w); ctx.beginPath(); ctx.moveTo(0, arr[0]);
      for (var x = 1; x <= n; x++) ctx.lineTo(x, arr[x]);
      return n;
    }

    // ---- colour ----
    // the aurora's colour at height u (0 its lower edge, 1 high in the rays), in the current mood
    function col(u, heat, a) {
      var li = ((Math.max(0, Math.min(1, u)) * 255) | 0) * 3, c = luts.quiet, wv = luts.alarm;
      var r = c[li] + (wv[li] - c[li]) * heat, g = c[li + 1] + (wv[li + 1] - c[li + 1]) * heat, b = c[li + 2] + (wv[li + 2] - c[li + 2]) * heat;
      var gy = 0.3 * r + 0.59 * g + 0.11 * b, s = cur.sat; r = gy + (r - gy) * s; g = gy + (g - gy) * s; b = gy + (b - gy) * s;
      return 'rgba(' + (r | 0) + ',' + (g | 0) + ',' + (b | 0) + ',' + Math.max(0, Math.min(1, a)).toFixed(3) + ')';
    }
    // the light the aurora is casting right now, for rims, mist and the fence
    function glow(alpha, flare) { return col(0.24, Math.max(cur.heat, flare), alpha * Math.min(1, cur.gain)); }
    function rgb(c, a) { return 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + (a == null ? 1 : a) + ')'; }

    // ---- the sky: night, stars, and three ribbons of light ----
    function paintSky(time, flare) {
      var t = time * 0.001, heat = Math.max(cur.heat, flare), gain = cur.gain * (1 + 0.5 * flare), light = mode === 'light';
      if (land.night) {
        var sky = ctx.createLinearGradient(0, h * 0.1, 0, h * 0.62);
        sky.addColorStop(0, rgb(land.night, 0)); sky.addColorStop(1, rgb(land.night, (0.85 * Math.min(1, gain)).toFixed(2)));
        ctx.fillStyle = sky; ctx.fillRect(0, 0, w, h * 0.7);
      }
      for (var s = 0; s < STARS.length; s++) {
        var st = STARS[s];
        if (st.y > farAt(st.x) - 4) continue;
        var a = st.b * (0.75 + 0.25 * Math.sin(t * st.f + st.p)) * (light ? 0.5 : 0.9) * Math.min(1, cur.gain + 0.2);
        ctx.fillStyle = rgb(land.star, a.toFixed(3));
        ctx.beginPath(); ctx.arc(st.x, st.y, 0.5 + st.b * 0.7, 0, TAU); ctx.fill();
      }
      // Each ribbon is drawn as thin upright strips: bright along its lower
      // edge, fading up into rays. Light adds to light where ribbons cross.
      ctx.globalCompositeOperation = light ? 'source-over' : 'lighter';
      for (var rb = 0; rb < RIBBONS.length; rb++) {
        var R = RIBBONS[rb], tail = h * R.tail;
        for (var x = 0; x < w; x += 2) {
          var u = x / w;
          var ye = h * (R.base + R.sway * Math.sin(u * (4.4 + rb * 1.3) + t * (0.1 + rb * 0.03) + rb * 2.1) + 0.035 * (vnoise(u * 3 + t * 0.04, rb * 5.1) - 0.5) * 2);
          var fold = vnoise(u * 5 - t * 0.06, rb * 3.7 + 0.4), ray = vnoise(u * 46 + t * 0.035, rb * 9.3 + 1);
          var inten = R.strength * gain * (0.22 + 0.78 * fold) * (0.5 + 0.5 * ray) * (light ? 1.3 : 1);
          var up = h * (0.08 + 0.24 * fold * (0.55 + 0.45 * ray)), k = up / (up + tail);
          var g = ctx.createLinearGradient(0, ye - up, 0, ye + tail);
          g.addColorStop(0, col(1, heat, 0));
          g.addColorStop(0.5 * k, col(0.62, heat, 0.14 * inten));
          g.addColorStop(0.88 * k, col(0.16, heat, (rb ? 0.34 : 0.46) * inten));
          g.addColorStop(k, col(rb ? 0.1 : 0, heat, (rb ? 0.4 : 0.6) * inten));
          g.addColorStop(1, col(0, heat, 0));
          ctx.fillStyle = g; ctx.fillRect(x, ye - up, 2, up + tail);
        }
      }
      ctx.globalCompositeOperation = 'source-over';
    }

    // ---- hills, mist, fence ----
    function drawLand(flare) {
      var n, light = mode === 'light';
      // the far hill, with a mist of light lying in the valley behind the near rise
      n = ridgePath(farY); ctx.lineTo(n, h); ctx.lineTo(0, h); ctx.closePath();
      var fg = ctx.createLinearGradient(0, h * 0.53, 0, h * 0.7);
      fg.addColorStop(0, rgb(land.farTop)); fg.addColorStop(1, rgb(land.farFoot));
      ctx.fillStyle = fg; ctx.fill();
      var mist = ctx.createLinearGradient(0, h * 0.58, 0, h * 0.68);
      mist.addColorStop(0, glow(0, flare)); mist.addColorStop(1, glow(light ? 0.22 : 0.16, flare));
      ctx.fillStyle = mist; ctx.fill();
      ridgePath(farY); ctx.lineWidth = 1; ctx.strokeStyle = glow(0.28, flare); ctx.stroke();
      // the near rise, where the paddock is: solid, melting away toward the bottom of the picture
      n = ridgePath(nearY); ctx.lineTo(n, h); ctx.lineTo(0, h); ctx.closePath();
      var ng = ctx.createLinearGradient(0, h * 0.63, 0, h * 0.95);
      ng.addColorStop(0, rgb(land.near, 1)); ng.addColorStop(0.5, rgb(land.near, light ? 0.6 : 0.9)); ng.addColorStop(1, rgb(land.near, 0));
      ctx.fillStyle = ng; ctx.fill();
      var sheen = ctx.createLinearGradient(0, h * 0.64, 0, h * 0.8);
      sheen.addColorStop(0, glow(light ? 0.16 : 0.13, flare)); sheen.addColorStop(1, glow(0, flare));
      ctx.fillStyle = sheen; ctx.fill();
      ridgePath(nearY); ctx.lineWidth = 1.25; ctx.strokeStyle = glow(0.55, flare); ctx.stroke();

      // post and rail, following the rise
      var x, post = Math.max(7, h * 0.042), gap = Math.max(22, w / 12), off = h * 0.045, pw = Math.max(2, Math.round(post * 0.2));
      ctx.strokeStyle = rgb(land.ink, light ? 0.8 : 1); ctx.lineWidth = Math.max(1, post * 0.11);
      for (var r = 0; r < 2; r++) {
        ctx.beginPath();
        for (x = 0; x <= n; x += 4) { var y = nearAt(x) + off - post * (0.8 - 0.42 * r); if (x) ctx.lineTo(x, y); else ctx.moveTo(x, y); }
        ctx.stroke();
      }
      ctx.fillStyle = rgb(land.ink, light ? 0.85 : 1);
      for (x = gap * 0.4; x < w; x += gap) ctx.fillRect(Math.round(x) - pw / 2, nearAt(x) + off - post, pw, post + 1);
      // the top rail catches a little of the sky
      ctx.strokeStyle = glow(0.22, flare); ctx.lineWidth = 1; ctx.beginPath();
      for (x = 0; x <= n; x += 4) { var y2 = nearAt(x) + off - post * 0.8 - 1; if (x) ctx.lineTo(x, y2); else ctx.moveTo(x, y2); }
      ctx.stroke();
    }

    // ---- the horses ----
    // The plates are one-bit and 132 cells wide. Blurred and re-thresholded
    // they become a clean silhouette at any size; "rim" is the part of its
    // outline that faces the sky, drawn in the aurora's colour.
    function buildHorse() {
      var pw = Math.max(8, Math.round(hw * dpr)), ph = Math.max(4, Math.round(hh * dpr)), cell = pw / COLS;
      var lift = Math.max(1, Math.round(1.3 * dpr));
      horse = { fill: [], rim: [] };
      PLATES.forEach(function (p) {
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
        var im = g.getImageData(0, 0, pw, ph), d = im.data, al = new Float32Array(pw * ph), x, y, o;
        var lo = 0.26, hi = 0.56; // below the midpoint, so thin legs survive
        for (o = 0; o < pw * ph; o++) { var a = d[o * 4 + 3] / 255; a = a <= lo ? 0 : a >= hi ? 1 : (a - lo) / (hi - lo); al[o] = a * a * (3 - 2 * a); }
        var rc = document.createElement('canvas'); rc.width = pw; rc.height = ph;
        var rg = rc.getContext('2d'), rim = rg.createImageData(pw, ph), rd = rim.data;
        for (y = 0; y < ph; y++) for (x = 0; x < pw; x++) {
          o = y * pw + x;
          d[o * 4] = land.ink[0]; d[o * 4 + 1] = land.ink[1]; d[o * 4 + 2] = land.ink[2]; d[o * 4 + 3] = al[o] * 255;
          var above = y >= lift ? al[o - lift * pw] : 0;
          var e = al[o] * (1 - above) * (1 - 0.8 * (y / ph)) * 0.8; // lit from above: strongest along the back
          rd[o * 4] = rd[o * 4 + 1] = rd[o * 4 + 2] = 255; rd[o * 4 + 3] = e * 255;
        }
        g.putImageData(im, 0, 0); rg.putImageData(rim, 0, 0);
        horse.fill.push(c); horse.rim.push(rc);
      });
      horse.tint = document.createElement('canvas'); horse.tint.width = pw; horse.tint.height = ph;
    }
    function stamp(k, alpha, x, y, wd, ht, flare, flip) {
      if (alpha < 0.01) return;
      ctx.save();
      if (flip) { ctx.translate(x + wd, y); ctx.scale(-1, 1); x = 0; y = 0; }
      ctx.globalAlpha = alpha;
      ctx.drawImage(horse.fill[k], x, y, wd, ht);
      // the rim, tinted with the sky's colour
      var tc = horse.tint, tg = tc.getContext('2d');
      tg.globalCompositeOperation = 'source-over'; tg.clearRect(0, 0, tc.width, tc.height);
      tg.drawImage(horse.rim[k], 0, 0);
      tg.globalCompositeOperation = 'source-in'; tg.fillStyle = glow(mode === 'light' ? 0.5 : 0.8, flare); tg.fillRect(0, 0, tc.width, tc.height);
      ctx.drawImage(tc, x, y, wd, ht);
      ctx.restore();
    }
    function drawHorses(flare) {
      if (!horse) buildHorse();
      ctx.imageSmoothingEnabled = true;
      // a second horse, further off by the fence, facing the other way
      // (solid, like the near one: a see-through horse reads as a ghost, not as distance)
      var s = 0.56, fx = w * 0.2, fy = nearAt(fx) + h * 0.052;
      stamp(STAND, 1, fx - hw * s * (1 - 84 / COLS), fy - hh * s * (45.6 / ROWS), hw * s, hh * s, flare, true);
      // the horse: standing, or a gallop frame, or (briefly) one dissolving into the other
      stamp(plate, 1 - standW, hx, hy, hw, hh, flare, false);
      stamp(STAND, standW, hx, hy, hw, hh, flare, false);
    }

    function draw(now) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      var fl = 0;
      if (flareT >= 0) {
        var e = (now - flareT) / 1000;
        if (e > 1.4) flareT = -1;
        else fl = (e < 0.2 ? e / 0.2 : Math.pow(Math.max(0, 1 - (e - 0.2) / 1.2), 2)) * 0.9;
      }
      paintSky(skyT, fl);
      drawLand(fl);
      drawHorses(fl);
    }

    // ---- animation ----
    function galloping(now) {
      // run while asked to, through the strides that follow a catch, and then
      // on to the gathered frame: the horse arrives, it never morphs mid-stride
      return !isStatic() && (runOn || now < strideUntil || plate !== REST);
    }
    function settled() {
      return cur.heat === tgt.heat && cur.sat === tgt.sat && cur.gain === tgt.gain && flareT < 0;
    }
    function step(dt, snap, now) {
      var kk = snap ? 1 : 1 - Math.exp(-dt / 0.45);
      ['heat', 'sat', 'gain'].forEach(function (key) {
        cur[key] += (tgt[key] - cur[key]) * kk;
        if (Math.abs(cur[key] - tgt[key]) < 0.004) cur[key] = tgt[key];
      });
      var run = !snap && galloping(now);
      cur.flow += ((flareT >= 0 ? 2.4 : tgt.flow) - cur.flow) * (snap ? 1 : 1 - Math.exp(-dt / 0.6));
      skyT += dt * 1000 * cur.flow * TUNE.flow;
      if (run) { platePhase += dt * GALLOP_FPS; plate = Math.floor(platePhase) % NG; }
      else { plate = REST; platePhase = REST; }
      // Within the gallop the frames cut cleanly: a blend of two strides is a
      // horse with eight legs. Standing is not a frame of the gallop, so the
      // horse dissolves into and out of it, once, quickly.
      var wantStand = run ? 0 : 1;
      standW = snap ? wantStand : standW + (wantStand - standW) * (1 - Math.exp(-dt / 0.1));
      if (Math.abs(standW - wantStand) < 0.012) standW = wantStand;
    }
    function animating(now) {
      if (isStatic()) return false;
      return tgt.flow > 0 || cur.flow > 0.01 || flareT >= 0 || !settled() || galloping(now) || (standW > 0 && standW < 1);
    }
    function frame(now) {
      raf = 0;
      if (!live || !visible || document.hidden) return;
      if (last && now - last < 33) { raf = requestAnimationFrame(frame); return; } // 30 frames a second is plenty for something this slow
      var dt = last ? Math.min(0.1, (now - last) / 1000) : 0;
      last = now;
      step(dt, false, now);
      draw(now);
      if (animating(now)) raf = requestAnimationFrame(frame); else live = false;
    }
    function kick() {
      if (isStatic()) { step(1, true, 0); draw(performance.now()); return; }
      if (!live) { live = true; last = 0; }
      if (!raf && visible && !document.hidden) raf = requestAnimationFrame(frame);
    }

    readTheme(); layout();
    step(1, true, 0); draw(0);
    var ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(function () { layout(); draw(performance.now()); kick(); }) : null;
    if (ro) ro.observe(canvas);
    var io = typeof IntersectionObserver !== 'undefined' ? new IntersectionObserver(function (e) { visible = e[0].isIntersecting; if (visible) kick(); }) : null;
    if (io) io.observe(canvas);
    document.addEventListener('visibilitychange', function () { if (!document.hidden) kick(); });
    if (reduce && reduce.addEventListener) reduce.addEventListener('change', kick);
    var scheme = window.matchMedia && matchMedia('(prefers-color-scheme: light)');
    if (scheme && scheme.addEventListener) scheme.addEventListener('change', function () { readTheme(); draw(performance.now()); kick(); });
    kick();

    return {
      set: function (mood) { tgt = MOODS[mood] || MOODS.calm; kick(); },
      // the horse gallops while something is in flight (a test thief on the loose)
      run: function (on) { runOn = !!on; kick(); },
      // a catch: the sky flares to alarm and the horse takes two strides, then stands
      flare: function () {
        if (isStatic()) return;
        flareT = performance.now(); strideUntil = flareT + 2 * NG / GALLOP_FPS * 1000;
        kick();
      },
      // still(true) holds one frame, like the system's reduce-motion setting
      still: function (on) { stillPref = !!on; if (isStatic()) { runOn = false; flareT = -1; strideUntil = 0; } kick(); },
      theme: function () { readTheme(); draw(performance.now()); kick(); },
      // test hook: the flare envelope at an explicit age, so screenshots are deterministic
      _flareAt: function (ms) { flareT = performance.now() - ms; kick(); }
    };
  }
  window.PaddockArt = { create: create };
})();
