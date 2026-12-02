/* Paddock widget art: the paddock at night.
   An aurora of dots flows slowly over two hills; in front, a post-and-rail
   fence and the horse standing in its paddock, with a second horse further
   off. It is the only illustration in the widget, and moods are changes of
   this one picture: PaddockArt.create(canvas).set(mood) / .run(on) / .flare().
     calm      a cool green-blue aurora
     alert     the same sky gone ember: something took the bait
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

  // The aurora's colours, from its bright lower edge (0) up into the rays (1).
  // "cool" is a quiet night; "warm" is the same sky when something took the bait.
  var RAMPS = {
    dark: {
      cool: [[0, 150, 246, 206], [.16, 70, 214, 170], [.42, 38, 150, 160], [.7, 40, 96, 150], [1, 44, 60, 118]],
      warm: [[0, 255, 222, 170], [.16, 244, 150, 96], [.42, 222, 92, 70], [.7, 150, 52, 62], [1, 92, 40, 70]]
    },
    light: {
      cool: [[0, 40, 150, 128], [.16, 46, 140, 138], [.42, 60, 128, 156], [.7, 96, 136, 176], [1, 150, 170, 200]],
      warm: [[0, 216, 104, 60], [.16, 208, 96, 66], [.42, 196, 96, 84], [.7, 190, 124, 120], [1, 200, 160, 160]]
    }
  };
  // Everything that is not aurora: land, fence and horses, per theme.
  var LAND = {
    dark: { far: [12, 24, 32], near: [9, 15, 21], ink: [3, 6, 9], star: [226, 232, 236] },
    light: { far: [216, 224, 231], near: [226, 232, 237], ink: [52, 60, 70], star: [120, 136, 150] }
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
  //   heat  0 = cool aurora, 1 = ember      sat   colour (0 = grey: limited)
  //   gain  how bright the sky is           flow  how fast the aurora moves (0 = still)
  var MOODS = {
    calm: { heat: 0, sat: 1, gain: 1, flow: 1 },
    alert: { heat: 1, sat: 1, gain: 1.05, flow: 1.5 },
    degraded: { heat: 0, sat: .12, gain: .8, flow: .7 },
    off: { heat: 0, sat: .1, gain: .3, flow: 0 }
  };
  var GALLOP_FPS = 12;   // plates per second while running: the pace of a gallop, shown in clean frames
  // How restless the picture is (test hook: window.PaddockArtTune).
  //   flow     aurora speed          shimmer  how strongly its curtains brighten and fade
  var TUNE = { flow: 1, shimmer: 1 };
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
    var CELL = 4, GAP = 1;               // the sky is a grid of dots
    var small = null, smallCtx = null, img = null, THR = null, dots = null;
    var farY = null, nearY = null;       // the two ridgelines, per CSS pixel column
    var horse = null;                    // { fill: [canvas per plate], rim: [...] } at device resolution
    var hw = 1, hh = 1, hx = 0, hy = 0;  // the horse's plate box (CSS px)
    var STARS = [];

    function isStatic() { return stillPref || !!(reduce && reduce.matches); }

    function readTheme() {
      var cs = getComputedStyle(document.documentElement);
      mode = cs.getPropertyValue('--art-mode').trim() === 'light' ? 'light' : 'dark';
      luts = { cool: buildLUT(RAMPS[mode].cool), warm: buildLUT(RAMPS[mode].warm) };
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
      var cols = Math.ceil(w / CELL), rows = Math.ceil(h / CELL);
      small = document.createElement('canvas'); small.width = cols; small.height = rows;
      smallCtx = small.getContext('2d');
      img = smallCtx.createImageData(cols, rows);
      THR = new Float32Array(cols * rows);
      for (var j = 0; j < rows; j++) for (var i = 0; i < cols; i++) THR[j * cols + i] = (BAYER[(j & 7) * 8 + (i & 7)] / 64) * 0.6 + hash(i, j) * 0.4;
      dots = document.createElement('canvas'); dots.width = canvas.width; dots.height = canvas.height;
      // a handful of stars, in the sky only
      STARS = [];
      for (var s = 0; s < 26; s++) {
        var sx = Math.floor(hash(s + 1, 91) * cols), sy = Math.floor(hash(s + 7, 53) * rows * 0.5);
        STARS.push({ i: sx, j: sy, b: 0.35 + hash(s, 17) * 0.6, p: hash(s, 29) * TAU, f: 0.25 + hash(s, 31) * 0.5 });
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

    // ---- the sky: an aurora of dots, a few stars, and its glow on the grass ----
    function paintDots(time, flare) {
      var cols = small.width, rows = small.height, px = img.data;
      px.fill(0);
      var heat = Math.max(cur.heat, flare), sat = cur.sat, gain = cur.gain * (1 + 0.55 * flare);
      var cool = luts.cool, warm = luts.warm, t = time * 0.001;
      var lightMode = mode === 'light';
      var i, j, o, r, g, b, a, li;
      for (i = 0; i < cols; i++) {
        var x = (i + 0.5) / cols, xp = (i + 0.5) * CELL;
        // where this column's curtain hangs, and how bright it is: slow, broad, all of a piece
        var edge = 0.36 + 0.07 * Math.sin(x * 4.2 + t * 0.11) + 0.05 * (vnoise(x * 2.6 + t * 0.045, 1.7) - 0.5) * 2;
        var fold = vnoise(x * 7 - t * 0.085, 5.3), ray = vnoise(x * 21 + t * 0.06, 9.1);
        var curtain = 0.5 + TUNE.shimmer * (0.34 * (fold - 0.5) * 2 + 0.3 * (ray - 0.5) * 2);
        var top = farAt(xp) / h, bottom = nearAt(xp) / h;
        for (j = 0; j < rows; j++) {
          var y = (j + 0.5) / rows;
          o = (j * cols + i) * 4;
          if (y < top) {
            // sharp lower edge, long soft rays above it
            var d = (y - edge), v = d > 0 ? Math.exp(-(d * d) / 0.0036) : Math.exp(-(d * d) / 0.05);
            var haze = 0.1 * Math.exp(-((y - 0.3) * (y - 0.3)) / 0.09);            // a faint wash over the whole sky
            var lit = (v * curtain + haze) * gain * 1.25 - THR[j * cols + i] * 0.34;
            if (lit <= 0.03) continue;
            var up = d > 0 ? 0 : Math.min(1, -d / 0.34);                              // 0 at the edge, 1 high in the rays
            li = ((up * 255) | 0) * 3;
            r = cool[li] + (warm[li] - cool[li]) * heat; g = cool[li + 1] + (warm[li + 1] - cool[li + 1]) * heat; b = cool[li + 2] + (warm[li + 2] - cool[li + 2]) * heat;
            a = Math.min(1, lit * (lightMode ? 1.5 : 1.25));
          } else if (y > bottom + 0.012) {
            // the pasture: the sky's colour, dim, thinning toward the viewer
            var depth = (y - bottom) / 0.36;
            var lit2 = (0.62 + 0.38 * curtain) * gain * (1 - depth * 0.8) * 0.95 - THR[j * cols + i] * 0.4;
            if (lit2 <= 0.03) continue;
            li = 84 * 3;
            r = cool[li] + (warm[li] - cool[li]) * heat; g = cool[li + 1] + (warm[li + 1] - cool[li + 1]) * heat; b = cool[li + 2] + (warm[li + 2] - cool[li + 2]) * heat;
            a = Math.min(1, lit2 * (lightMode ? 0.9 : 0.62));
          } else continue;
          if (sat < 1) { var gy = 0.3 * r + 0.59 * g + 0.11 * b; r = gy + (r - gy) * sat; g = gy + (g - gy) * sat; b = gy + (b - gy) * sat; }
          px[o] = r; px[o + 1] = g; px[o + 2] = b; px[o + 3] = a * 255;
        }
      }
      // stars show where the aurora is thin
      for (var s = 0; s < STARS.length; s++) {
        var st = STARS[s];
        if (st.i >= cols || st.j >= rows) continue;
        o = (st.j * cols + st.i) * 4;
        var tw = st.b * (0.78 + 0.22 * Math.sin(t * st.f + st.p)) * (0.35 + 0.65 * Math.min(1, cur.gain));
        var under = px[o + 3] / 255;
        if (under > 0.55) continue;
        px[o] = land.star[0]; px[o + 1] = land.star[1]; px[o + 2] = land.star[2]; px[o + 3] = Math.max(px[o + 3], tw * 255 * (lightMode ? 0.5 : 0.9));
      }
      smallCtx.putImageData(img, 0, 0);
      var g2 = dots.getContext('2d');
      g2.setTransform(dpr, 0, 0, dpr, 0, 0);
      g2.clearRect(0, 0, w, h);
      g2.imageSmoothingEnabled = false;
      g2.drawImage(small, 0, 0, cols * CELL, rows * CELL);
      g2.globalCompositeOperation = 'destination-out'; // carve the gaps between the dots
      for (i = 1; i <= cols; i++) g2.fillRect(i * CELL - GAP, 0, GAP, rows * CELL);
      for (j = 1; j <= rows; j++) g2.fillRect(0, j * CELL - GAP, cols * CELL, GAP);
      g2.globalCompositeOperation = 'source-over';
    }

    // the colour the aurora is casting right now, for rims and the fence
    function glow(alpha, flare) {
      var heat = Math.max(cur.heat, flare), li = 60 * 3, c = luts.cool, wv = luts.warm;
      var r = c[li] + (wv[li] - c[li]) * heat, g = c[li + 1] + (wv[li + 1] - c[li + 1]) * heat, b = c[li + 2] + (wv[li + 2] - c[li + 2]) * heat;
      var gy = 0.3 * r + 0.59 * g + 0.11 * b, s = cur.sat;
      r = gy + (r - gy) * s; g = gy + (g - gy) * s; b = gy + (b - gy) * s;
      return 'rgba(' + (r | 0) + ',' + (g | 0) + ',' + (b | 0) + ',' + (alpha * Math.min(1, cur.gain)).toFixed(3) + ')';
    }
    function rgb(c, a) { return 'rgba(' + c[0] + ',' + c[1] + ',' + c[2] + ',' + (a == null ? 1 : a) + ')'; }

    // ---- hills, fence ----
    function drawLand(flare) {
      var x, n = Math.ceil(w);
      // the far hill: a dark band between the two ridgelines, its crest catching the light
      ctx.beginPath(); ctx.moveTo(0, farY[0]);
      for (x = 1; x <= n; x++) ctx.lineTo(x, farY[x]);
      for (x = n; x >= 0; x--) ctx.lineTo(x, nearY[x] + 1);
      ctx.closePath(); ctx.fillStyle = rgb(land.far); ctx.fill();
      ctx.beginPath(); ctx.moveTo(0, farY[0]);
      for (x = 1; x <= n; x++) ctx.lineTo(x, farY[x]);
      ctx.lineWidth = 1; ctx.strokeStyle = glow(0.34, flare); ctx.stroke();
      // the near rise, where the paddock is
      ctx.beginPath(); ctx.moveTo(0, nearY[0]);
      for (x = 1; x <= n; x++) ctx.lineTo(x, nearY[x]);
      ctx.lineWidth = 1.25; ctx.strokeStyle = glow(0.5, flare); ctx.stroke();

      // post and rail, following the rise
      var post = Math.max(7, h * 0.04), gap = Math.max(22, w / 13), off = h * 0.045;
      ctx.strokeStyle = rgb(land.ink, mode === 'light' ? 0.75 : 1);
      ctx.lineWidth = 1;
      for (var k = 0; k < 2; k++) {
        ctx.beginPath();
        for (x = 0; x <= n; x += 4) { var y = nearAt(x) + off - post * (0.82 - 0.42 * k); if (x) ctx.lineTo(x, y); else ctx.moveTo(x, y); }
        ctx.stroke();
      }
      ctx.fillStyle = rgb(land.ink, mode === 'light' ? 0.8 : 1);
      for (x = gap * 0.35; x < w; x += gap) {
        var base = nearAt(x) + off;
        ctx.fillRect(Math.round(x) - 1, base - post, 2, post + 1);
      }
      // the rails catch a little of the sky
      ctx.strokeStyle = glow(0.16, flare);
      ctx.beginPath();
      for (x = 0; x <= n; x += 4) { var y2 = nearAt(x) + off - post * 0.82 - 0.8; if (x) ctx.lineTo(x, y2); else ctx.moveTo(x, y2); }
      ctx.stroke();
    }

    // ---- the horse ----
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
      var s = 0.56, fx = w * 0.2, fy = nearAt(fx) + h * 0.052;
      // (solid, like the near one: a see-through horse reads as a ghost, not as distance)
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
      paintDots(skyT, fl);
      ctx.drawImage(dots, 0, 0, w, h);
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
      // a catch: the sky flares ember and the horse takes two strides, then stands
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
