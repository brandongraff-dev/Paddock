(function(root){"use strict";
var P={"head":"polygon(1316.5px 410.5px,1302.5px 408px,1290px 408.2px,1277.2px 411px,1269.2px 417.2px,1262px 426.2px,1260.5px 432.5px,1261px 439.2px,1260.8px 441px,1252.5px 442px,1239px 445.8px,1225.5px 451.2px,1216px 456.8px,1210.5px 463.8px,1198.5px 467.5px,1188.8px 476px,1184px 484.2px,1184px 486px,1184.8px 487.5px,1184.5px 488px,1175px 486px,1164px 488.2px,1155.8px 496.2px,1154.5px 506.8px,1154.5px 510.8px,1155.5px 519.8px,1159.8px 527.2px,1160.8px 530px,1161.5px 539px,1160.5px 553.8px,1162.2px 571.2px,1163.2px 574.2px,1169px 583.8px,1164.5px 590px,1160.5px 597.2px,1161.5px 607.8px,1168.5px 616px,1181.2px 624.5px,1190.2px 629.8px,1198.5px 639px,1200px 639.5px,1241.8px 625px,1282.2px 609.8px,1318.2px 594px,1343.2px 586.5px,1345.2px 585.2px,1345.5px 583.2px,1338.5px 571.2px,1336.5px 560px,1337.5px 550.5px,1340.5px 541px,1341.8px 526.2px,1338.2px 512.5px,1332.8px 485px,1326.2px 474.2px,1324.8px 467.8px,1329px 460.2px,1332.5px 451px,1334.5px 440px,1334.5px 438px,1328.8px 426.5px,1323px 417.8px)","pom":"polygon(1260.8px 425px,1259px 432.5px,1259px 434.8px,1261.2px 441.5px,1262.5px 443.2px,1270.2px 446.8px,1283.2px 451.8px,1299.5px 460px,1313.2px 465.5px,1321.5px 470.2px,1322.5px 470.5px,1324px 470px,1328.8px 463px,1333.5px 451.5px,1335.5px 438px,1329.5px 426px,1323.5px 417px,1316.5px 409.5px,1302.5px 407px,1290px 407px,1277.8px 409.8px,1268.8px 415.8px)","body":"polygon(1367.8px 589px,1358px 579.2px,1346px 574px,1316px 582.2px,1277.5px 599px,1237.5px 614px,1195px 629.2px,1194px 630.5px,1194px 639.2px,1189.2px 644px,1175px 640px,1159px 644.2px,1158px 645.5px,1157px 661.2px,1159px 674.5px,1166px 684.8px,1176px 693px,1175px 705.8px,1170px 715.5px,1169px 729.8px,1170px 746.8px,1362px 746.8px,1364px 736px,1363px 720.2px,1367.2px 711.8px,1389px 702.8px,1390.2px 700.8px,1392px 691px,1392px 689.5px,1381.5px 670.5px,1375.5px 656px,1371px 639.8px,1370px 623.8px,1371px 602px)","fringe":"polygon(1393.5px 689.5px,1376.8px 666.8px,1362px 660.5px,1321.2px 662.8px,1320.5px 663.5px,1314.5px 689px,1314.5px 690.8px,1321.8px 710.8px,1323.2px 713.2px,1346px 715.5px,1366px 713.5px,1387px 702.2px,1389.5px 700.5px,1393.5px 690.8px)","rod":"polygon(997.5px 577.5px,997.5px 592.5px,998.2px 593.2px,1013.8px 594.2px,1043px 605px,1077.2px 622.2px,1093px 628px,1106.8px 636px,1121.2px 643.2px,1135.8px 645.2px,1147px 649px,1159px 655px,1168.2px 665.2px,1169px 665.5px,1170.5px 664.5px,1170.5px 645.5px,1169.8px 644.8px,1160px 641.5px,1111.8px 614.2px,1059.2px 592.2px,1050px 589.5px,999px 576.5px)","flag":"polygon(897px 682.5px,898px 683.8px,899px 684px,948px 664.8px,949px 663.5px,949px 662.5px,948px 661.2px,900px 645.2px,898px 645.2px,897px 646.5px)"};
var STARS=[[195,161,3.2],[1575,239,3.2],[557,438,3.2],[264,16,3.2],[532,47,3.2],[823,34,3.2],[926,76,3.1],[182,438,3.0],[347,86,3.0],[1399,305,2.9],[1255,318,2.9],[773,530,2.9],[795,116,2.8],[602,382,2.7],[157,247,2.7],[134,123,2.6],[868,266,2.6],[1007,214,2.5],[1444,180,2.5],[1563,51,2.4],[1525,330,2.4],[713,361,2.4],[196,8,2.3],[1432,189,2.3],[439,413,2.3],[1642,153,2.2],[571,171,2.2],[1589,199,2.2],[1307,268,2.2],[214,510,2.1],[443,38,2.0],[1066,172,2.0],[1484,227,2.0],[882,266,2.0],[1106,353,2.0],[283,428,2.0],[624,34,1.9],[1286,42,1.9],[40,50,1.9],[470,69,1.9],[635,127,1.9],[1435,216,1.9],[1110,243,1.9],[889,254,1.9],[756,300,1.9],[1605,313,1.9],[120,339,1.9],[1082,417,1.9],[698,453,1.9],[436,25,1.8],[1013,30,1.8],[1368,42,1.8],[1637,88,1.8],[1605,141,1.8],[635,155,1.8],[1445,203,1.8],[1439,208,1.8],[762,223,1.8],[1307,360,1.8],[1077,484,1.8],[728,38,1.7],[234,70,1.7],[1265,140,1.7],[526,162,1.7],[1425,183,1.7],[1507,187,1.7],[66,189,1.7],[1416,195,1.7],[1320,242,1.7],[1472,272,1.7],[203,274,1.7],[824,286,1.7],[944,300,1.7],[936,410,1.7],[888,500,1.7],[1397,9,1.6],[703,25,1.6],[1286,68,1.6],[1159,80,1.6],[919,106,1.6],[1350,127,1.6],[1005,142,1.6],[1476,175,1.6],[1397,183,1.6],[1522,204,1.6],[341,333,1.6],[796,353,1.6],[241,365,1.6],[1107,506,1.6]];
/* Paddock "quiet hours" bear scene: vanilla, no deps, no network except the two images you pass in.
   One rAF loop drives everything. The scene is a flat raster; the bear, rod, flag etc. are
   clip-path cut-outs of copies of the same image, over a small "plate" image that has the moving
   parts painted out of the sky. */
var IW = 1672, IH = 941;
var HOLE = { x: 1007.5, y: 802 };
var TIP0 = { x: 1004.5, y: 584 };      // rod tip (line origin) at rest
var ROD_PIVOT = { x: 1169, y: 655 };   // where the rod meets the paws
var SEAT = { x: 1280, y: 747 };        // breathing pivot
var NECK = { x: 1275, y: 615 };        // head nod pivot
var POM = { x: 1298, y: 458 };
var FRINGE = { x: 1352, y: 664 };
var FLAG = { x: 899, y: 652 };
var STEAM = { x: 1417, y: 699 };
var AUR_CELL = 4, AUR_W = 418, AUR_H = 140; // dither canvas: 418x140 cells = 1672x560 image px
var FOOTER_TOP = 380;                       // footer window starts here (pom-pom just inside), as long as the hole stays in view
var BITE_LEN = 5.8;

function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
function lerp(a, b, t) { return a + (b - a) * t; }
function easeIO(x) { x = clamp(x, 0, 1); return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2; }
function easeOut(x) { x = clamp(x, 0, 1); return 1 - Math.pow(1 - x, 3); }
function easeOutBack(x) { x = clamp(x, 0, 1); var c = 1.9; return 1 + (c + 1) * Math.pow(x - 1, 3) + c * Math.pow(x - 1, 2); }
function rnd(a, b) { return a + Math.random() * (b - a); }
function el_(tag, cls, parent) { var e = document.createElement(tag); if (cls) e.className = cls; if (parent) parent.appendChild(e); return e; }
function rot(p, piv, deg) {
  var r = deg * Math.PI / 180, c = Math.cos(r), s = Math.sin(r), dx = p.x - piv.x, dy = p.y - piv.y;
  return { x: piv.x + dx * c - dy * s, y: piv.y + dx * s + dy * c };
}
var BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

function mountBearScene(host, opts) {
  opts = opts || {};
  var footer = opts.mode === 'footer';
  var srcScene = opts.src || 'assets/scene.webp';
  var srcPlate = opts.plate || srcScene.replace(/[^\/]*$/, 'plate.webp');
  var caption = opts.caption || 'something took the bait.';
  var autoBites = opts.auto !== false;
  var fxo = opts.focusX || 1177, fyo = opts.focusY || 620;

  host.classList.add('bs');
  if (footer) host.classList.add('bs--footer');
  host.style.setProperty('--bs-img', 'url("' + srcScene + '")');
  host.style.setProperty('--bs-plate', 'url("' + srcPlate + '")');
  var dir = srcScene.replace(/[^\/]*$/, '');
  host.style.setProperty('--bs-aura', 'url("' + (opts.auroraA || dir + 'aurora-a.webp') + '")');
  host.style.setProperty('--bs-aurb', 'url("' + (opts.auroraB || dir + 'aurora-b.webp') + '")');
  host.setAttribute('role', 'img');
  host.setAttribute('aria-label', opts.label || 'A chubby bear in a knitted beanie ice fishing at night on a frozen lake, northern lights overhead. A small orange flag waits beside the hole.');

  var view = el_('div', 'bs-view', host);
  var stage = el_('div', 'bs-stage', view);
  var L = function (cls, parent, clip) { var d = el_('div', 'bs-l ' + cls, parent || stage); if (clip) d.style.clipPath = d.style.webkitClipPath = clip; return d; };
  var G = function (cls, parent) { return el_('div', 'bs-l bs-g ' + (cls || ''), parent || stage); };

  // ---- layers, bottom to top ----
  L('bs-base');
  var aurSoftA = L('bs-aur bs-aur-a');
  var aurSoftB = L('bs-aur bs-aur-b');
  var aurCanvas = el_('canvas', 'bs-aurc', stage); aurCanvas.width = AUR_W; aurCanvas.height = AUR_H; aurCanvas.setAttribute('aria-hidden', 'true');
  L('bs-plate');
  var ripple = el_('canvas', 'bs-ripple', stage); ripple.width = 836; ripple.height = 98; ripple.setAttribute('aria-hidden', 'true');
  var glow = el_('div', 'bs-glow', stage);
  var glints = [];
  for (var gi = 0; gi < 9; gi++) {
    var gl = el_('i', 'bs-glint', stage);
    var gw = 46 - gi * 3.2;
    gl.style.cssText = 'left:' + (HOLE.x - gw / 2) + 'px;top:' + (813 + gi * 10.5) + 'px;width:' + gw + 'px';
    glints.push(gl);
  }
  var flag = L('bs-flag', stage, P.flag); flag.style.transformOrigin = FLAG.x + 'px ' + FLAG.y + 'px';
  var svgNS = 'http://www.w3.org/2000/svg';
  var svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('class', 'bs-line'); svg.setAttribute('viewBox', '0 0 ' + IW + ' ' + IH); svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = '<defs><linearGradient id="bsg' + (opts._uid = Math.random().toString(36).slice(2, 6)) + '" gradientUnits="userSpaceOnUse" x1="0" y1="584" x2="0" y2="806"><stop offset="0" stop-color="#dfe6f4" stop-opacity=".92"/><stop offset=".75" stop-color="#f3ecd8" stop-opacity=".95"/><stop offset="1" stop-color="#ffe2a0"/></linearGradient></defs><path d="" fill="none" stroke="url(#bsg' + opts._uid + ')" stroke-width="2" stroke-linecap="round"/><circle r="1.9" fill="#f3ecd8"/>';
  stage.appendChild(svg);
  var linePath = svg.querySelector('path'), lineBead = svg.querySelector('circle');

  var breath = G('bs-breath'); breath.style.transformOrigin = SEAT.x + 'px ' + SEAT.y + 'px';
  L('bs-body', breath, P.body);
  var fringe = L('bs-fringe', breath, P.fringe); fringe.style.transformOrigin = FRINGE.x + 'px ' + FRINGE.y + 'px';
  var rod = L('bs-rod', breath, P.rod); rod.style.transformOrigin = ROD_PIVOT.x + 'px ' + ROD_PIVOT.y + 'px';
  var nod = G('bs-nod', breath); nod.style.transformOrigin = NECK.x + 'px ' + NECK.y + 'px';
  L('bs-head', nod, P.head);
  var pom = L('bs-pom', nod, P.pom); pom.style.transformOrigin = POM.x + 'px ' + POM.y + 'px';

  var hot = el_('button', 'bs-hot', stage);
  hot.type = 'button';
  hot.setAttribute('aria-label', opts.hotLabel || 'Tug the line and see if something takes the bait');

  var fx = el_('canvas', 'bs-fx', view); fx.setAttribute('aria-hidden', 'true');
  var cap = el_('p', 'bs-cap', host); cap.setAttribute('role', 'status'); cap.setAttribute('aria-live', 'polite');

  var fctx = fx.getContext('2d');
  var actx = aurCanvas.getContext('2d');
  var rctx = ripple.getContext('2d');
  var aurImg = actx.createImageData(AUR_W, AUR_H);
  var aur32 = new Uint32Array(aurImg.data.buffer);
  var aurMap = new Float32Array(AUR_W * AUR_H);

  // ---- state ----
  var W = 0, Hh = 0, s = 1, tx = 0, ty = 0, dpr = 1;
  var rm = !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches);
  var visible = true, running = false, raf = 0, last = 0, t = 0, ready = false, destroyed = false;
  var bite = null, nextBite = rnd(25, 60), biteEnd = 0, capShown = false, puffed = 0;
  var nodState = { t0: rnd(5, 9), dur: 3.8 }, nodNext = nodState.t0;
  var aurAcc = 0;
  var rings = [];

  var stars = STARS.map(function (a) { return { x: a[0], y: a[1], r: a[2], sp: rnd(0.35, 1.5), ph: rnd(0, 6.28) }; });
  var flakes = [], puffs = [], steam = [], steamAcc = 0;
  var sprite = (function () {
    var c = document.createElement('canvas'); c.width = c.height = 48; var x = c.getContext('2d');
    var g = x.createRadialGradient(24, 24, 0, 24, 24, 24);
    g.addColorStop(0, 'rgba(205,220,245,1)'); g.addColorStop(0.45, 'rgba(190,208,238,.45)'); g.addColorStop(1, 'rgba(180,200,235,0)');
    x.fillStyle = g; x.fillRect(0, 0, 48, 48); return c;
  })();

  function makeFlakes() {
    var n = clamp(Math.round(W * Hh / (1920 * 1080) * 140), footer ? 30 : 44, 130);
    flakes = [];
    for (var i = 0; i < n; i++) {
      var d = i < n * 0.5 ? 0 : i < n * 0.82 ? 1 : 2;
      flakes.push({
        d: d, x: rnd(0, W), y: rnd(0, Hh), ph: rnd(0, 6.28),
        r: d === 0 ? rnd(0.7, 1.2) : d === 1 ? rnd(1.2, 1.9) : rnd(1.9, 2.9),
        v: d === 0 ? rnd(12, 22) : d === 1 ? rnd(26, 40) : rnd(48, 70),
        a: d === 0 ? 0.5 : d === 1 ? 0.72 : 0.92, sw: d === 0 ? 7 : d === 1 ? 13 : 20
      });
    }
  }

  // ---- layout: cover with a focus point ----
  function layout() {
    W = host.clientWidth; Hh = host.clientHeight;
    if (!W || !Hh) return;
    var cropTop = footer ? FOOTER_TOP : 0;
    s = Math.max(W / IW, Hh / (IH - cropTop));
    var vw = W / s, vh = Hh / s;
    var left = clamp(fxo - vw / 2, 0, IW - vw);
    var top = footer ? clamp(Math.min(FOOTER_TOP, 880 - vh), 0, IH - vh) : clamp(fyo - vh / 2, 0, IH - vh);
    tx = -left * s; ty = -top * s;
    stage.style.transform = 'translate3d(' + tx + 'px,' + ty + 'px,0) scale(' + s + ')';
    stage.style.setProperty('--bs-s', s);
    var hw = Math.max(170, 64 / s), hh = Math.max(64, 52 / s);
    hot.style.cssText = 'left:' + (HOLE.x - hw / 2) + 'px;top:' + (HOLE.y - hh / 2) + 'px;width:' + hw + 'px;height:' + hh + 'px';
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    fx.width = Math.round(W * dpr); fx.height = Math.round(Hh * dpr);
    fx.style.width = W + 'px'; fx.style.height = Hh + 'px';
    makeFlakes();
    if (rm || !running) drawStatic();
  }

  // ---- aurora intensity map from the image itself ----
  function buildAuroraMap(img) {
    try {
      var c = document.createElement('canvas'); c.width = AUR_W; c.height = AUR_H;
      var x = c.getContext('2d', { willReadFrequently: true });
      x.drawImage(img, 0, 0, IW, 560, 0, 0, AUR_W, AUR_H);
      var d = x.getImageData(0, 0, AUR_W, AUR_H).data;
      for (var j = 0; j < AUR_H; j++) for (var i = 0; i < AUR_W; i++) {
        var k = j * AUR_W + i, g = d[k * 4 + 1], b = d[k * 4 + 2];
        var v = clamp((g - 38) / 115, 0, 1); v = v * v * (3 - 2 * v);
        var yi = j * AUR_CELL, xi = i * AUR_CELL;
        if (yi > 440 || (xi > 1120 && yi > 395)) v = 0;
        else if (yi > 380) v *= 1 - (yi - 380) / 60;
        aurMap[k] = v;
      }
    } catch (e) { /* tainted or unsupported: aurora dither simply stays off */ aurMap.fill(0); }
  }

  var aurCols = new Float32Array(AUR_W * 4);
  function drawAurora(tt) {
    var A1, A2, i, j;
    var c1 = new Float32Array(AUR_W), s1 = c1.slice(), c2 = c1.slice(), s2 = c1.slice(), c3 = c1.slice(), s3 = c1.slice();
    for (i = 0; i < AUR_W; i++) {
      A1 = i * 0.052 + tt * 0.33; A2 = i * 0.13 - tt * 0.47; var A3 = i * 0.021 - tt * 0.21;
      s1[i] = Math.sin(A1); c1[i] = Math.cos(A1); s2[i] = Math.sin(A2); c2[i] = Math.cos(A2); s3[i] = Math.sin(A3); c3[i] = Math.cos(A3);
    }
    for (j = 0; j < AUR_H; j++) {
      var B1 = j * 0.045 + Math.sin(tt * 0.11) , B2 = j * 0.09, B3 = j * 0.03 + tt * 0.05;
      var sb1 = Math.sin(B1), cb1 = Math.cos(B1), sb2 = Math.sin(B2), cb2 = Math.cos(B2), sb3 = Math.sin(B3), cb3 = Math.cos(B3);
      var top = clamp(1 - j / 70, 0, 1);
      for (i = 0; i < AUR_W; i++) {
        var k = j * AUR_W + i, a = aurMap[k];
        if (a < 0.04) { aur32[k] = 0; continue; }
        var w = 0.5 + 0.5 * (0.5 * (s1[i] * cb1 + c1[i] * sb1) + 0.3 * (s2[i] * cb2 + c2[i] * sb2) + 0.35 * (s3[i] * cb3 + c3[i] * sb3));
        var T = a * (0.25 + 1.05 * w);
        var th = (BAYER[(i & 3) + ((j & 3) << 2)] + 0.5) / 16;
        if (T > th) {
          var m = clamp(w * 0.8 + top * 0.25, 0, 1);
          var r = 110 + 60 * top * (1 - w), g = 255 - 18 * m, b = 215 + 35 * top;
          aur32[k] = (235 << 24) | ((b | 0) << 16) | ((g | 0) << 8) | (r | 0);
        } else aur32[k] = 0;
      }
    }
    actx.putImageData(aurImg, 0, 0);
  }

  // ---- bite envelopes ----
  function taut(tb) { if (tb < 0) return 0; if (tb < 0.08) return easeOut(tb / 0.08); if (tb < 3.4) return 1; if (tb < 5.0) return 1 - easeIO((tb - 3.4) / 1.6); return 0; }
  function flagBite(tb) {
    var u = tb - 0.06; if (u < 0) return 0;
    var up = -64 * (1 - Math.exp(-7 * u) * Math.cos(19 * u));
    if (tb < 3.7) return up;
    var v = easeIO((tb - 3.7) / 1.5);
    return up * (1 - v) + (v > 0 ? 3.5 * Math.sin(v * Math.PI) * (1 - v) : 0);
  }
  function headLift(tb) { if (tb < 0) return 0; if (tb < 0.22) return easeOutBack(tb / 0.22); if (tb < 3.0) return 1; if (tb < 4.6) return 1 - easeIO((tb - 3.0) / 1.6); return 0; }
  function nodAngle(u) {
    if (u < 0 || u > 1) return 0;
    if (u < 0.45) return -2.7 * easeIO(u / 0.45);
    if (u < 0.62) return -2.7;
    if (u < 0.8) return -2.7 + 3.5 * easeOut((u - 0.62) / 0.18);
    return 0.8 * (1 - easeIO((u - 0.8) / 0.2));
  }

  // ---- apply pose ----
  var P_ = {};
  function pose(tt, tb, calmOnly) {
    var b = tb != null && tb >= 0;
    var tu = b ? taut(tb) : 0, lift = b ? headLift(tb) : 0;
    var ph = 0.5 - 0.5 * Math.cos(tt * 6.2832 / 4.8);
    var sy = 1 + 0.0095 * ph, sx = 1 + 0.0024 * ph;
    if (b) {
      var bump = tb < 0.45 ? Math.sin(Math.PI * tb / 0.45) : 0;
      var bump2 = tb > 0.5 && tb < 0.95 ? Math.sin(Math.PI * (tb - 0.5) / 0.45) : 0;
      sy += 0.03 * bump + 0.011 * bump2; sx -= 0.006 * bump;
    }
    breath.style.transform = 'scale(' + sx.toFixed(5) + ',' + sy.toFixed(5) + ')';

    // head doze / nod
    var na = 0, ny = 0;
    if (!b || lift < 1) {
      if (tt >= nodNext) { nodState.t0 = tt; nodNext = tt + nodState.dur + rnd(8, 16); }
      na = nodAngle((tt - nodState.t0) / nodState.dur);
      na += 0.2 * Math.sin(tt * 0.7);
      ny = Math.max(0, -na) * 0.7;
    }
    var ha = na * (1 - lift) + 3.4 * lift + (b ? Math.sin(tb * 30) * Math.exp(-tb * 9) * 0.5 : 0);
    var hy = ny * (1 - lift) - 3.2 * lift;
    nod.style.transform = 'translate3d(0,' + hy.toFixed(2) + 'px,0) rotate(' + ha.toFixed(3) + 'deg)';
    pom.style.transform = 'rotate(' + (2.6 * Math.sin(tt * 1.25 + 0.5) + 1.2 * Math.sin(tt * 2.3) + (b ? -3 * Math.exp(-tb * 3) * Math.sin(tb * 14) : 0)).toFixed(3) + 'deg)';
    fringe.style.transform = 'rotate(' + (1.6 * Math.sin(tt * 1.05 + 2) + 0.6 * Math.sin(tt * 2.1)).toFixed(3) + 'deg)';

    // rod + line
    var rodA = -2.8 * tu + (b ? 1.0 * Math.sin(tb * 34) * Math.exp(-tb * 6.5) : 0);
    rod.style.transform = 'rotate(' + rodA.toFixed(3) + 'deg)';
    var tip = rot(TIP0, ROD_PIVOT, rodA);
    tip = { x: SEAT.x + (tip.x - SEAT.x) * sx, y: SEAT.y + (tip.y - SEAT.y) * sy };
    var calm = 1 - tu;
    var sway = (Math.sin(tt * 0.9) * 1.1 + Math.sin(tt * 1.7 + 1.3) * 0.55) * calm + (b ? 2.4 * Math.sin(tb * 40) * Math.exp(-tb * 8) : 0);
    var bob = (Math.sin(tt * 1.3) * 1.1 + Math.sin(tt * 2.6) * 0.4) * calm + 2.6 * tu;
    var ex = HOLE.x, ey = 806 + bob;
    var mx = (tip.x + ex) / 2 + sway * 2, my = (tip.y + ey) / 2;
    linePath.setAttribute('d', 'M' + tip.x.toFixed(2) + ' ' + tip.y.toFixed(2) + 'Q' + mx.toFixed(2) + ' ' + my.toFixed(2) + ' ' + ex + ' ' + ey.toFixed(2));
    lineBead.setAttribute('cx', tip.x.toFixed(2)); lineBead.setAttribute('cy', (tip.y + 1).toFixed(2));

    // flag
    var fa = (b ? flagBite(tb) : 0) + (1.8 * Math.sin(tt * 2.3) + 1.1 * Math.sin(tt * 3.7 + 1)) * (1 - 0.8 * (b ? clamp(-flagBite(tb) / 40, 0, 1) : 0));
    flag.style.transform = 'rotate(' + fa.toFixed(3) + 'deg) skewY(' + (1.4 * Math.sin(tt * 3.1 + 0.7)).toFixed(3) + 'deg) scaleX(' + (1 + 0.025 * Math.sin(tt * 4.1)).toFixed(4) + ')';

    // hole glow + ice glints
    var flare = b && tb > 0.05 ? 0.5 * Math.exp(-(tb - 0.05) * 1.3) : 0;
    var g = 0.8 + 0.2 * Math.sin(tt * 0.9);
    glow.style.opacity = clamp(g + flare, 0, 1.3).toFixed(3);
    glow.style.transform = 'scale(' + (1 + 0.05 * Math.sin(tt * 0.9 + 0.5) + flare * 0.18).toFixed(3) + ')';
    for (var i = 0; i < glints.length; i++) {
      var a = 0.5 + 0.5 * Math.sin(tt * (1.05 + 0.13 * i) + i * 1.7);
      glints[i].style.opacity = ((0.1 + 0.62 * a) * (1 - i * 0.07) + flare * 0.4).toFixed(3);
      glints[i].style.transform = 'translate3d(' + ((a - 0.5) * 5).toFixed(2) + 'px,0,0) scaleX(' + (0.75 + 0.5 * a + flare * 0.3).toFixed(3) + ')';
    }
    // soft aurora breathing
    aurSoftA.style.opacity = (0.42 + 0.3 * Math.sin(tt * 0.21)).toFixed(3);
    aurSoftA.style.transform = 'translate3d(' + (Math.sin(tt * 0.1) * 14).toFixed(2) + 'px,0,0)';
    aurSoftB.style.opacity = (0.38 + 0.3 * Math.sin(tt * 0.21 + 3.14)).toFixed(3);
    aurSoftB.style.transform = 'translate3d(' + (Math.cos(tt * 0.08) * -16).toFixed(2) + 'px,' + (Math.sin(tt * 0.13) * 3).toFixed(2) + 'px,0)';
  }

  // ---- effects canvas ----
  function drawRipples(tb) {
    rctx.clearRect(0, 0, 836, 98);
    if (tb == null) return;
    var any = false;
    for (var i = 0; i < 3; i++) {
      var a = tb - (0.1 + i * 0.55); if (a < 0 || a > 3) continue;
      var p = a / 3, rx = 26 + easeOut(p) * 540, ry = rx * 0.14;
      var al = Math.pow(1 - p, 1.4) * 0.6 * (1 - clamp((rx - 300) / 260, 0, 1) * 0.85);
      rctx.strokeStyle = 'rgba(255,232,185,' + al.toFixed(3) + ')'; rctx.lineWidth = 1.1 + (1 - p) * 1.2;
      rctx.beginPath(); rctx.ellipse(HOLE.x / 2, (HOLE.y - 746) / 2, rx / 2, ry / 2, 0, 0, 6.2832); rctx.stroke();
      any = true;
    }
    if (!any && tb > 3.6) rctx.clearRect(0, 0, 836, 98);
  }

  function spawnPuffs(ix, iy, n, power) {
    for (var i = 0; i < n && puffs.length < 60; i++) {
      var a = rnd(-Math.PI * 0.95, -Math.PI * 0.05), v = rnd(0.3, 1) * power;
      puffs.push({ x: ix + rnd(-22, 22), y: iy + rnd(-4, 4), vx: Math.cos(a) * v, vy: Math.sin(a) * v, l: 0, life: rnd(0.7, 1.4), r: rnd(1.2, 3.2) });
    }
  }

  function drawFx(tt, dt, tb) {
    var c = fctx, k = dpr;
    c.setTransform(k, 0, 0, k, 0, 0);
    c.clearRect(0, 0, W, Hh);
    var i, o;
    // stars
    c.globalCompositeOperation = 'lighter';
    for (i = 0; i < stars.length; i++) {
      o = stars[i];
      var sx = tx + o.x * s, sy = ty + o.y * s;
      if (sx < -8 || sx > W + 8 || sy < -8 || sy > Hh + 8) continue;
      var tw = 0.5 + 0.5 * Math.sin(tt * o.sp + o.ph), a = 0.1 + 0.9 * tw * tw;
      var rr = (o.r * 1.2 + 0.7 * tw) * s;
      c.fillStyle = 'rgba(205,222,255,' + (a * 0.5).toFixed(3) + ')';
      c.beginPath(); c.arc(sx, sy, rr * 1.35, 0, 6.2832); c.fill();
      if (o.r > 2.1 && tw > 0.55) {
        var l = rr * (1.6 + 2.4 * tw), al = (tw - 0.55) * 1.3;
        c.strokeStyle = 'rgba(230,240,255,' + al.toFixed(3) + ')'; c.lineWidth = Math.max(0.6, s * 0.7);
        c.beginPath(); c.moveTo(sx - l, sy); c.lineTo(sx + l, sy); c.moveTo(sx, sy - l); c.lineTo(sx, sy + l); c.stroke();
      }
    }
    // steam: soft puffs rising and curling
    steamAcc += dt;
    while (steamAcc > 0.2) { steamAcc -= 0.2; steam.push({ age: 0, ph: rnd(0, 6.28), life: rnd(5, 6.2) }); }
    c.globalCompositeOperation = 'source-over';
    for (i = steam.length - 1; i >= 0; i--) {
      o = steam[i]; o.age += dt;
      if (o.age > o.life) { steam.splice(i, 1); continue; }
      var q = o.age / o.life, curl = 13 * Math.sin(o.age * 1.7 + o.ph) * (0.25 + q) + 5 * Math.sin(o.age * 0.7);
      var ix = STEAM.x + curl, iy = STEAM.y - o.age * 21;
      var al2 = Math.sin(Math.PI * Math.pow(q, 0.7)) * 0.2;
      var r2 = (4 + o.age * 3.6) * s;
      if (r2 < 1) continue;
      c.globalAlpha = al2;
      c.drawImage(sprite, tx + ix * s - r2, ty + iy * s - r2, r2 * 2, r2 * 2);
    }
    // snow
    c.globalAlpha = 1;
    var wind = 6 * Math.sin(tt * 0.15) + (tb != null && tb > 0 && tb < 2 ? 14 * Math.sin(Math.PI * tb / 2) : 0);
    c.fillStyle = '#fff';
    for (i = 0; i < flakes.length; i++) {
      o = flakes[i];
      o.y += o.v * dt; o.x += (Math.sin(tt * 0.6 + o.ph) * o.sw + wind * (0.4 + o.d * 0.4)) * dt;
      if (o.y > Hh + 4) { o.y = -4; o.x = rnd(0, W); }
      if (o.x > W + 4) o.x = -4; else if (o.x < -4) o.x = W + 4;
      c.globalAlpha = o.a * (0.75 + 0.25 * Math.sin(tt * 1.3 + o.ph));
      if (o.r < 1.5) c.fillRect(o.x, o.y, o.r * 1.6, o.r * 1.6);
      else { c.beginPath(); c.arc(o.x, o.y, o.r, 0, 6.2832); c.fill(); }
    }
    // puffs from the bite
    for (i = puffs.length - 1; i >= 0; i--) {
      o = puffs[i]; o.l += dt;
      if (o.l > o.life) { puffs.splice(i, 1); continue; }
      o.vy += 95 * dt; o.x += o.vx * dt * 60; o.y += o.vy * dt;
      var pp = o.l / o.life;
      c.globalAlpha = (1 - pp) * 0.9;
      c.beginPath(); c.arc(tx + o.x * s, ty + o.y * s, o.r * s * (1 + pp), 0, 6.2832); c.fill();
    }
    c.globalAlpha = 1;
  }

  function drawStatic() {
    var c = fctx; c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, W, Hh);
    c.globalCompositeOperation = 'lighter';
    for (var i = 0; i < stars.length; i++) {
      var o = stars[i], sx = tx + o.x * s, sy = ty + o.y * s;
      if (sx < -8 || sx > W + 8 || sy < -8 || sy > Hh + 8) continue;
      c.fillStyle = 'rgba(205,222,255,.22)'; c.beginPath(); c.arc(sx, sy, o.r * 1.5 * s, 0, 6.2832); c.fill();
    }
    c.globalCompositeOperation = 'source-over';
  }

  // ---- bite ----
  function setCaption(on) {
    if (on === capShown) return; capShown = on;
    if (on) { cap.textContent = caption; cap.classList.add('on'); }
    else { cap.classList.remove('on'); setTimeout(function () { if (!capShown) cap.textContent = ''; }, 1200); }
  }
  function startBite() {
    if (bite || destroyed) return;
    if (rm) {
      // reduced motion: a plain state change, no animation
      host.classList.add('is-bite'); poseStatic(true); setCaption(true);
      bite = { rm: true };
      setTimeout(function () { host.classList.remove('is-bite'); poseStatic(false); setCaption(false); bite = null; }, 5000);
      return;
    }
    bite = { t0: t }; puffed = 0; host.classList.add('is-bite');
    if (!running) start();
  }
  function poseStatic(bit) {
    // frozen pose, no continuous motion
    var save = nodNext; nodNext = Infinity;
    nodState.t0 = -99;
    pose(0.0, bit ? 3.0 : null);
    nodNext = save;
    if (bit) { flag.style.transform = 'rotate(-64deg)'; }
    else { flag.style.transform = ''; }
    breath.style.transform = 'none'; pom.style.transform = ''; fringe.style.transform = '';
    glow.style.opacity = bit ? 1 : 0.85; glow.style.transform = '';
    aurSoftA.style.opacity = 0.5; aurSoftB.style.opacity = 0.4;
    drawAurora(2); drawRipples(null);
    for (var i = 0; i < glints.length; i++) { glints[i].style.transform = ''; glints[i].style.opacity = 0.3; }
  }

  function update(tt, dt) {
    if (!bite && autoBites && tt >= nextBite) startBite();
    var tb = null;
    if (bite && !bite.rm) {
      tb = tt - bite.t0;
      if (tb > BITE_LEN) { bite = null; tb = null; nextBite = tt + rnd(25, 60); host.classList.remove('is-bite'); setCaption(false); }
    }
    if (tb != null) {
      if (puffed < 1 && tb > 0.14) { puffed = 1; spawnPuffs(HOLE.x, HOLE.y - 2, 16, 3.2); spawnPuffs(1235, 797, 7, 2.2); }
      if (puffed < 2 && tb > 0.55) { puffed = 2; spawnPuffs(HOLE.x, HOLE.y - 2, 9, 2.2); }
      setCaption(tb > 0.9 && tb < 4.7);
    }
    pose(tt, tb);
    drawRipples(tb);
    drawFx(tt, dt, tb);
    aurAcc += dt;
    if (aurAcc > 0.05) { aurAcc = 0; drawAurora(tt); }
  }

  // ---- loop ----
  function tick(now) {
    if (!running) return;
    raf = requestAnimationFrame(tick);
    var dt = last ? Math.min(0.05, (now - last) / 1000) : 0.016;
    last = now; t += dt;
    update(t, dt);
  }
  function start() { if (running || rm || !visible || document.hidden || !ready || destroyed) return; running = true; last = 0; raf = requestAnimationFrame(tick); }
  function stop() { running = false; cancelAnimationFrame(raf); }
  function syncRun() { if (visible && !document.hidden && !rm) start(); else stop(); }

  function onVis() { syncRun(); }
  document.addEventListener('visibilitychange', onVis);
  var io = null;
  if ('IntersectionObserver' in window) { io = new IntersectionObserver(function (e) { visible = e[0].isIntersecting; syncRun(); }, { threshold: 0 }); io.observe(host); }
  var ro = null;
  if ('ResizeObserver' in window) { ro = new ResizeObserver(layout); ro.observe(host); } else window.addEventListener('resize', layout);
  var mq = window.matchMedia ? matchMedia('(prefers-reduced-motion: reduce)') : null;
  function onMq() {
    rm = mq.matches;
    if (rm) { stop(); poseStatic(!!bite); layout(); } else { syncRun(); }
  }
  if (mq) (mq.addEventListener ? mq.addEventListener('change', onMq) : mq.addListener(onMq));
  hot.addEventListener('click', function () { startBite(); });

  layout();
  if (rm) poseStatic(false); else pose(0, null);

  var loaded = 0, imgScene = new Image();
  function done() {
    if (++loaded < 2 || destroyed) return;
    ready = true; host.classList.add('is-ready');
    buildAuroraMap(imgScene);
    drawAurora(0);
    if (rm) { poseStatic(false); drawStatic(); } else syncRun();
  }
  imgScene.onload = imgScene.onerror = done; imgScene.src = srcScene;
  var imgPlate = new Image(); imgPlate.onload = imgPlate.onerror = done; imgPlate.src = srcPlate;

  return {
    bite: startBite,
    destroy: function () {
      destroyed = true; stop();
      document.removeEventListener('visibilitychange', onVis);
      if (io) io.disconnect(); if (ro) ro.disconnect(); else window.removeEventListener('resize', layout);
      if (mq) (mq.removeEventListener ? mq.removeEventListener('change', onMq) : mq.removeListener(onMq));
      host.innerHTML = ''; host.classList.remove('bs', 'bs--footer', 'is-ready', 'is-bite');
    }
  };
}
/* mountBearFooter(containerEl, { src, plate?, caption?, auto? }) -> { bite(), destroy() }
   containerEl needs a height (see footer.css: .bear-footer__strip). */
function mountBearFooter(el, o) {
  o = o || {};
  return mountBearScene(el, { src: o.src, plate: o.plate, caption: o.caption, auto: o.auto, mode: 'footer', focusX: o.focusX });
}
root.mountBearFooter = mountBearFooter;
if (typeof module !== 'undefined' && module.exports) module.exports = { mountBearFooter: mountBearFooter };
})(typeof window!=="undefined"?window:this);
// Vendored from bear/footer/footer.js (built from bear/src). Exposes window.mountBearFooter; re-exported for the dynamic import.
export const mountBearFooter = window.mountBearFooter;
