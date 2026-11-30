import { useEffect, useMemo, useRef, type RefObject } from "react";
import DigitHorse from "./DigitHorse";
import { HORSE_COLS, HORSE_FRAMES, HORSE_ROWS, decodeFrame } from "./horseFrames";
import { BAYER8, LUT, hash, ramp, vnoise } from "./dither";
import { KEY_ROWS } from "./glyphs";

/**
 * The lure. The oldest bait in the world: a thing dangled in front of an
 * animal that never gets it. A hairline drops from the top of the frame to a
 * small ember key; the Muybridge digit-horse gallops toward it and never
 * arrives. Everything is drawn on two canvases around the horse:
 *
 *   back  - aurora wake (dithered, streams from the tail), chronophotographic
 *           ghosts, drifting hairlines that the horse disturbs, sonar rings
 *   front - the string, the key, the burst when it bites
 *
 * The bait follows the visitor's pointer (spring, so it swings), idles on a
 * slow lissajous when nobody is steering, and is dropped by a tap on touch
 * screens. Hold it by the nose for a moment and the horse takes it.
 * Under prefers-reduced-motion it is a still composition. Nothing here
 * touches the network.
 */

const FRAMES = HORSE_FRAMES.map(decodeFrame);
const GALLOP = [0, 3, 4, 5, 6, 7, 8, 9, 10];
const ASPECT = HORSE_COLS / (HORSE_ROWS * 1.61); // w / h of the horse grid

/** Where the nose and tail sit inside the horse grid (0..1), averaged over the gallop. */
const ANATOMY = (() => {
  let nx = 0, ny = 0, tx = 0, ty = 0;
  for (const idx of GALLOP) {
    const f = FRAMES[idx];
    let maxC = 0, minC = HORSE_COLS;
    for (let i = 0; i < f.length; i++) {
      if (!f[i]) continue;
      const c = i % HORSE_COLS;
      if (c > maxC) maxC = c;
      if (c < minC) minC = c;
    }
    let sy = 0, n = 0, ty2 = 0, m = 0;
    for (let i = 0; i < f.length; i++) {
      if (!f[i]) continue;
      const c = i % HORSE_COLS;
      const r = (i / HORSE_COLS) | 0;
      if (c >= maxC - 3) { sy += r; n++; }
      if (c <= minC + 3) { ty2 += r; m++; }
    }
    nx += (maxC + 1) / HORSE_COLS;
    ny += (n ? sy / n : 12) / HORSE_ROWS;
    tx += minC / HORSE_COLS;
    ty += (m ? ty2 / m : 12) / HORSE_ROWS;
  }
  const k = GALLOP.length;
  return { noseX: nx / k, noseY: ny / k, tailX: tx / k, tailY: ty / k };
})();

/** The edge cells of each plate, as (col,row) pairs: the horse drawn as a dotted contour. */
const CONTOURS = FRAMES.map((f) => {
  const out: number[] = [];
  for (let row = 0; row < HORSE_ROWS; row++) {
    for (let col = 0; col < HORSE_COLS; col++) {
      const i = row * HORSE_COLS + col;
      if (!f[i]) continue;
      if (f[i - 1] && f[i + 1] && f[i - HORSE_COLS] && f[i + HORSE_COLS]) continue;
      out.push(col, row);
    }
  }
  return out;
});

const clamp = (v: number, a: number, b: number) => (v < a ? a : v > b ? b : v);
const ease = (dt: number, rate: number) => 1 - Math.exp(-dt * rate);

interface Mote {
  x: number; y: number; vx: number; vy: number;
  kind: 0 | 1 | 2; // line, arc, dot
  cls: 0 | 1 | 2; // cream, patina, ember
  len: number; a: number; spin: number; bvx: number; bvy: number;
}
interface Ring { x: number; y: number; r: number; max: number; speed: number; seed: number; hot: boolean }
interface Bit { x: number; y: number; vx: number; vy: number; life: number; ttl: number; size: number; c: string }

const MOTE_CLS = ["rgba(236,230,218,0.2)", "rgba(159,194,216,0.32)", "rgba(230,115,80,0.5)"];

export default function Lure({
  heroRef,
  navRef,
  textRef,
}: {
  heroRef: RefObject<HTMLElement>;
  navRef: RefObject<HTMLElement>;
  textRef: RefObject<HTMLElement>;
}) {
  const backRef = useRef<HTMLCanvasElement>(null);
  const frontRef = useRef<HTMLCanvasElement>(null);
  const horseRef = useRef<HTMLDivElement>(null);
  const bitRef = useRef<HTMLParagraphElement>(null);
  const gait = useMemo(() => ({ speed: 12, phase: 0 }), []);

  useEffect(() => {
    const hero = heroRef.current;
    const nav = navRef.current;
    const text = textRef.current;
    const back = backRef.current;
    const front = frontRef.current;
    const horseEl = horseRef.current;
    const bitEl = bitRef.current;
    if (!hero || !nav || !text || !back || !front || !horseEl || !bitEl) return;
    let bctx: CanvasRenderingContext2D | null = null;
    let fctx: CanvasRenderingContext2D | null = null;
    try {
      bctx = back.getContext("2d");
      fctx = front.getContext("2d");
    } catch { /* no canvas */ }
    if (!bctx || !fctx) return;
    const B = bctx;
    const F = fctx;

    const reduce = typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    /* ---------------- geometry ---------------- */
    let W = 0, H = 0, dpr = 1, navB = 60, textT = 600;
    let narrow = false;
    let hw = 600, hh = 360, cx = 0, cy = 0; // horse box size and centre
    let region = { top: 60, bot: 500 };
    let bp = 3.5; // px per bait-sprite pixel
    let yMin = 80, yMax = 480;

    // wake layer
    const CELL = 6;
    let cols = 0, rows = 0;
    let small: HTMLCanvasElement | null = null;
    let sctx: CanvasRenderingContext2D | null = null;
    let img: ImageData | null = null;
    let THR = new Float32Array(0);
    let wakeCv: HTMLCanvasElement | null = null;
    let wctx: CanvasRenderingContext2D | null = null;
    let mask: CanvasPattern | null = null;

    /* ---------------- state ---------------- */
    const horse = { dx: 0, dy: 0, rot: 0, face: 1, faceT: 1, nx: 0, ny: 0 };
    const bait = { x: 0, y: 0, vx: 0, vy: 0, ax: 0, alpha: 1, str: 1, drop: 0 };
    const ptr = { x: 0, y: 0, inside: false, until: 0, moved: 0 };
    let mode: "chase" | "bit" | "gone" = "chase";
    let modeT = 0;
    let dwell = 0;
    let rearm = true;
    let ringT = 0;
    let ringId = 1;
    let rings: Ring[] = [];
    let bits: Bit[] = [];
    let motes: Mote[] = [];
    let moteW = 0;

    const baitBounds = (x: number, y: number): [number, number] => [clamp(x, 30, W - 30), clamp(y, yMin, yMax)];

    const idlePos = (t: number): [number, number] => {
      const f = horse.faceT;
      const ahead = cx + f * (ANATOMY.noseX - 0.5) * hw;
      const ox = ahead + f * (0.1 * hw) + Math.sin(t * 0.31) * 0.07 * hw;
      const oy = cy - 0.06 * hh + Math.sin(t * 0.23 + 1.1) * 0.2 * hh;
      return baitBounds(ox, oy);
    };

    const noseNow = (): [number, number] => {
      const lx = (ANATOMY.noseX - 0.5) * hw * horse.face;
      const ly = (ANATOMY.noseY - 0.5) * hh;
      const c = Math.cos(horse.rot), s = Math.sin(horse.rot);
      return [cx + horse.dx + lx * c - ly * s, cy + horse.dy + lx * s + ly * c];
    };

    const seedMotes = () => {
      const n = narrow ? 56 : 104;
      const old = motes;
      motes = [];
      const prevW = moteW;
      moteW = W;
      for (let i = 0; i < n; i++) {
        const k = hash(i, 1);
        const kind = k < 0.5 ? 0 : k < 0.78 ? 1 : 2;
        const cls = hash(i, 4) < 0.62 ? 0 : hash(i, 4) < 0.9 ? 1 : 2;
        const ang = hash(i, 5) * Math.PI * 2;
        const sp = 2 + hash(i, 6) * 7;
        const prev = old[i];
        motes.push({
          x: prev && prevW ? prev.x * (W / prevW) : hash(i, 2) * W,
          y: prev ? prev.y : hash(i, 3) * (yMax + 60),
          vx: Math.cos(ang) * sp, vy: Math.sin(ang) * sp * 0.6 - 2,
          bvx: Math.cos(ang) * sp, bvy: Math.sin(ang) * sp * 0.6 - 2,
          kind: kind as 0 | 1 | 2, cls: cls as 0 | 1 | 2,
          len: 8 + hash(i, 7) * 38, a: hash(i, 8) * Math.PI * 2, spin: (hash(i, 9) - 0.5) * 0.4,
        });
      }
    };

    const layout = () => {
      const r = hero.getBoundingClientRect();
      W = Math.max(1, r.width);
      H = Math.max(1, r.height);
      dpr = clamp(Math.round((window.devicePixelRatio || 1) * 2) / 2, 1, 2);
      narrow = W < 720;
      navB = nav.getBoundingClientRect().bottom - r.top;
      textT = text.getBoundingClientRect().top - r.top;
      region = { top: navB + 6, bot: Math.max(navB + 160, textT - 36) };
      const rh = region.bot - region.top;
      hw = Math.min(W * (narrow ? 0.93 : 0.58), rh * ASPECT * 0.88, 1040);
      hh = hw / ASPECT;
      const noseTarget = W * (narrow ? 0.88 : 0.74);
      cx = noseTarget - (ANATOMY.noseX - 0.5) * hw;
      cy = region.top + rh * 0.48;
      bp = clamp(W / 330, 2.8, 4.2);
      yMin = Math.max(76, navB + 14);
      yMax = Math.max(yMin + 60, textT - 64);

      for (const c of [back, front]) {
        c.width = Math.round(W * dpr);
        c.height = Math.round(H * dpr);
      }
      horseEl.style.width = `${hw}px`;
      horseEl.style.height = `${hh}px`;

      cols = Math.ceil(W / CELL);
      rows = Math.ceil(H / CELL);
      small = document.createElement("canvas");
      small.width = cols;
      small.height = rows;
      sctx = small.getContext("2d");
      img = sctx ? sctx.createImageData(cols, rows) : null;
      THR = new Float32Array(cols * rows);
      for (let j = 0; j < rows; j++) for (let i = 0; i < cols; i++) THR[j * cols + i] = (BAYER8[j & 7][i & 7] / 64) * 0.55 + hash(i, j) * 0.45;
      wakeCv = document.createElement("canvas");
      const cp = Math.round(CELL * dpr);
      wakeCv.width = cols * cp;
      wakeCv.height = rows * cp;
      wctx = wakeCv.getContext("2d");
      const tile = document.createElement("canvas");
      tile.width = cp;
      tile.height = cp;
      const tg = tile.getContext("2d");
      if (tg && wctx) {
        tg.fillStyle = "#fff";
        tg.fillRect(0, 0, cp - Math.max(1, Math.round(1.3 * dpr)), cp - Math.max(1, Math.round(1.3 * dpr)));
        mask = wctx.createPattern(tile, "repeat");
      }
      seedMotes();
      if (!bait.x) {
        const [ix, iy] = idlePos(0);
        bait.x = bait.ax = ix;
        bait.y = iy;
      }
      bait.x = clamp(bait.x, 30, W - 30);
    };

    /* ---------------- wake (the aurora, streaming from the tail) ---------------- */
    const paintWake = (time: number) => {
      if (!small || !sctx || !img || !wctx || !wakeCv) return;
      const px = img.data;
      px.fill(0);
      const sgn = horse.face >= 0 ? 1 : -1;
      const strength = clamp((Math.abs(horse.face) - 0.25) / 0.6, 0, 1);
      if (strength > 0.01) {
        const wd = -sgn; // wake runs opposite to the heading
        const ox = cx + horse.dx + wd * (0.5 - ANATOMY.tailX - 0.05) * hw * 1.0;
        const oy = cy + horse.dy + (ANATOMY.tailY - 0.5) * hh * 0.9;
        const Lw = Math.min(W * 0.95, hw * 1.15 + W * 0.2);
        const x0 = Math.min(ox - wd * 0.05 * Lw, ox + wd * Lw);
        const x1 = Math.max(ox - wd * 0.05 * Lw, ox + wd * Lw);
        const i0 = Math.max(0, Math.floor(x0 / CELL));
        const i1 = Math.min(cols - 1, Math.ceil(x1 / CELL));
        const slope = 0.5 - horse.rot * wd * 0.9;
        for (let i = i0; i <= i1; i++) {
          const x = (i + 0.5) * CELL;
          const un = ((x - ox) * wd) / Lw;
          if (un < -0.05 || un > 1) continue;
          const dxc = Math.max(0, un);
          const sway = (vnoise(dxc * 3.2 - time * 0.0006, 7.3) - 0.5) * 0.11 * hh;
          const center = oy - dxc * hh * slope + sway;
          const wid = hh * (0.07 + 0.36 * Math.pow(dxc, 0.66));
          const head = Math.min(1, (un + 0.05) / 0.07);
          const edge = clamp(Math.min(x, W - x) / (W * 0.14), 0, 1);
          const fall = Math.exp(-dxc * 0.85) * head * strength * (0.25 + 0.75 * edge * edge) * 0.9;
          const j0 = Math.max(0, Math.floor((center - wid * 1.5) / CELL));
          const j1 = Math.min(rows - 1, Math.ceil((center + wid * 1.5) / CELL));
          for (let j = j0; j <= j1; j++) {
            const off = ((j + 0.5) * CELL - center) / wid;
            const core = Math.exp(-off * off * 1.5);
            const streak = vnoise(i * 0.035 + time * 0.0011 * (0.6 + hash(j, 5) * 1.3), j * 0.33);
            const env = core * fall * (0.45 + 1.1 * streak);
            const lit = env * 1.7 - THR[j * cols + i] * 0.55;
            if (lit <= 0.02) continue;
            const tt = clamp(0.8 - dxc * 0.95 + off * 0.05, 0.12, 0.82);
            const li = ((tt * 1023) | 0) * 3;
            const k = Math.min(1, lit * 1.5);
            const o = (j * cols + i) * 4;
            px[o] = LUT[li] * k;
            px[o + 1] = LUT[li + 1] * k;
            px[o + 2] = LUT[li + 2] * k;
            px[o + 3] = 255;
          }
        }
      }
      sctx.putImageData(img, 0, 0);
      wctx.globalCompositeOperation = "source-over";
      wctx.clearRect(0, 0, wakeCv.width, wakeCv.height);
      wctx.imageSmoothingEnabled = false;
      wctx.drawImage(small, 0, 0, wakeCv.width, wakeCv.height);
      if (mask) {
        wctx.globalCompositeOperation = "destination-in";
        wctx.fillStyle = mask;
        wctx.fillRect(0, 0, wakeCv.width, wakeCv.height);
        wctx.globalCompositeOperation = "source-over";
      }
    };

    /* ---------------- simulation ---------------- */
    const addRing = (x: number, y: number, hot = false) => {
      rings.push({ x, y, r: hot ? 6 : 2, max: hot ? Math.min(W * 0.32, 300) : Math.min(W * 0.46, 520), speed: hot ? 340 : 62, seed: ringId++, hot });
      if (rings.length > 14) rings.shift();
    };

    const bite = (t: number) => {
      const [nx, ny] = noseNow();
      mode = "bit";
      modeT = 0;
      bait.alpha = 0;
      const bx = bait.x, by = bait.y;
      for (let i = 0; i < 84; i++) {
        const a = hash(i, 71) * Math.PI * 2;
        const sp = 50 + hash(i, 72) * 330;
        const k = hash(i, 73);
        bits.push({
          x: bx, y: by, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp - 40,
          life: 0, ttl: 0.5 + hash(i, 74) * 0.9, size: k < 0.3 ? 3 : 2,
          c: k < 0.45 ? "#e67350" : k < 0.8 ? "#ece6da" : "#9fc2d8",
        });
      }
      addRing(nx, ny, true);
      addRing(bx, by, true);
      bitEl.textContent = "it bit.";
      void t;
    };

    const step = (dt: number, t: number) => {
      /* who is steering? */
      const control = ptr.inside || t < ptr.until;
      let tx: number, ty: number;
      if (control && mode === "chase" && !reduce) {
        [tx, ty] = baitBounds(ptr.x, ptr.y);
      } else {
        [tx, ty] = idlePos(t);
      }
      if (mode !== "chase") ty = -80;

      /* spring: underdamped, so the bait swings like a pendulum bob */
      const k = mode === "chase" ? 38 : 14;
      const c = mode === "chase" ? 7.2 : 5;
      const sub = Math.max(1, Math.ceil(dt / 0.012));
      const h = dt / sub;
      for (let s = 0; s < sub; s++) {
        bait.vx += ((tx - bait.x) * k - bait.vx * c) * h;
        bait.vy += ((ty - bait.y) * k - bait.vy * c) * h;
        bait.x += bait.vx * h;
        bait.y += bait.vy * h;
      }
      bait.ax += (bait.x - bait.ax) * ease(dt, 2.4);
      const speedB = Math.hypot(bait.vx, bait.vy);

      /* heading and lean */
      const rel = bait.x - cx;
      if (mode === "chase") {
        if (rel > 0.07 * hw) horse.faceT = 1;
        else if (rel < -0.07 * hw) horse.faceT = -1;
      }
      horse.face += (horse.faceT - horse.face) * ease(dt, 5.5);
      const [nx0, ny0] = noseNow();
      const up = ny0 - bait.y;
      const along = Math.abs(bait.x - nx0) + 0.25 * hw;
      const theta = clamp(Math.atan2(mode === "chase" ? up : 0, along), -0.3, 0.3);
      const rotT = -theta * horse.faceT;
      horse.rot += (rotT - horse.rot) * ease(dt, 3);
      const dxT = clamp((bait.x - cx) * 0.05, -0.03 * W, 0.03 * W);
      const dyT = clamp((bait.y - cy) * 0.1, -0.09 * (region.bot - region.top), 0.09 * (region.bot - region.top));
      horse.dx += (dxT - horse.dx) * ease(dt, 1.6);
      horse.dy += (dyT - horse.dy) * ease(dt, 1.6);
      const [nx, ny] = noseNow();
      horse.nx = nx;
      horse.ny = ny;

      /* gait follows distance: it strains harder the closer the bait */
      const dist = Math.hypot(bait.x - nx, bait.y - ny);
      const dn = clamp(dist / (W * 0.55), 0, 1);
      let gTarget = 7.5 + Math.pow(1 - dn, 1.4) * 15.5;
      if (mode === "bit") gTarget = modeT < 0.35 ? 0 : 9;
      gait.speed += (gTarget - gait.speed) * ease(dt, mode === "bit" && modeT < 0.35 ? 18 : 2.6);

      /* the bite */
      const R = 0.07 * hw + 14;
      if (mode === "chase") {
        if (!rearm && dist > R * 2.4) rearm = true;
        const steering = control && !reduce;
        if (steering && rearm && dist < R && speedB < 60 && bait.alpha > 0.9) dwell += dt;
        else dwell = Math.max(0, dwell - dt * 2);
        if (dwell > 1.15) { dwell = 0; rearm = false; bite(t); }
      } else {
        modeT += dt;
        if (mode === "bit" && modeT > 0.5) { mode = "gone"; modeT = 0; }
        else if (mode === "gone" && modeT > 1.7) {
          mode = "chase";
          modeT = 0;
          bait.x = bait.ax = clamp(control ? ptr.x : idlePos(t)[0], 30, W - 30);
          bait.y = -30;
          bait.vx = bait.vy = 0;
          bitEl.textContent = "";
          bait.drop = 1;
        }
      }
      if (mode === "chase") bait.alpha = Math.min(1, bait.alpha + dt * 2.2);
      bait.drop = Math.max(0, bait.drop - dt);

      /* rings: bait is signal */
      ringT += dt;
      const gap = speedB > 90 ? 0.8 : 2.4;
      if (mode === "chase" && bait.alpha > 0.5 && ringT > gap) { ringT = 0; addRing(bait.x, bait.y); }
      for (const r of rings) r.r += r.speed * (1 - 0.55 * (r.r / r.max)) * dt;
      rings = rings.filter((r) => r.r < r.max);

      /* motes the horse disturbs */
      const speedK = clamp(gait.speed / 16, 0.3, 1.5);
      const hcx = cx + horse.dx, hcy = cy + horse.dy;
      const wd = horse.face >= 0 ? -1 : 1;
      for (const m of motes) {
        const dx = m.x - hcx, dy = m.y - hcy;
        const nxn = dx / (hw * 0.55), nyn = dy / (hh * 0.8);
        const d2 = nxn * nxn + nyn * nyn;
        let fx = (m.bvx - m.vx) * 0.6;
        let fy = (m.bvy - m.vy) * 0.6;
        if (d2 < 2.6) {
          const inf = Math.pow(1 - d2 / 2.6, 2) * speedK;
          fx += (wd * 260 + dx * 1.4) * inf;
          fy += (dy * 2.2 - 40) * inf;
        }
        // the bait's signal nudges them outward as rings pass
        m.vx += fx * dt;
        m.vy += fy * dt;
        m.x += m.vx * dt;
        m.y += m.vy * dt;
        m.a += m.spin * dt;
        if (m.x < -60) m.x += W + 120;
        else if (m.x > W + 60) m.x -= W + 120;
        if (m.y < -40) m.y += yMax + 100;
        else if (m.y > yMax + 60) m.y -= yMax + 100;
      }

      /* burst */
      for (const b of bits) {
        b.life += dt;
        b.vx *= 1 - dt * 2.2;
        b.vy = b.vy * (1 - dt * 2.2) + 120 * dt;
        b.x += b.vx * dt;
        b.y += b.vy * dt;
      }
      bits = bits.filter((b) => b.life < b.ttl);

      /* the horse itself */
      const gx = hcx - hw / 2, gy = hcy - hh / 2;
      horseEl.style.transform = `translate3d(${gx.toFixed(1)}px,${gy.toFixed(1)}px,0) rotate(${horse.rot.toFixed(4)}rad) scaleX(${horse.face.toFixed(3)})`;
      if (mode === "bit" && modeT < 0.22) horseEl.style.filter = "brightness(1.9) saturate(0.7)";
      else if (horseEl.style.filter) horseEl.style.filter = "";

      /* caption sits under the nose while it shows */
      if (bitEl.textContent) {
        const show = mode === "bit" || (mode === "gone" && modeT < 1.3);
        bitEl.style.opacity = show ? "1" : "0";
        const bw = bitEl.offsetWidth || 60;
        const lx = clamp(nx - bw - 8, 12, W - bw - 12);
        const ly = clamp(ny + 30, yMin, yMax + 40);
        bitEl.style.transform = `translate(${lx.toFixed(0)}px,${ly.toFixed(0)}px)`;
      }
    };

    /* ---------------- drawing ---------------- */
    const ringDots = (r: Ring, ox: number, oy: number) => {
      const k = r.r / r.max;
      const alpha = Math.pow(1 - k, 1.5) * (r.hot ? 1 : 0.9);
      if (alpha < 0.02) return;
      const n = Math.max(12, Math.floor((Math.PI * 2 * r.r) / 6.5));
      const [cr, cg, cb] = r.hot ? [255, 226, 200] : ramp(0.7 - 0.3 * k);
      B.fillStyle = `rgba(${cr | 0},${cg | 0},${cb | 0},${Math.min(1, alpha * 1.15).toFixed(3)})`;
      B.beginPath();
      const spin = r.seed * 0.7;
      for (let i = 0; i < n; i++) {
        if (hash(i, r.seed) > alpha * 1.25 + 0.12) continue; // dissolves as it spreads
        const a = (i / n) * Math.PI * 2 + spin;
        const x = Math.round((ox + Math.cos(a) * r.r) / 2) * 2;
        const y = Math.round((oy + Math.sin(a) * r.r) / 2) * 2;
        B.rect(x, y, 2, 2);
      }
      B.fill();
    };

    const draw = (t: number) => {
      B.setTransform(1, 0, 0, 1, 0, 0);
      B.clearRect(0, 0, back.width, back.height);
      B.setTransform(dpr, 0, 0, dpr, 0, 0);

      // wake
      if (wakeCv) B.drawImage(wakeCv, 0, 0, W, H);

      // chronophotographic ghosts: earlier plates of the same stride, dissolving behind
      {
        const sgn = horse.face >= 0 ? 1 : -1;
        const hcx = cx + horse.dx, hcy = cy + horse.dy;
        const base = Math.floor(gait.phase);
        const fade = clamp((Math.abs(horse.face) - 0.2) / 0.6, 0, 1);
        for (let k = 4; k >= 1; k--) {
          const idx = GALLOP[(((base - k * 2) % GALLOP.length) + GALLOP.length) % GALLOP.length];
          const cs = CONTOURS[idx];
          const [r, g, bl] = ramp(0.36 + k * 0.1);
          B.save();
          B.fillStyle = `rgba(${r | 0},${g | 0},${bl | 0},${((0.62 - k * 0.1) * fade).toFixed(3)})`;
          B.translate(hcx - sgn * k * hw * 0.2, hcy - k * hh * 0.045 * (0.6 + 0.4 * Math.sin(t * 0.7 + k)));
          B.rotate(horse.rot * (1 - k * 0.12));
          B.scale(horse.face, 1);
          B.beginPath();
          const keep = 0.9 - k * 0.14;
          for (let n = 0; n < cs.length; n += 2) {
            if (hash(cs[n] + k * 31, cs[n + 1]) > keep) continue;
            B.rect(-hw / 2 + ((cs[n] + 0.5) / HORSE_COLS) * hw - 1, -hh / 2 + ((cs[n + 1] + 0.5) / HORSE_ROWS) * hh - 1, 2, 2);
          }
          B.fill();
          B.restore();
        }
      }

      // drifting hairlines, arcs and pixels
      {
        const sp = clamp(gait.speed / 14, 0.4, 1.6);
        for (let cls = 0; cls < 3; cls++) {
          B.strokeStyle = MOTE_CLS[cls];
          B.fillStyle = MOTE_CLS[cls];
          B.lineWidth = 1;
          B.beginPath();
          const dots: Mote[] = [];
          for (const m of motes) {
            if (m.cls !== cls) continue;
            if (m.kind === 2) { dots.push(m); continue; }
            const v = Math.hypot(m.vx, m.vy);
            const ang = v > 14 ? Math.atan2(m.vy, m.vx) : m.a;
            if (m.kind === 0) {
              const l = (m.len * (0.45 + Math.min(1.8, v / 70))) / 2;
              const ca = Math.cos(ang) * l, sa = Math.sin(ang) * l;
              B.moveTo(m.x - ca, m.y - sa);
              B.lineTo(m.x + ca, m.y + sa);
            } else {
              const rad = 6 + m.len * 0.5;
              B.moveTo(m.x + Math.cos(m.a) * rad, m.y + Math.sin(m.a) * rad);
              B.arc(m.x, m.y, rad, m.a, m.a + 0.9 + m.len * 0.02 * sp);
            }
          }
          B.stroke();
          B.beginPath();
          for (const m of dots) B.rect(Math.round(m.x / 2) * 2, Math.round(m.y / 2) * 2, 2, 2);
          B.fill();
        }
      }

      // sonar rings from the bait (and from the nose when it bites)
      for (const r of rings) ringDots(r, r.x, r.y);

      // quiet the art under the text: erase toward the bottom, a scrim made of nothing
      {
        const g = B.createLinearGradient(0, textT - 120, 0, textT + 8);
        g.addColorStop(0, "rgba(0,0,0,0)");
        g.addColorStop(1, "rgba(0,0,0,0.96)");
        B.globalCompositeOperation = "destination-out";
        B.fillStyle = g;
        B.fillRect(0, textT - 120, W, H - textT + 120);
        B.globalCompositeOperation = "source-over";
      }

      /* ---- front: string, key, burst ---- */
      F.setTransform(1, 0, 0, 1, 0, 0);
      F.clearRect(0, 0, front.width, front.height);
      F.setTransform(dpr, 0, 0, dpr, 0, 0);

      const sway = Math.sin(t * 1.3) * 1.6;
      const bx = Math.round((bait.x + sway * 0.3) / bp) * bp;
      const by = Math.round(bait.y / bp) * bp;
      const attachY = by - 7 * bp - bp;
      // the line
      F.strokeStyle = "rgba(236,230,218,0.55)";
      F.lineWidth = 1;
      F.beginPath();
      F.moveTo(bait.ax, -2);
      const bow = clamp(-bait.vx * 0.03, -26, 26);
      F.quadraticCurveTo((bait.ax + bx) / 2 + bow, attachY * 0.55, bx, mode === "chase" ? attachY : by);
      F.stroke();
      // anchor pip at the top edge
      F.fillStyle = "rgba(236,230,218,0.7)";
      F.fillRect(Math.round(bait.ax) - 1, 0, 3, 3);

      if (bait.alpha > 0.02) {
        const pulse = 0.82 + 0.18 * Math.sin(t * 2.1);
        F.globalAlpha = bait.alpha;
        // dithered orb-diamond of light
        const RR = 9;
        F.fillStyle = "#e67350";
        F.beginPath();
        for (let j = -RR; j <= RR; j++) {
          for (let i = -RR; i <= RR; i++) {
            const d = (Math.hypot(i, j) * 0.55 + (Math.abs(i) + Math.abs(j)) * 0.45) / RR;
            if (d >= 1) continue;
            const inten = Math.pow(1 - d, 1.7) * pulse * 1.35;
            const thr = (BAYER8[(j + 16) & 7][(i + 16) & 7] / 64) * 0.8 + 0.06;
            if (inten > thr) F.rect(bx + i * bp - bp / 2, by + j * bp - bp / 2, bp - 0.9, bp - 0.9);
          }
        }
        F.fill();
        // the key, secretly
        const kw = KEY_ROWS[0].length;
        const x0 = bx - (kw * bp) / 2, y0 = by - (KEY_ROWS.length * bp) / 2;
        for (let j = 0; j < KEY_ROWS.length; j++) {
          for (let i = 0; i < kw; i++) {
            if (KEY_ROWS[j][i] !== "o") continue;
            F.fillStyle = j < 3 && i < 5 ? "#ffe4d2" : j < 5 ? "#f09a78" : "#e67350";
            F.fillRect(x0 + i * bp, y0 + j * bp, bp - 0.6, bp - 0.6);
          }
        }
        F.globalAlpha = 1;
      }

      // burst
      for (const b of bits) {
        const a = 1 - b.life / b.ttl;
        F.globalAlpha = a;
        F.fillStyle = b.c;
        F.fillRect(Math.round(b.x / 2) * 2, Math.round(b.y / 2) * 2, b.size, b.size);
      }
      F.globalAlpha = 1;
    };

    /* ---------------- loop ---------------- */
    let raf = 0;
    let last = 0;
    let lastWake = -1e9;
    let visible = true;
    const frame = (ts: number) => {
      raf = 0;
      if (!visible || document.hidden) return;
      const t = ts / 1000;
      const dt = last ? Math.min(0.05, t - last) : 0;
      last = t;
      step(dt, t);
      if (ts - lastWake > 48) { lastWake = ts; paintWake(ts); }
      draw(t);
      raf = requestAnimationFrame(frame);
    };
    const kick = () => {
      if (reduce || raf || !visible || document.hidden) return;
      last = 0;
      raf = requestAnimationFrame(frame);
    };

    const still = () => {
      // A single composed frame: bait fixed ahead of the nose, rings frozen mid-spread.
      const [ix, iy] = idlePos(2.2);
      bait.x = bait.ax = ix;
      bait.y = iy;
      bait.vx = bait.vy = 0;
      gait.phase = 4;
      gait.speed = 0;
      horse.face = horse.faceT = 1;
      horse.dx = (ix - cx) * 0.05;
      horse.dy = clamp((iy - cy) * 0.1, -30, 30);
      horse.rot = 0;
      rings = [];
      [[70, 0.3], [150, 0.5], [250, 0.8]].forEach(([r, m], i) => {
        addRing(ix, iy);
        const ring = rings[rings.length - 1];
        ring.r = r;
        ring.max = r / (1 - m * 0.55) + 120 * (i + 1);
        ring.speed = 0;
      });
      step(0, 2.2);
      paintWake(1800);
      draw(2.2);
    };

    const place = () => {
      layout();
      if (reduce) still();
      else {
        const t = performance.now() / 1000;
        step(0, t);
        paintWake(performance.now());
        draw(t);
      }
    };
    place();
    kick();

    /* ---------------- input ---------------- */
    const nowS = () => performance.now() / 1000;
    const inHero = (e: PointerEvent) => {
      const r = hero.getBoundingClientRect();
      return { in: e.clientY >= r.top && e.clientY <= r.bottom, x: e.clientX - r.left, y: e.clientY - r.top };
    };
    const onMove = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      const p = inHero(e);
      if (!p.in) { if (ptr.inside) { ptr.inside = false; ptr.until = nowS() + 1.2; } return; }
      ptr.inside = true;
      ptr.x = p.x;
      ptr.y = p.y;
    };
    const onDown = (e: PointerEvent) => {
      const p = inHero(e);
      if (!p.in) return;
      const el = e.target as Element | null;
      if (el && el.closest("a,button,input,textarea,select,[role=button]")) return;
      ptr.x = p.x;
      ptr.y = p.y;
      if (e.pointerType === "touch") {
        ptr.inside = false;
        ptr.until = nowS() + 14;
        // let a tap drop the bait from the top again
        bait.y = -30;
        bait.vy = 0;
        bait.x = bait.ax = clamp(p.x, 30, W - 30);
        kick();
      }
    };
    const onLeave = () => { if (ptr.inside) { ptr.inside = false; ptr.until = nowS() + 1.2; } };
    if (!reduce) {
      window.addEventListener("pointermove", onMove, { passive: true });
      window.addEventListener("pointerdown", onDown, { passive: true });
      document.documentElement.addEventListener("pointerleave", onLeave);
    }

    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(() => place()) : null;
    ro?.observe(hero);
    ro?.observe(text);
    const io = typeof IntersectionObserver !== "undefined"
      ? new IntersectionObserver(([e]) => { visible = e?.isIntersecting ?? true; if (visible) kick(); })
      : null;
    io?.observe(hero);
    const onVis = () => kick();
    document.addEventListener("visibilitychange", onVis);

    return () => {
      cancelAnimationFrame(raf);
      raf = 0;
      visible = false;
      ro?.disconnect();
      io?.disconnect();
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerdown", onDown);
      document.documentElement.removeEventListener("pointerleave", onLeave);
    };
  }, [heroRef, navRef, textRef, gait]);

  return (
    <>
      <div className="lp-stage" aria-hidden="true">
        <canvas ref={backRef} className="lp-art" />
        <div ref={horseRef} className="lp-horse">
          <DigitHorse body={0.42} gait={gait} />
        </div>
        <canvas ref={frontRef} className="lp-art" />
      </div>
      <p ref={bitRef} className="lp-bit mono" role="status" aria-live="polite" />
    </>
  );
}
