import { hash } from "./dither";

/**
 * Tiny dot-matrix drawings for the plates: every mark is a lattice of square
 * dots, the same material as the aurora and the digit horse. Pure SVG, no
 * images, no network.
 */

type Dot = [number, number, string];

const C = {
  o: "#ece6da", // cream
  d: "#8f8678", // dim cream
  b: "#9fc2d8", // patina blue
  e: "#e67350", // ember
  h: "#ffd9c0", // ember highlight
};

/** Paint hand-drawn rows: one char per dot, "." is empty. */
function rows(src: string[]): Dot[] {
  const out: Dot[] = [];
  src.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      const ch = row[x] as keyof typeof C;
      if (ch !== (".") && C[ch]) out.push([x, y, C[ch]]);
    }
  });
  return out;
}

function ring(cx: number, cy: number, r: number, color: string, keep = 1, seed = 1, out: Dot[] = []): Dot[] {
  const n = Math.max(8, Math.round(2 * Math.PI * r * 0.9));
  const seen = new Set<string>();
  for (let i = 0; i < n; i++) {
    const a = (i / n) * Math.PI * 2;
    const x = Math.round(cx + Math.cos(a) * r);
    const y = Math.round(cy + Math.sin(a) * r);
    const k = `${x},${y}`;
    if (seen.has(k)) continue;
    seen.add(k);
    if (hash(x * 7 + seed, y * 13) <= keep) out.push([x, y, color]);
  }
  return out;
}

function Lattice({ dots, w, h, className, title }: { dots: Dot[]; w: number; h: number; className?: string; title?: string }) {
  return (
    <svg
      className={className}
      viewBox={`-0.5 -0.5 ${w} ${h}`}
      width="100%"
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      shapeRendering="crispEdges"
      focusable="false"
    >
      {dots.map(([x, y, c], i) => (
        <rect key={i} x={x - 0.36} y={y - 0.36} width={0.72} height={0.72} fill={c} />
      ))}
    </svg>
  );
}

/* ---------- the key: the bait, and the "Arm" glyph ---------- */

export const KEY_ROWS = [
  "..ooooo..",
  ".oo...oo.",
  ".o.....o.",
  ".oo...oo.",
  "..ooooo..",
  "....o....",
  "....o....",
  "....o....",
  "....oo...",
  "....o....",
  "....o....",
  "....ooo..",
  "....o....",
  "....oo...",
];

const ARM: Dot[] = (() => {
  const out: Dot[] = [];
  // key, in ember with a hot edge
  KEY_ROWS.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) if (row[x] === "o") out.push([x + 3, y + 1, y < 2 && x < 5 ? C.h : C.e]);
  });
  ring(7, 8, 7, C.b, 0.34, 3, out);
  return out;
})();

/* ---------- the bite: a pixel burst ---------- */

const BITE: Dot[] = (() => {
  const out: Dot[] = [];
  out.push([7, 7, C.h], [6, 7, C.e], [8, 7, C.e], [7, 6, C.e], [7, 8, C.e]);
  const rays: [number, number][] = [[1, 0], [-1, 0], [0, 1], [0, -1], [1, 1], [-1, 1], [1, -1], [-1, -1]];
  rays.forEach(([dx, dy], k) => {
    const diag = dx !== 0 && dy !== 0;
    const from = diag ? 2 : 3;
    const to = diag ? 5 : 7;
    for (let s = from; s <= to; s++) {
      if (s === from + 2 && k % 2 === 0) continue; // broken rays, like spent sparks
      out.push([7 + dx * s, 7 + dy * s, s > to - 2 ? C.d : C.o]);
    }
  });
  return out;
})();

/* ---------- the name: a chain of processes, the last one lit ---------- */

const NAME: Dot[] = rows([
  "...............",
  "...............",
  "...............",
  "...............",
  "...............",
  "...............",
  "ooo...ooo...eee",
  "ooo.o.ooo.o.eeh",
  "ooo...ooo...eee",
  "...............",
  "...............",
  "...b.b.b.b.b.b.",
  "...............",
  "...............",
  "...............",
]);

/* ---------- the catch: rings closing on a point ---------- */

function closing(cx: number, cy: number, radii: number[], big = false): Dot[] {
  const out: Dot[] = [];
  radii.forEach((r, i) => {
    const t = i / (radii.length - 1 || 1);
    ring(cx, cy, r, t > 0.66 ? C.e : t > 0.33 ? C.o : C.b, 0.95 - t * 0.55 + (big ? 0.05 : 0), i + 2, out);
  });
  out.push([cx, cy, C.h], [cx - 1, cy, C.e], [cx + 1, cy, C.e], [cx, cy - 1, C.e], [cx, cy + 1, C.e]);
  return out;
}

const CATCH: Dot[] = closing(7, 7, [7, 5, 3]);

export const GLYPHS = { arm: ARM, bite: BITE, name: NAME, catch: CATCH } as const;
export type GlyphName = keyof typeof GLYPHS;

export function Glyph({ name, className }: { name: GlyphName; className?: string }) {
  return <Lattice dots={GLYPHS[name]} w={15} h={15} className={className} />;
}

/* ---------- big motifs ---------- */

/** Plate I: a lure cast in a dotted arc, ending in a hook and an ember bead. */
const LURE: Dot[] = (() => {
  const out: Dot[] = [];
  // the arc: from the upper left, over, and down to the hook
  const x0 = 2, y0 = 30, x1 = 74, y1 = 38, peak = 22;
  const N = 86;
  for (let i = 0; i <= N; i++) {
    const t = i / N;
    const x = Math.round(x0 + (x1 - x0) * t);
    const y = Math.round(y0 + (y1 - y0) * t - Math.sin(t * Math.PI) * peak);
    if (i % 2 === 0 || t > 0.86) out.push([x, y, t < 0.5 ? C.d : C.o]);
  }
  // the hook: a J that opens to the left, with a barb
  const hx = x1;
  for (let y = y1 + 1; y <= y1 + 12; y++) out.push([hx, y, C.o]);
  for (let a = 0; a <= 8; a++) {
    const ang = (a / 8) * Math.PI * 1.05;
    out.push([Math.round(hx - 5 + Math.cos(ang) * 5), Math.round(y1 + 12 + Math.sin(ang) * 5), C.o]);
  }
  out.push([hx - 10, y1 + 11, C.o], [hx - 9, y1 + 10, C.o], [hx - 11, y1 + 10, C.o]);
  // ember bead on the barb
  out.push([hx - 8, y1 + 8, C.e], [hx - 7, y1 + 8, C.e], [hx - 8, y1 + 9, C.e], [hx - 7, y1 + 9, C.h]);
  // faint rings where the lure would land
  ring(hx - 7, y1 + 8, 7, C.b, 0.35, 5, out);
  ring(hx - 7, y1 + 8, 12, C.b, 0.2, 6, out);
  return out;
})();

export function LureMotif({ className }: { className?: string }) {
  return <Lattice dots={LURE} w={90} h={64} className={className} />;
}

/** Plate II: rings closing on a point. */
const CLOSING: Dot[] = closing(40, 40, [38, 33, 28, 23, 18, 13, 8, 4], true);

export function CatchMotif({ className }: { className?: string }) {
  return <Lattice dots={CLOSING} w={81} h={81} className={className} />;
}
