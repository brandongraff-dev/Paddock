/** Shared dot-matrix helpers: the aurora colour ramp, hashing, value noise, Bayer thresholds. */

export type RGB = [number, number, number];

export const BAYER8 = [
  [0, 32, 8, 40, 2, 34, 10, 42],
  [48, 16, 56, 24, 50, 18, 58, 26],
  [12, 44, 4, 36, 14, 46, 6, 38],
  [60, 28, 52, 20, 62, 30, 54, 22],
  [3, 35, 11, 43, 1, 33, 9, 41],
  [51, 19, 59, 27, 49, 17, 57, 25],
  [15, 47, 7, 39, 13, 45, 5, 37],
  [63, 31, 55, 23, 61, 29, 53, 21],
];

/** Colour ramp: dark, patina blue, pale cream, ember, dark. */
const RAMP: { at: number; c: RGB }[] = [
  { at: 0.0, c: [18, 16, 14] },
  { at: 0.18, c: [48, 82, 108] },
  { at: 0.34, c: [95, 135, 160] },
  { at: 0.46, c: [182, 211, 227] },
  { at: 0.54, c: [236, 222, 196] },
  { at: 0.64, c: [233, 160, 110] },
  { at: 0.78, c: [213, 73, 60] },
  { at: 0.92, c: [92, 28, 22] },
  { at: 1.0, c: [18, 16, 14] },
];

export function ramp(t: number): RGB {
  if (t <= 0) return RAMP[0].c;
  for (let i = 1; i < RAMP.length; i++) {
    if (t <= RAMP[i].at) {
      const a = RAMP[i - 1];
      const b = RAMP[i];
      const k = (t - a.at) / (b.at - a.at);
      return [a.c[0] + (b.c[0] - a.c[0]) * k, a.c[1] + (b.c[1] - a.c[1]) * k, a.c[2] + (b.c[2] - a.c[2]) * k];
    }
  }
  return RAMP[RAMP.length - 1].c;
}

/** Cheap deterministic hash to [0,1). */
export function hash(x: number, y: number): number {
  let h = (x * 374761393 + y * 668265263) | 0;
  h = (h ^ (h >>> 13)) * 1274126177;
  return (((h ^ (h >>> 16)) >>> 0) % 100000) / 100000;
}

const NZ = new Float32Array(256 * 256);
for (let y = 0; y < 256; y++) for (let x = 0; x < 256; x++) NZ[y * 256 + x] = hash(x, y);

/** Smooth value noise. */
export function vnoise(x: number, y: number): number {
  const xi = Math.floor(x);
  const yi = Math.floor(y);
  const xf = x - xi;
  const yf = y - yi;
  const u = xf * xf * (3 - 2 * xf);
  const v = yf * yf * (3 - 2 * yf);
  const x0 = xi & 255, x1 = (xi + 1) & 255, y0 = (yi & 255) * 256, y1 = ((yi + 1) & 255) * 256;
  const a = NZ[y0 + x0];
  const b = NZ[y0 + x1];
  const c = NZ[y1 + x0];
  const d = NZ[y1 + x1];
  return a + (b - a) * u + (c - a) * v + (a - b - c + d) * u * v;
}

/** The ramp sampled once into a table of 1024 rgb triplets. */
export const LUT = new Uint8Array(1024 * 3);
for (let i = 0; i < 1024; i++) {
  const [r, g, b] = ramp(i / 1023);
  LUT[i * 3] = r;
  LUT[i * 3 + 1] = g;
  LUT[i * 3 + 2] = b;
}
