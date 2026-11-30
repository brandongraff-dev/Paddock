// Copy web/dist over ../site, replacing only the files this build owns.
// site/ keeps CNAME, robots.txt, sitemap.xml, _headers, 404.html, brand/, install.*.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, "../dist");
const site = path.resolve(here, "../../site");
if (!fs.existsSync(path.join(dist, "index.html"))) throw new Error("run `npm run build` first");

// First-pass hand-written files that this build supersedes.
for (const f of ["styles.css", "app.js", "caught-sample.svg", "og.svg"]) fs.rmSync(path.join(site, f), { force: true });
// Previous build output (hashed assets) so stale bundles do not pile up.
fs.rmSync(path.join(site, "assets"), { recursive: true, force: true });
fs.rmSync(path.join(site, "plates"), { recursive: true, force: true });

const KEEP = new Set(["CNAME", "robots.txt", "sitemap.xml", "_headers", "404.html", "install.sh", "install.ps1"]);
function copy(src, dst) {
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dst, e.name);
    if (e.isDirectory()) { if (fs.readdirSync(s).some((n) => n !== ".gitkeep")) { fs.mkdirSync(d, { recursive: true }); copy(s, d); } continue; }
    if (e.name === ".gitkeep" || (src === dist && KEEP.has(e.name))) continue;
    fs.copyFileSync(s, d);
  }
}
copy(dist, site);

// The 404 page is static and cannot reference hashed assets, so it gets stable copies of the display font.
const fontSrc = path.resolve(here, "../node_modules/@fontsource-variable/newsreader/files");
fs.mkdirSync(path.join(site, "fonts"), { recursive: true });
for (const [from, to] of [["newsreader-latin-wght-normal.woff2", "newsreader-wght.woff2"], ["newsreader-latin-wght-italic.woff2", "newsreader-wght-italic.woff2"]]) {
  fs.copyFileSync(path.join(fontSrc, from), path.join(site, "fonts", to));
}
console.log("site/ updated from web/dist");
