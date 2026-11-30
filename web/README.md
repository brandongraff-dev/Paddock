# Paddock site (web/)

The landing page for openpaddock.dev. One page, Vite + React 18 + TypeScript, plain CSS.
No router, no runtime network calls, no telemetry: fonts are bundled, the only external
URLs are plain links (GitHub, release downloads).

    npm install
    npm run dev          # http://127.0.0.1:3000
    npm run build        # type-check + build to web/dist
    npm run build:site   # build, then copy web/dist into ../site (what gets deployed)

`build:site` replaces only what the build owns (index.html, assets/, favicons, og.png,
plates/). `site/` keeps CNAME, robots.txt, sitemap.xml, _headers, 404.html, brand/ and
install.sh / install.ps1. Paths are absolute from the domain root (`/assets/...`).

## Replacing the Plate II placeholder with a real screenshot

Plate II ("The Catch") currently shows a drawn stand-in (labelled "sample") because no real
dashboard screenshot exists yet. To swap it:

1. Trigger a catch: `paddock test`, then open the dashboard with `paddock ui`.
2. Screenshot the catch card (about 1600 x 1000, PNG, dark theme).
3. Save it as `web/public/plates/catch.png`.
4. `npm run build:site`.

Nothing else to edit: `vite.config.ts` checks for that file at build time and, when present,
the `<figure>` renders `<img src="/plates/catch.png">` instead of the fallback (and the
placeholder code is dead-stripped). Adjust the `alt` text in `src/Catch.tsx` to match.

## Other files you may touch

- `src/download.ts`: release asset names (`.../releases/latest/download/<asset>`) and the install one-liners.
- `src/Bait.tsx`: the decoy `.env` and the "CAUGHT" slip. Everything it shows is read from the visitor's own browser and never sent anywhere.
- `public/og.png`: 1200 x 630 social card (a capture of the hero).
- `src/brand/Lure.tsx`: the hero art (bait on a hairline, the chase, aurora wake, rings, the bite). `DigitHorse.tsx` is the Muybridge horse; `horseFrames.ts` its frames. `glyphs.tsx` holds the dot-matrix plate motifs; `dither.ts` the shared ramp and hashing.
- `site/404.html` is hand-written and static; `build:site` also copies stable font files to `site/fonts/` for it.
