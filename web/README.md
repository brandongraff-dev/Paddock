# Paddock site (web/)

The page for openpaddock.dev, kept as small as it gets. One page, Vite + React 18 + TypeScript, plain CSS.
Top to bottom: nav (wordmark, Source, Download), the hero (serif staggered headline, the horse of
drifting digits with its pixel-aurora wake), the body (the two widget screenshots, calm and caught,
with a heading and one paragraph), the download unit, and the footer: the original pixel cliff scene (rider on horseback) with link columns and the giant wordmark whose "o" drops in.

No router, no runtime network calls, no telemetry: fonts and images are bundled, and the only
external URLs are plain links (GitHub, release downloads).

    npm install
    npm run dev          # http://127.0.0.1:3000
    npm run build        # type-check + build to web/dist
    npm run build:site   # build, then copy web/dist into ../site (what gets deployed)

`build:site` replaces only what the build owns (index.html, assets/, fonts/, favicons, og.png,
og.png). `site/` keeps CNAME, robots.txt, sitemap.xml, _headers, 404.html, brand/ and
install.sh / install.ps1. Paths are absolute from the domain root (`/assets/...`).

## Where things are

- `src/Landing.tsx`: the whole page. Nav, hero copy (`Plant. Watch. Catch.`) and the widget section.
- `src/assets/widget-calm.webp`, `widget-alert.webp`: the two widget screenshots (680 x 920, shown at 400 CSS px, so about 1.7x). Re-export them from the widget at 2x and replace the files to update.
- `src/landing/download.ts`: release asset names (`.../releases/latest/download/<asset>`), the install one-liners, OS detection and the clipboard helper.
- `src/landing/Download.tsx`: the compact Apple-style download unit (detected build, Other platforms menu, copy install command).
- `src/brand/FooterScene.tsx` (+ `PixelSprite.tsx`, `spriteData.ts`, `public/cliff-final.webp`): the footer scene. The "o" drop is `.wm-o` / `wm-drop` in `landing.css`, triggered by `useInView` on the footer brand block.
- `src/landing/hooks.ts`: `useInView`, used for the screenshots' entrance fade.
- `src/brand/`: `DigitHorse` + `horseFrames` (the Muybridge gallop), `PixelField` (the ImageData aurora, lookup tables, pauses when hidden), `HorseMark`, `Wordmark`.
- `src/styles/`: `tokens.css` (the Daguerreotype palette), `base.css` (reset and bundled latin fonts), `landing.css`, `download.css`.
- `public/og.png`: 1200 x 630 social card, a capture of the hero.
- `site/404.html` is hand-written and static; `build:site` also copies a stable font file to `site/fonts/` for it.

## Motion

Everything animated respects `prefers-reduced-motion` (the headline rise, the horse freezes on one
frame, the screenshots' fade-in). The aurora and the horse pause
when the tab is hidden.
