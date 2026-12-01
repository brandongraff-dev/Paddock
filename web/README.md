# Paddock site (web/)

The landing page for openpaddock.dev. One page, Vite + React 18 + TypeScript, plain CSS. It is the
original Paddock landing page (serif staggered headline, the horse of drifting digits with its
pixel-aurora wake, ground track and hoof dust, framed column, dither rule, product showcase, how it
works, principles, FAQ and the cliff footer), with the copy changed for the decoy-credential tripwire.

No router, no runtime network calls, no telemetry: fonts and images are bundled, and the only
external URLs are plain links (GitHub, release downloads).

    npm install
    npm run dev          # http://127.0.0.1:3000
    npm run build        # type-check + build to web/dist
    npm run build:site   # build, then copy web/dist into ../site (what gets deployed)

`build:site` replaces only what the build owns (index.html, assets/, fonts/, favicons, og.png,
cliff-final.webp). `site/` keeps CNAME, robots.txt, sitemap.xml, _headers, 404.html, brand/ and
install.sh / install.ps1. Paths are absolute from the domain root (`/assets/...`).

## Where things are

- `src/Landing.tsx`: the page. Nav, hero copy (`Plant. Watch. Catch.`), the four principles and the footer links live here.
- `src/landing/download.ts`: release asset names (`.../releases/latest/download/<asset>`), the install one-liners, OS detection and the clipboard helper.
- `src/landing/CtaBox.tsx`: the Download strip and footer box (detected build, other platforms, copyable one-liners).
- `src/landing/Showcase.tsx`: the two animated product windows. Every name, path and time in them is demo data.
- `src/landing/HowItWorks.tsx`, `faqData.ts`: the four steps and the FAQ.
- `src/brand/`: `DigitHorse` + `horseFrames` (the Muybridge gallop), `PixelField` (the ImageData aurora, lookup tables, pauses when hidden), `GallopTrail` (ground track and capped hoof-dust canvas), `DitherRule`, `FooterScene` (+ `public/cliff-final.webp`), `HorseMark`, `Wordmark`, `PixelSprite`.
- `src/styles/`: `tokens.css` (the Daguerreotype palette), `base.css` (reset and the glass panel/stat tile the showcase uses), `landing.css`, `showcase.css`, `how.css`.
- `public/og.png`: 1200 x 630 social card, a capture of the hero.
- `site/404.html` is hand-written and static; `build:site` also copies a stable font file to `site/fonts/` for it.

## Motion

Everything animated respects `prefers-reduced-motion` (the headline rise, the horse freezes on one
frame, the footer "o" drop, the showcase and how-it-works reveals). The aurora and the horse pause
when the tab is hidden.
