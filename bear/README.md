# Paddock bear: "quiet hours" scene + footer

A flat raster brought to life with web-native tricks. Vanilla JS/CSS, no dependencies, no CDN, no telemetry.
`source-scene.webp` is the untouched original; everything the site loads lives in `assets/`.

    python3 -m http.server 8000   # run inside bear/, open http://localhost:8000/ and /footer/footer.html

## Files

| path | what |
| --- | --- |
| `index.html`, `app.css`, `app.js` | the full-bleed page (wordmark, tagline, scene) |
| `footer/footer.html`, `footer.css`, `footer.js` | footer strip demo + `mountBearFooter()` |
| `assets/scene.webp` | the scene, 1672x941, q86 (~275 KB) |
| `assets/plate.webp` | RGBA patch: the moving parts (head, rod, flag, steam, fishing line) painted out of the sky (~20 KB) |
| `assets/aurora-a.webp`, `aurora-b.webp` | tiny 418x130 glow sprites, upscaled by the browser to give a soft aurora shimmer (~10 KB each) |
| `src/` | readable sources; `./build.sh` concatenates them into `app.js`, `app.css`, `footer/footer.*` |

## Dropping the footer into the React site

1. Copy `assets/` somewhere static (e.g. `public/bear/`) and `footer/footer.{js,css}` next to your app (or import them).
2. Load the CSS once (`import './footer.css'` or a `<link>`), then mount in an effect:

```jsx
import { useEffect, useRef } from 'react';
import './bear/footer.css';
import './bear/footer.js';           // sets window.mountBearFooter (also: require() returns { mountBearFooter })

export function BearFooter() {
  const strip = useRef(null);
  useEffect(() => {
    const bear = window.mountBearFooter(strip.current, { src: '/bear/scene.webp' });
    return () => bear.destroy();     // disconnects observers, stops the rAF loop
  }, []);
  return (
    <footer className="bear-footer">
      <div className="bear-footer__strip" ref={strip} />
      <div className="bear-footer__row">
        <nav aria-label="Project links">
          <a href="https://github.com/brandongraff-dev/Paddock">Source</a>
          <a href="https://github.com/brandongraff-dev/Paddock/issues">Issues</a>
          <a href="https://github.com/brandongraff-dev/Paddock/blob/main/LICENSE">License (Apache-2.0)</a>
        </nav>
        <p>Free. No telemetry. Made with oats.</p>
      </div>
    </footer>
  );
}
```

`mountBearFooter(el, { src, plate?, caption?, auto?, focusX? })` returns `{ bite(), destroy() }`.
`plate` and the two aurora sprites are looked up next to `src` (`plate.webp`, `aurora-a.webp`, `aurora-b.webp`) unless given
(`plate:` option; `auroraA/auroraB` options exist on the underlying `mountBearScene`). `auto: false` turns off the random bites.
The container must have a height; `footer.css` gives `.bear-footer__strip` one.

### CSS variables (set on `.bear-footer`)

- `--bear-bg` (default `#0b0a09`): page colour the strip fades into. Set it to your page background.
- `--bear-h` (default `clamp(330px, 29.3vw, 440px)`, 320px under 700px wide): strip height.
- `--bear-fg` (default `#ece6da`): link/caption colour.
- `--bs-cap-bottom` on the strip: where the "something took the bait." caption sits.

The strip is capped at 1500px wide and fades out at its left/right edges on wider screens.

## Behaviour notes

- One `requestAnimationFrame` loop; paused when the tab is hidden or the scene is off screen (IntersectionObserver).
- `prefers-reduced-motion: reduce`: no loop at all. A bite becomes a static pose change (flag up, line taut, caption) for 5 s.
- The hole is a real `<button class="bs-hot">` with an `aria-label`, visible `:focus-visible` ring, Enter/Space/click all trigger the bite. A random bite also happens every 25 to 60 s.
- Canvas DPR is capped at 1.5, snow count scales with area (about 44 to 130 flakes).
- Re-making assets: the cut-out polygons live in `src/data.js` (generated from hand-traced outlines, grown 2px and simplified).
