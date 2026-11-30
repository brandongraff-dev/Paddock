import { Component, useRef, type ReactNode } from "react";
import HorseMark from "./brand/HorseMark";
import Wordmark from "./brand/Wordmark";
import Lure from "./brand/Lure";
import { Glyph, LureMotif, CatchMotif, type GlyphName } from "./brand/glyphs";
import Bait from "./Bait";
import Catch from "./Catch";
import Download from "./Download";
import { REPO, detect } from "./download";
import { useInView } from "./hooks";

const FOOTER_LINKS: [string, string][] = [
  ["Source", REPO],
  ["Issues", `${REPO}/issues`],
  ["Security policy", `${REPO}/blob/main/SECURITY.md`],
  ["Contributing", `${REPO}/blob/main/CONTRIBUTING.md`],
  ["License (Apache-2.0)", `${REPO}/blob/main/LICENSE`],
];

const STEPS: { n: string; w: string; d: string; g: GlyphName; tag?: string }[] = [
  { n: "01", w: "Arm.", d: "Plant decoy keys where thieves look.", g: "arm" },
  { n: "02", w: "Bite.", d: "Anything that reads one trips the wire.", g: "bite" },
  { n: "03", w: "Name.", d: "The process, its parents, its command line.", g: "name" },
  { n: "04", w: "Catch.", d: "A fake localhost lets it keep robbing while Paddock records every move.", g: "catch", tag: "v2, soon" },
];

const SAFE = ["creates only", "never valid", "no telemetry", "local only", "clean disarm"];

/** If the art ever throws, the page (and the headline) still stands. */
class Quiet extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch() { /* the art is optional */ }
  render() { return this.state.failed ? null : this.props.children; }
}

export default function App() {
  const heroRef = useRef<HTMLElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const textRef = useRef<HTMLDivElement>(null);
  const [footRef, footIn] = useInView<HTMLDivElement>(0.35);
  const me = detect();

  return (
    <div className="lp">
      <a className="skip" href="#main">Skip to content</a>
      <div className="lp-col">
        <header className="lp-hero" ref={heroRef}>
          <Quiet>
            <Lure heroRef={heroRef} navRef={navRef} textRef={textRef} />
          </Quiet>

          <nav className="lp-nav" aria-label="Primary" ref={navRef}>
            <a href="#top" className="lp-brand" aria-label="Paddock, top of page">
              <HorseMark size={30} title="" />
              <Wordmark height={22} />
            </a>
            <div className="lp-links">
              <a className="lp-hide-s" href="#how">How</a>
              <a className="lp-hide-s" href={REPO} rel="noreferrer">Source</a>
              <a className="lp-hide-s" href={`${REPO}#readme`} rel="noreferrer">Docs</a>
              <a className="lp-cta" href={me ? me.url : "#download"}>
                Download <span aria-hidden="true">&darr;</span>
              </a>
            </div>
          </nav>

          <div className="lp-text" ref={textRef}>
            <div className="lp-lock">
              <h1 className="lp-head" id="top">
                <span className="l1">Leave something out.</span>
                <span className="l2">See who takes it.</span>
              </h1>
              <p className="lp-sub">
                Paddock plants decoy credentials on your machine and names the process that touches them.
              </p>
            </div>
          </div>
        </header>

        <main id="main">
          <section className="sec pl pl-bait" id="bait" aria-labelledby="bait-h">
            <div className="pl-head">
              <span className="pl-num" role="img" aria-label="Plate one">I</span>
              <h2 id="bait-h">The Bait.</h2>
              <p className="pl-text">
                A believable fake secret, left in the files thieves go looking in. It opens nothing. Anything that reads it has just told you who it is.
              </p>
              <LureMotif className="pl-motif" />
            </div>
            <Bait />
          </section>

          <section className="sec pl pl-catch" id="catch" aria-labelledby="catch-h">
            <div className="pl-head">
              <span className="pl-num" role="img" aria-label="Plate two">II</span>
              <h2 id="catch-h">The Catch.</h2>
              <p className="pl-text">
                The moment a decoy is touched you get the process, the chain that launched it, and exactly what it took.
              </p>
              <CatchMotif className="pl-motif" />
            </div>
            <Catch />
          </section>

          <section className="sec sec-how" id="how" aria-labelledby="how-h">
            <h2 className="sr-only" id="how-h">How it works</h2>
            <ol className="how">
              {STEPS.map((s) => (
                <li key={s.w}>
                  <Glyph name={s.g} className="how-glyph" />
                  <span className="mono n">
                    {s.n}
                    {s.tag ? <em>{s.tag}</em> : null}
                  </span>
                  <b>{s.w}</b>
                  <span className="d">{s.d}</span>
                </li>
              ))}
            </ol>
          </section>

          <section className="sec sec-dl" id="download" aria-labelledby="dl-h">
            <div className="dl-head">
              <h2 id="dl-h">Take it home.</h2>
              <ul className="safe mono" aria-label="Safe by design">
                {SAFE.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
              <p className="safe-note">One honest caveat: naming the process needs root (or Administrator on Windows).</p>
            </div>
            <Download />
          </section>
        </main>
      </div>

      <footer className="lp-footer">
        <div className="lp-footer-in">
          <nav className="lp-footer-links" aria-label="Project">
            {FOOTER_LINKS.map(([label, href]) => (
              <a key={label} href={href} rel="noreferrer">{label}</a>
            ))}
          </nav>
          <p className="lp-footer-tag">Free. No telemetry. Made with oats.</p>
        </div>
        <div className={`lp-footer-mark${footIn ? " in" : ""}`} ref={footRef} aria-hidden="true">
          <Wordmark fluid shimmer deep />
        </div>
        <div className="lp-footer-grain" aria-hidden="true" />
      </footer>
    </div>
  );
}
