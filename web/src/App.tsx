import { Fragment } from "react";
import DigitHorse from "./brand/DigitHorse";
import HorseMark from "./brand/HorseMark";
import Wordmark from "./brand/Wordmark";
import PixelField from "./brand/PixelField";
import GallopTrail from "./brand/GallopTrail";
import DitherRule from "./brand/DitherRule";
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

const STEPS: [string, string, string][] = [
  ["01", "Arm.", "Plant decoy keys where thieves look."],
  ["02", "Bite.", "Anything that reads one trips the wire."],
  ["03", "Name.", "The process, its parents, its command line."],
  ["04", "Catch.", "A fake localhost lets it keep robbing while Paddock records every move."],
];

const SAFE = ["creates only", "never valid", "no telemetry", "local only", "clean disarm"];

export default function App() {
  const isPhone = window.matchMedia("(max-width: 720px)").matches;
  const [footRef, footIn] = useInView<HTMLDivElement>(0.35);
  const me = detect();

  return (
    <div className="lp">
      <a className="skip" href="#main">Skip to content</a>
      <div className="lp-col">
        <header className="lp-hero">
          <div className="lp-sky" aria-hidden="true">
            <PixelField className="lp-pixels" cell={6} maxDpr={1} wake={isPhone ? { x: 0.4, y: 0.62 } : { x: 0.43, y: 0.64 }} />
          </div>

          <nav className="lp-nav" aria-label="Primary">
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

          <h1 className="lp-headline" id="top">
            <span className="l1">Leave something out.</span>
            <span className="l2">See who</span>
            <span className="l3">takes it.</span>
          </h1>
          <p className="lp-sub">
            Paddock plants decoy credentials on your machine and names the process that touches them.
          </p>

          <div className="lp-horse" aria-hidden="true">
            <GallopTrail className="lp-trail" />
            <DigitHorse body={0.42} />
          </div>

          <div className="lp-hero-foot">
            <p className="left">
              Fake keys
              <br />
              in the dark.
            </p>
            <HorseMark size={64} className="lp-seal" title="" />
            <p className="right">
              Real names
              <br />
              when they bite.
            </p>
          </div>
        </header>

        <main id="main">
          <section className="sec sec-bait" id="bait" aria-labelledby="bait-h">
            <div className="sec-head">
              <span className="eyebrow mono">Plate I</span>
              <h2 id="bait-h">The Bait.</h2>
              <p>
                A believable fake secret, left in the files thieves go looking in. It opens nothing. Anything that reads it has just told you who it is.
              </p>
            </div>
            <Bait />
          </section>

          <DitherRule className="rule" />

          <section className="sec sec-catch" id="catch" aria-labelledby="catch-h">
            <div className="sec-head">
              <span className="eyebrow mono">Plate II</span>
              <h2 id="catch-h">The Catch.</h2>
              <p>
                The moment a decoy is touched you get the process, the chain that launched it, and exactly what it took.
              </p>
            </div>
            <Catch />
          </section>

          <section className="sec sec-how" id="how" aria-labelledby="how-h">
            <h2 className="sr-only" id="how-h">How it works</h2>
            <ol className="how">
              {STEPS.map(([n, w, d]) => (
                <li key={w}>
                  <span className="mono n">{n}</span>
                  <b>{w}</b>
                  <span className="d">{d}</span>
                </li>
              ))}
            </ol>
          </section>

          <section className="sec sec-safe" aria-label="Safe by design">
            <p className="safe-line mono">
              {SAFE.map((s, i) => (
                <Fragment key={s}>
                  <span>{s}</span>
                  {i < SAFE.length - 1 ? <i aria-hidden="true"> &middot; </i> : null}
                </Fragment>
              ))}
            </p>
            <DitherRule className="rule" rows={6} />
            <p className="safe-note">
              One honest caveat: naming the process needs root (or Administrator on Windows).
            </p>
          </section>

          <section className="sec sec-dl" id="download" aria-labelledby="dl-h">
            <h2 id="dl-h">Take it home.</h2>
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
