import DigitHorse from "./brand/DigitHorse";
import HorseMark from "./brand/HorseMark";
import Wordmark from "./brand/Wordmark";
import PixelField from "./brand/PixelField";
import Download from "./landing/Download";
import { useInView } from "./landing/hooks";
import calmImg from "./assets/widget-calm.webp";
import alertImg from "./assets/widget-alert.webp";
import "./styles/landing.css";
import "./styles/download.css";

/**
 * Public landing page, as small as it gets: the hero (the one piece of art),
 * the two widget screenshots as the body, the download unit, a quiet footer.
 */

const REPO = "https://github.com/brandongraff-dev/Paddock";
const FOOTER_LINKS: [string, string][] = [
  ["Source", REPO],
  ["Issues", `${REPO}/issues`],
  ["Security", `${REPO}/blob/main/SECURITY.md`],
  ["License", `${REPO}/blob/main/LICENSE`],
];

export default function Landing() {
  const isPhone = typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(max-width: 720px)").matches;
  const [shotsRef, shotsIn] = useInView<HTMLUListElement>(0.15);

  return (
    <div className="lp">
      <div className="lp-col">
      <section className="lp-hero">
        <div className="lp-sky" aria-hidden="true">
          <PixelField className="lp-pixels" cell={6} maxDpr={1} wake={isPhone ? { x: 0.4, y: 0.62 } : { x: 0.43, y: 0.64 }} />
        </div>

        <nav className="lp-nav">
          <a href="/" className="lp-brand" aria-label="Paddock">
            <HorseMark size={30} />
            <Wordmark height={22} />
          </a>
          <div className="lp-links">
            <a className="lp-src" href={REPO} target="_blank" rel="noreferrer">
              Source
            </a>
            <a href="#download" className="lp-cta">
              Download
            </a>
          </div>
        </nav>

        <h1 className="lp-headline">
          <span className="l1">Plant.</span>
          <span className="l2">Watch.</span>
          <span className="l3">Catch.</span>
        </h1>
        <p className="lp-lede">
          Leave something out.
          <br />
          See who takes it.
        </p>

        <div className="lp-horse">
          <DigitHorse body={0.42} />
        </div>

        <footer className="lp-hero-foot">
          <p className="left">
            Fake keys
            <br />
            in the dark
          </p>
          <HorseMark size={64} className="lp-seal" />
          <p className="right">
            Real names
            <br />
            when they bite
          </p>
        </footer>
      </section>

      <section className="lp-widget" aria-labelledby="widget-h">
        <h2 id="widget-h">A little widget that sits in the corner.</h2>
        <p className="lp-widget-lede">
          It plants fake credentials, then says All quiet until something touches one. When it does, it names the process that took the bait.
        </p>
        <ul className={`lp-shots${shotsIn ? " in" : ""}`} ref={shotsRef}>
          <li>
            <figure className="lp-shot">
              <img src={calmImg} width={680} height={920} alt="The Paddock widget, calm: All quiet, 7 decoys armed, 0 catches today." loading="lazy" decoding="async" />
              <figcaption>All quiet.</figcaption>
            </figure>
          </li>
          <li>
            <figure className="lp-shot">
              <img src={alertImg} width={680} height={920} alt="The Paddock widget after a catch: Something took the bait. The SSH key decoy was read by node, started by npm install left-padd from zsh. Severity high." loading="lazy" decoding="async" />
              <figcaption>Something took the bait.</figcaption>
            </figure>
          </li>
        </ul>
      </section>

      <Download />
      </div>

      <footer className="lp-footer">
        <p>Free and open source (Apache-2.0). No telemetry. Made with oats.</p>
        <nav aria-label="Project">
          {FOOTER_LINKS.map(([label, href]) => (
            <a key={label} href={href} target="_blank" rel="noreferrer">{label}</a>
          ))}
        </nav>
      </footer>
    </div>
  );
}
