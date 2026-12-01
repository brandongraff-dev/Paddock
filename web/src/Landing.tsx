import DigitHorse from "./brand/DigitHorse";
import HorseMark from "./brand/HorseMark";
import Wordmark from "./brand/Wordmark";
import PixelField from "./brand/PixelField";
import FooterScene from "./brand/FooterScene";
import GallopTrail from "./brand/GallopTrail";
import DitherRule from "./brand/DitherRule";
import Download from "./landing/Download";
import Faq from "./landing/Faq";
import Showcase from "./landing/Showcase";
import HowItWorks from "./landing/HowItWorks";
import { useInView } from "./landing/hooks";
import "./styles/landing.css";
import "./styles/download.css";

/**
 * Public landing page. Old-plate photography meets an instrument panel:
 * a smoky sky that breaks into pixel blocks, a staggered serif headline,
 * and Muybridge's gallop redrawn as drifting digits.
 */

const REPO = "https://github.com/brandongraff-dev/Paddock";
const FOOTER_LINKS: { title: string; links: [string, string][] }[] = [
  { title: "Product", links: [["How it works", "#how"], ["Principles", "#principles"], ["FAQ", "#faq"], ["Download", "#download"]] },
  { title: "Project", links: [["Source", REPO], ["Docs", `${REPO}#readme`], ["Issues", `${REPO}/issues`], ["Contributing", `${REPO}/blob/main/CONTRIBUTING.md`]] },
  { title: "Security", links: [["Security policy", `${REPO}/blob/main/SECURITY.md`], ["Report a vulnerability", `${REPO}/security/advisories/new`], ["Code of conduct", `${REPO}/blob/main/CODE_OF_CONDUCT.md`]] },
];

const RULES = [
  ["Creates only", "Never edits or deletes a file that already exists. It only adds its own."],
  ["Never valid", "Decoys are random and work nowhere. Nothing it plants can open a real door."],
  ["No telemetry", "Nothing leaves the machine unless you set a webhook yourself."],
  ["Clean disarm", "Removes exactly what it planted, and nothing else."],
];

export default function Landing() {
  const isPhone = typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(max-width: 720px)").matches;
  const [megaRef, megaIn] = useInView<HTMLDivElement>(0.6);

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
            <a href="#product">Product</a>
            <a href="#how">How</a>
            <a href="#principles">Principles</a>
            <a href={`${REPO}#readme`} target="_blank" rel="noreferrer">
              Docs
            </a>
            <a className="lp-stars" href={REPO} target="_blank" rel="noreferrer" aria-label="Paddock on GitHub">
              <svg width="20" height="20" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
              </svg>
              <span>GitHub</span>
            </a>
            <a href="#download" className="lp-cta">
              Download <span aria-hidden="true">↓</span>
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
          <GallopTrail className="lp-trail" />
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

      <DitherRule className="lp-rule-dither" />
      <Showcase />
      <HowItWorks />


      <section className="lp-principles" id="principles">
        <div className="lp-section-head">
          <span className="lp-eyebrow mono">Hard rules · enforced in code</span>
          <h2>A tripwire, not a trap door.</h2>
        </div>
        <div className="lp-rules">
          {RULES.map(([t, d]) => (
            <div className="lp-rule" key={t}>
              <h4>{t}</h4>
              <p>{d}</p>
            </div>
          ))}
        </div>
      </section>


      <Faq />
      <Download />
      </div>

      <footer className="lp-footer">
        <FooterScene className="lp-footer-px" />
        <div className="lp-footer-in">
          <div className="lp-footer-cta">
            <h2>Leave something out.</h2>
            <div className="cta cta-footer">
              <div className="cta-pill">
                <span className="cta-file mono">Windows · macOS · Linux</span>
                <a href="#download">Download</a>
              </div>
            </div>
          </div>
          <div className="lp-footer-grid">
            <div className="lp-footer-brand" ref={megaRef}>
              <div className={`lp-footer-logo${megaIn ? " in" : ""}`}>
                <HorseMark size={34} />
                <Wordmark height={30} shimmer />
              </div>
              <p>Leave something out. See who takes it.</p>
            </div>
            {FOOTER_LINKS.map((col) => (
              <nav key={col.title} aria-label={col.title}>
                <h5>{col.title}</h5>
                {col.links.map(([label, href]) => (
                  <a key={label} href={href} {...(href.startsWith("http") ? { target: "_blank", rel: "noreferrer" } : {})}>{label}</a>
                ))}
              </nav>
            ))}
          </div>
          <p className="lp-footer-fine">Free. No telemetry. Made with oats.</p>
        </div>
      </footer>
    </div>
  );
}
