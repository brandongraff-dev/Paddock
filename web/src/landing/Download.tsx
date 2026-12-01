import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { BUILDS, ONE_LINERS, RELEASES, WINDOWS_ZIP, copyText, detect, refine, urlFor, type Build, type Platform } from "./download";

const REPO = "https://github.com/brandongraff-dev/Paddock";
const CHECKSUMS = "https://github.com/brandongraff-dev/Paddock/releases/latest/download/sha256sums.txt";
const SOURCE_CMD = `git clone ${REPO}.git\ncd Paddock && go build ./cmd/paddock`;

type Os = "windows" | "mac" | "linux";
const OSES: { id: Os; name: string }[] = [
  { id: "windows", name: "Windows" },
  { id: "mac", name: "macOS" },
  { id: "linux", name: "Linux" },
];
const osOf = (p: Platform | null): Os => (p === "windows" ? "windows" : p?.startsWith("mac") ? "mac" : p?.startsWith("linux") ? "linux" : "windows");
const build = (id: Platform) => BUILDS.find((b) => b.id === id) as Build;

const NEXT: Record<Os, string> = {
  windows: "Double-click. Allow the prompt once. A little widget appears.",
  mac: "Run paddock arm, then paddock test.",
  linux: "Run paddock arm, then paddock test.",
};
const ONE_LINER: Record<Os, (typeof ONE_LINERS)[number]> = { windows: ONE_LINERS[1], mac: ONE_LINERS[0], linux: ONE_LINERS[0] };

function CopyRow({ text, label, multiline }: { text: string; label: string; multiline?: boolean }) {
  const [state, setState] = useState<"idle" | "ok" | "fail">("idle");
  const timer = useRef<number>();
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const go = async () => {
    setState((await copyText(text)) ? "ok" : "fail");
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState("idle"), 1800);
  };
  return (
    <div className={`dl-copy${multiline ? " multi" : ""}`}>
      {multiline ? <pre><code>{text}</code></pre> : <code>{text}</code>}
      <button type="button" onClick={go} aria-label={`Copy ${label}`}>
        <span aria-hidden="true">{state === "ok" ? "Copied" : state === "fail" ? "Select and copy" : "Copy"}</span>
        <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
          {state === "ok" ? <path d="M3 8.5l3.2 3L13 4.5" /> : (<><rect x="5.5" y="5.5" width="8" height="8" rx="1.8" /><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" /></>)}
        </svg>
        <span className="sr-only" role="status">{state === "ok" ? "Copied to clipboard" : state === "fail" ? "Copy failed, select the text and copy it" : ""}</span>
      </button>
    </div>
  );
}

/** The dedicated download section: widget strip, OS tabs, install one-liners, checksums, source. */
export default function Download() {
  const guess = detect();
  const [os, setOs] = useState<Os>(osOf(guess));
  const [mac, setMac] = useState<Platform>(guess === "mac-intel" ? "mac-intel" : "mac-arm");
  const [linux, setLinux] = useState<Platform>(guess === "linux-arm" ? "linux-arm" : "linux-x64");
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    if (!guess) return;
    let live = true;
    refine(guess).then((p) => {
      if (!live) return;
      if (p.startsWith("mac")) setMac(p);
      if (p.startsWith("linux")) setLinux(p);
    });
    return () => { live = false; };
  }, [guess]);

  const onKey = (e: KeyboardEvent, i: number) => {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    const j = e.key === "Home" ? 0 : e.key === "End" ? OSES.length - 1 : d ? (i + d + OSES.length) % OSES.length : -1;
    if (j < 0) return;
    e.preventDefault();
    setOs(OSES[j].id);
    tabs.current[j]?.focus();
  };

  const primary: Build = os === "windows" ? build("windows") : os === "mac" ? build(mac) : build(linux);
  const alts: Build[] =
    os === "windows" ? [WINDOWS_ZIP]
    : os === "mac" ? BUILDS.filter((b) => b.id.startsWith("mac") && b.id !== mac)
    : BUILDS.filter((b) => b.id.startsWith("linux") && b.id !== linux);
  const size = os === "windows" ? "about 9 MB" : "about 8 MB";
  const oneLiner = ONE_LINER[os];

  return (
    <section className="lp-download" id="download" aria-labelledby="dl-h">
      <div className="lp-section-head">
        <span className="lp-eyebrow mono">Download</span>
        <h2 id="dl-h">Take it home.</h2>
        <p className="dl-sub">Free, open source, no telemetry.</p>
      </div>

      <div className="dl-widget">
        <p>
          <strong>Meet the widget.</strong> It sits quietly on your desktop, says <em>All quiet</em> until something touches a decoy, then names the process.
        </p>
        <div className="dl-shots">
          <img src="/widget-calm.webp" width="340" height="460" loading="lazy" decoding="async" alt="The Paddock widget at rest: a galloping horse of pixels, the words All quiet, 7 decoys armed, 0 catches today, and Test, Pause and Dashboard buttons." />
          <img src="/widget-catch.webp" width="340" height="460" loading="lazy" decoding="async" alt="The widget's last-catch sheet: when, which decoy (an SSH key), severity High, and the process chain zsh, npm install, node." />
        </div>
      </div>

      <div className="dl-card">
        <div className="dl-tabs" role="tablist" aria-label="Operating system">
          {OSES.map((o, i) => (
            <button
              key={o.id}
              ref={(el) => { tabs.current[i] = el; }}
              type="button"
              role="tab"
              id={`dl-tab-${o.id}`}
              aria-selected={os === o.id}
              aria-controls="dl-panel"
              tabIndex={os === o.id ? 0 : -1}
              onClick={() => setOs(o.id)}
              onKeyDown={(e) => onKey(e, i)}
            >
              {o.name}
            </button>
          ))}
        </div>

        <div className="dl-panel" id="dl-panel" role="tabpanel" aria-labelledby={`dl-tab-${os}`}>
          <div className="dl-main">
            <div className="cta-pill">
              <span className="cta-file mono">{primary.asset}</span>
              <a href={urlFor(primary)}>Download for {primary.os}</a>
            </div>
            <p className="dl-size">{primary.label} · {size}</p>
            <p className="dl-next"><span className="mono">What happens next</span>{NEXT[os]}</p>
            <p className="dl-alts">
              Also:{" "}
              {alts.map((b, i) => (
                <span key={b.asset}>{i > 0 && " · "}<a className="cta-link" href={urlFor(b)}>{b.label}</a></span>
              ))}
            </p>
          </div>

          <div className="dl-side">
            <span className="mono">Or install from a terminal</span>
            <CopyRow text={oneLiner.cmd} label={`${oneLiner.label} install command`} />
            <p className="dl-links">
              <a href={CHECKSUMS}>SHA-256 checksums</a>
              <span aria-hidden="true">·</span>
              <a href={RELEASES.replace("/latest", "")} target="_blank" rel="noreferrer">All releases</a>
            </p>
            <span className="mono">Build from source</span>
            <CopyRow text={SOURCE_CMD} label="build from source commands" multiline />
          </div>
        </div>
      </div>

      <p className="dl-heads">
        <strong>Heads up.</strong> Paddock needs admin or root so it can name the process that touched a decoy. The Windows build is not code-signed yet, so SmartScreen will show a warning: click <em>More info</em>, then <em>Run anyway</em>. Prefer to check first? Compare the file against the SHA-256 checksums above.
      </p>
    </section>
  );
}
