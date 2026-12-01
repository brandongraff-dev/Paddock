import { useEffect, useRef, useState } from "react";
import HorseMark from "../brand/HorseMark";
import { BUILDS, ONE_LINERS, RELEASES, WINDOWS_ZIP, copyText, detect, refine, urlFor, type Build, type Platform } from "./download";

const CHECKSUMS = "https://github.com/brandongraff-dev/Paddock/releases/latest/download/sha256sums.txt";
const ALL_RELEASES = RELEASES.replace("/latest", "");

const build = (id: Platform) => BUILDS.find((b) => b.id === id) as Build;
const sizeOf = (b: Build) => (b.id === "windows" ? "about 9 MB" : "about 8 MB");
/** Every build, in menu order, with the portable Windows zip after the installer. */
const ALL: Build[] = [BUILDS[0], WINDOWS_ZIP, ...BUILDS.slice(1)];

/** One compact unit: app tile, name, caption, a single button, a few quiet links. */
export default function Download() {
  const guess = detect();
  const [plat, setPlat] = useState<Platform>(guess ?? "windows");
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState<"idle" | "ok" | "fail">("idle");
  const timer = useRef<number>();
  const menuRef = useRef<HTMLDivElement>(null);
  const toggleRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!guess) return;
    let live = true;
    refine(guess).then((p) => live && setPlat(p));
    return () => { live = false; };
  }, [guess]);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent | TouchEvent) => {
      if (!menuRef.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setOpen(false); toggleRef.current?.focus(); }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        const items = Array.from(menuRef.current?.querySelectorAll<HTMLAnchorElement>("a") ?? []);
        if (!items.length) return;
        e.preventDefault();
        const i = items.indexOf(document.activeElement as HTMLAnchorElement);
        const j = e.key === "ArrowDown" ? (i + 1) % items.length : (i - 1 + items.length) % items.length;
        items[j].focus();
      }
    };
    const onFocusIn = (e: FocusEvent) => {
      if (!menuRef.current?.contains(e.target as Node) && e.target !== toggleRef.current) setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("touchstart", onDown);
    document.addEventListener("keydown", onKey);
    document.addEventListener("focusin", onFocusIn);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("touchstart", onDown);
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("focusin", onFocusIn);
    };
  }, [open]);

  const primary = build(plat);
  const others = ALL.filter((b) => b.asset !== primary.asset);
  const oneLiner = plat === "windows" ? ONE_LINERS[1] : ONE_LINERS[0];

  const copy = async () => {
    setCopied((await copyText(oneLiner.cmd)) ? "ok" : "fail");
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied("idle"), 1500);
  };

  return (
    <section className="lp-download" id="download" aria-label="Download Paddock">
      <div className="dl">
        <div className="dl-icon" aria-hidden="true"><HorseMark size={34} title="" /></div>
        <h2 className="dl-title">Paddock</h2>
        <p className="dl-caption">Free and open source. No telemetry.</p>

        <a className="dl-btn" href={urlFor(primary)}>Download for {primary.os}</a>
        <p className="dl-meta">{primary.asset} · {sizeOf(primary)}</p>

        <div className="dl-row dl-row-menu">
          <div className="dl-menu" ref={menuRef}>
            <button
              ref={toggleRef}
              type="button"
              className="dl-link"
              aria-expanded={open}
              aria-controls="dl-pop"
              onClick={() => setOpen((v) => !v)}
            >
              Other platforms
              <svg width="9" height="9" viewBox="0 0 10 10" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M2 3.5 5 6.5 8 3.5" /></svg>
            </button>
            {open && (
              <div className="dl-pop" id="dl-pop" role="group" aria-label="Other builds">
                {others.map((b) => (
                  <a key={b.asset} href={urlFor(b)}>
                    <span>{b.label}</span>
                    <span className="dl-file">{b.asset}</span>
                  </a>
                ))}
              </div>
            )}
          </div>
          <button type="button" className="dl-link" onClick={copy}>
            <span aria-hidden="true">{copied === "ok" ? "Copied" : copied === "fail" ? "Select and copy" : "Copy install command"}</span>
            <span className="sr-only">Copy install command</span>
            <span className="sr-only" role="status">{copied === "ok" ? "Copied to clipboard" : copied === "fail" ? "Copy failed" : ""}</span>
          </button>
        </div>
        <div className="dl-row">
          <a className="dl-link" href={CHECKSUMS}>Checksums</a>
          <a className="dl-link" href={ALL_RELEASES} target="_blank" rel="noreferrer">All releases</a>
        </div>

        <p className="dl-foot">Needs admin rights to name the process. Windows build is not code-signed yet.</p>
      </div>
    </section>
  );
}
