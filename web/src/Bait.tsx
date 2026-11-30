import { useCallback, useEffect, useRef, useState } from "react";
import HorseMark from "./brand/HorseMark";

/**
 * Plate I: a decoy .env sitting in the page. Touch a key (select it, copy it,
 * click it, or press Enter on it) and the page shows what your browser already
 * knows about you. Everything is computed locally; nothing is sent anywhere.
 */

interface Decoy { key: string; value: string; note?: string }

const DECOYS: Decoy[] = [
  { key: "AWS_ACCESS_KEY_ID", value: "AKIAIOSFODNN7EXAMPLE" },
  { key: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
  { key: "GITHUB_TOKEN", value: "ghp_decoy_not_a_real_token_0000" },
  { key: "OPENAI_API_KEY", value: "sk-proj-decoy-0000-not-real" },
  { key: "DATABASE_URL", value: "postgres://admin:decoy-pass@db.internal:5432/prod" },
];

type How = "selected" | "copied" | "clicked" | "keyboard";
const HOW_TEXT: Record<How, string> = {
  selected: "selected it",
  copied: "copied it",
  clicked: "clicked it",
  keyboard: "pressed Enter on it",
};

interface Facts {
  rows: [string, string][];
}

function gather(decoy: Decoy | null, how: How, since: number): Facts {
  const n = typeof navigator !== "undefined" ? navigator : ({} as Navigator);
  let tz = "";
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch { /* ignore */ }
  const secs = Math.max(1, Math.round((performance.now() - since) / 1000));
  const time = new Date();
  const dpr = window.devicePixelRatio || 1;
  return {
    rows: [
      ["Process", "this browser tab"],
      ["Touched", decoy ? `${decoy.key} (you ${HOW_TEXT[how]})` : `a decoy (you ${HOW_TEXT[how]})`],
      ["User agent", n.userAgent || "unknown"],
      ["Language", (n.languages && n.languages.length ? n.languages.join(", ") : n.language) || "unknown"],
      ["Local time", `${time.toLocaleString()}${tz ? ` (${tz})` : ""}`],
      ["Screen", `${screen.width} x ${screen.height} at ${dpr}x, window ${window.innerWidth} x ${window.innerHeight}`],
      ["Time on page", `${secs} second${secs === 1 ? "" : "s"} before you bit`],
    ],
  };
}

export default function Bait() {
  const plateRef = useRef<HTMLDivElement>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const since = useRef(typeof performance !== "undefined" ? performance.now() : 0);
  const [caught, setCaught] = useState<{ facts: Facts; how: How } | null>(null);
  const caughtRef = useRef(false);

  const trip = useCallback((decoy: Decoy | null, how: How) => {
    if (caughtRef.current) return;
    caughtRef.current = true;
    setCaught({ facts: gather(decoy, how, since.current), how });
  }, []);

  const decoyFor = (text: string): Decoy | null =>
    DECOYS.find((d) => text.includes(d.value) || text.includes(d.key)) ?? null;

  useEffect(() => {
    const inPlate = (n: Node | null) => !!n && !!plateRef.current?.contains(n.nodeType === 1 ? n : n.parentNode);
    const onSel = () => {
      if (caughtRef.current) return;
      const s = document.getSelection();
      if (!s || s.isCollapsed || s.rangeCount === 0) return;
      const text = s.toString();
      if (text.trim().length < 3) return;
      if (inPlate(s.anchorNode) && inPlate(s.focusNode)) trip(decoyFor(text), "selected");
    };
    const onCopy = () => {
      if (caughtRef.current) return;
      const s = document.getSelection();
      const text = s ? s.toString() : "";
      const d = decoyFor(text);
      if (d || (s && inPlate(s.anchorNode) && text.trim().length >= 3)) trip(d, "copied");
    };
    document.addEventListener("selectionchange", onSel);
    document.addEventListener("copy", onCopy);
    return () => {
      document.removeEventListener("selectionchange", onSel);
      document.removeEventListener("copy", onCopy);
    };
  }, [trip]);

  // Bring the slip into view and move focus to it, so keyboard and screen-reader users land on it.
  useEffect(() => {
    if (!caught) return;
    const el = cardRef.current;
    if (!el) return;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const t = window.setTimeout(() => {
      el.focus({ preventScroll: true });
      el.scrollIntoView({ block: "nearest", behavior: reduce ? "auto" : "smooth" });
    }, 60);
    return () => window.clearTimeout(t);
  }, [caught]);

  const rearm = () => {
    caughtRef.current = false;
    setCaught(null);
    try { document.getSelection()?.removeAllRanges(); } catch { /* ignore */ }
    since.current = performance.now();
    plateRef.current?.querySelector<HTMLElement>("[data-decoy]")?.focus();
  };

  return (
    <div className={`bait${caught ? " is-caught" : ""}`}>
      <div className="mat">
        <i className="tk tl" aria-hidden="true" />
        <i className="tk tr" aria-hidden="true" />
        <i className="tk bl" aria-hidden="true" />
        <i className="tk br" aria-hidden="true" />
      <div className="plate" ref={plateRef}>
        <div className="plate-bar">
          <span className="plate-file mono">~/work/api/.env</span>
          {!caught && (
            <span className="plate-state mono" aria-hidden="true">
              <i className="pulse" /> armed
            </span>
          )}
        </div>
        <pre className="plate-code mono" aria-label="A decoy .env file. Touching any value trips the trap.">
          <span className="ln"><span className="gut" aria-hidden="true">1</span><span className="cm"># production. do not commit.</span></span>
          {DECOYS.map((d, i) => (
            <span className={`ln${caught && caught.facts.rows[1][1].startsWith(d.key) ? " hit" : ""}`} key={d.key}>
              <span className="gut" aria-hidden="true">{i + 2}</span>
              <span className="k">{d.key}</span>
              <span className="eq">=</span>
              <span
                className="v"
                data-decoy
                tabIndex={0}
                role="button"
                aria-label={`${d.key} value`}
                onClick={() => trip(d, "clicked")}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    trip(d, "keyboard");
                  }
                }}
              >
                {d.value}
              </span>
            </span>
          ))}
        </pre>
        {caught && (
          <div className="stamp" aria-hidden="true">
            <span>caught</span>
          </div>
        )}
      </div>
      </div>

      {!caught && (
        <p className="bait-hint mono">
          <span className="cursor" aria-hidden="true" />
          Looks real, doesn&apos;t it? Select a key. Copy one. Go on.
        </p>
      )}

      <div className={`slip-wrap${caught ? " open" : ""}`} aria-live="polite">
        <div className="slip-inner">
          {caught && (
            <div className="slip" ref={cardRef} tabIndex={-1} role="group" aria-label="Caught">
              <div className="slip-head">
                <HorseMark size={34} />
                <h3>CAUGHT</h3>
                <span className="slip-sev mono">sev: curious</span>
              </div>
              <p className="slip-line">You touched the bait.</p>
              <dl className="slip-facts mono">
                {caught.facts.rows.map(([k, v]) => (
                  <div key={k}>
                    <dt>{k}</dt>
                    <dd>{v}</dd>
                  </div>
                ))}
              </dl>
              <p className="slip-note">
                <strong>Nothing left your browser.</strong> Paddock has no telemetry. This page just read what your browser already tells every site, to show you what a catch looks like.
              </p>
              <button type="button" className="slip-btn" onClick={rearm}>Plant it again</button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
