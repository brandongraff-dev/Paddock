import { useEffect, useState, type ReactNode } from "react";
import HorseMark from "../brand/HorseMark";
import PixelField from "../brand/PixelField";
import Wordmark from "../brand/Wordmark";
import { useFit, useInView } from "./hooks";
import "../styles/showcase.css";

/**
 * "See it work": two product windows built from demo data (every name, path
 * and time below is made up), using the same glass classes as the app.
 * Everything animates in once the section scrolls into view.
 */

const W = 1120;
const H = 700;

function CountUp({ to, run, dur = 1400, fmt }: { to: number; run: boolean; dur?: number; fmt?: (n: number) => string }) {
  const [v, setV] = useState(0);
  useEffect(() => {
    if (!run) return;
    let raf = 0;
    const t0 = performance.now();
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / dur);
      setV(Math.round(to * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [run, to, dur]);
  return <>{fmt ? fmt(v) : v.toLocaleString("en-US")}</>;
}

/** A window with chrome, a mini sidebar and an aurora canvas. */
function AppWindow({ url, active, children, className, run, h = H, rail = true }: { url: string; active: string; children: ReactNode; className?: string; run: boolean; h?: number; rail?: boolean }) {
  const [box, scale] = useFit<HTMLDivElement>(W);
  const nav = ["Catches", "Decoys", "Processes", "Rules", "Settings"];
  return (
    <div className={`sc-win ${className ?? ""}${run ? " in" : ""}`} ref={box} style={{ height: h * scale }}>
      <div className="sc-frame" style={{ width: W, height: h, transform: `scale(${scale})` }}>
        <div className="sc-chrome">
          <i /><i /><i />
          <span className="sc-url">{url}</span>
        </div>
        <div className="sc-body">
          {rail && <aside className="sc-rail">
            <div className="sc-brand"><HorseMark size={24} /><Wordmark height={19} /></div>
            {nav.map((n) => (
              <div key={n} className={`sc-nav${n === active ? " on" : ""}`}><b />{n}</div>
            ))}
          </aside>}
          <div className="sc-canvas">
            <PixelField className="sc-pixels" cell={5} animate={false} originX={0.2} />
            <div className="sc-content">{children}</div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------ Catches ------------------------------ */
const TIMELINE: [string, string, string, string][] = [
  ["14:02", "~/.ssh/id_ed25519_backup", "node", "var(--sev-high)"],
  ["13:58", "~/.aws/credentials", "node", "var(--sev-high)"],
  ["11:20", "~/.env.production", "python3", "var(--sev-med)"],
  ["09:41", "~/.ssh/id_ed25519_backup", "paddock test", "var(--text-3)"],
];

export function CatchesWindow({ run }: { run: boolean }) {
  return (
    <AppWindow url="Paddock" active="Catches" run={run} h={640}>
      <h4 className="sc-title">Catches</h4>
      <p className="sc-sub">What touched a decoy, and who it was.</p>
      <div className="stat-row sc-stats">
        <div className="stat-tile"><span className="label">Decoys armed</span><span className="value"><CountUp to={14} run={run} /></span><span className="delta">4 kinds</span></div>
        <div className="stat-tile"><span className="label">Reads today</span><span className="value"><CountUp to={4} run={run} /></span><span className="delta">1 on the ignore list</span></div>
        <div className="stat-tile"><span className="label">Real catches</span><span className="value"><CountUp to={3} run={run} /></span><span className="delta down">▲ 2 new</span></div>
        <div className="stat-tile"><span className="label">Drills</span><span className="value"><CountUp to={1} run={run} /></span><span className="delta">paddock test</span></div>
      </div>
      <div className="sc-grid">
        <div className="panel sc-feed">
          <div className="panel-h"><h2>Decoys read today</h2><span className="panel-meta">newest first</span></div>
          {TIMELINE.map(([t, f, p, c], i) => (
            <div className="sc-why-row" key={t} style={{ transitionDelay: `${500 + i * 160}ms` }}>
              <i style={{ background: c }} />
              <div><b>{f}</b><span>{t} · {p}</span></div>
            </div>
          ))}
        </div>
        <div className="panel sc-card">
          <div className="panel-h"><h2>Caught card</h2><span className="panel-meta">preview</span></div>
          <div className="sc-card-top"><span className="sc-pill crit">High</span><span className="sc-real mono">real, not a drill</span></div>
          <b className="sc-card-t">node read a decoy SSH key</b>
          <span className="sc-card-m mono">zsh › npm install left-padd › node</span>
          <span className="sc-card-m mono">~/.ssh/id_ed25519_backup</span>
          <div className="sc-cta">Open the catch <span>→</span></div>
        </div>
      </div>
    </AppWindow>
  );
}

/* ---------------------------- Process chain ---------------------------- */
interface N { id: string; x: number; y: number; t: string; s: string; c: string; chip?: string; dim?: boolean }
const NODES: N[] = [
  { id: "n0", x: 0, y: 170, t: "zsh", s: "shell · pid 4121", c: "var(--kind-org)" },
  { id: "n1", x: 230, y: 80, t: "npm install", s: "left-padd@1.3.2", c: "var(--kind-service)" },
  { id: "n2", x: 460, y: 170, t: "node", s: "postinstall.js", c: "var(--kind-technology)" },
  { id: "n3", x: 690, y: 80, t: "decoy SSH key", s: "id_ed25519_backup", c: "var(--sev-crit)", chip: "DECOY" },
  { id: "d1", x: 230, y: 280, t: "mdworker", s: "on the ignore list", c: "var(--text-3)", dim: true },
  { id: "d2", x: 460, y: 330, t: "backupd", s: "on the ignore list", c: "var(--text-3)", dim: true },
];
const NW = 150, NH = 58;
const PATH: [string, string][] = [["n0", "n1"], ["n1", "n2"], ["n2", "n3"]];
const DIM: [string, string][] = [["n0", "d1"], ["d1", "d2"]];
const by = (id: string) => NODES.find((n) => n.id === id)!;
function edge(a: string, b: string) {
  const A = by(a), B = by(b);
  const x1 = A.x + NW, y1 = A.y + NH / 2, x2 = B.x, y2 = B.y + NH / 2;
  const mx = (x1 + x2) / 2;
  return `M${x1} ${y1} C${mx} ${y1} ${mx} ${y2} ${x2} ${y2}`;
}

export function ChainWindow({ run }: { run: boolean }) {
  const full = PATH.map(([a, b]) => edge(a, b));
  return (
    <AppWindow url="Paddock" active="Catches" run={run} className="sc-front" h={560} rail={false}>
      <div className="sc-head">
        <div>
          <h4 className="sc-title">node read a decoy SSH key</h4>
          <p className="sc-sub">CATCH-0012 · 14:02:09 · real, not a drill</p>
        </div>
        <span className="sc-pill crit">High</span>
      </div>
      <div className="sc-grid path">
        <div className="panel sc-graph">
          <svg className={`sc-svg${run ? " in" : ""}`} viewBox="-8 38 868 342">
            <defs>
              <linearGradient id="sc-edge" x1="0" x2="1">
                <stop offset="0" stopColor="#9fc2d8" />
                <stop offset="1" stopColor="#e67350" />
              </linearGradient>
              <filter id="sc-glow"><feGaussianBlur stdDeviation="3" /></filter>
            </defs>
            {DIM.map(([a, b], i) => <path key={i} d={edge(a, b)} className="sc-dim-edge" />)}
            {full.map((d, i) => (
              <g key={i}>
                <path d={d} className="sc-edge-glow" style={{ animationDelay: `${600 + i * 450}ms` }} pathLength={1} />
                <path d={d} className="sc-edge" style={{ animationDelay: `${600 + i * 450}ms` }} pathLength={1} />
              </g>
            ))}
            {run && (
              <circle r="5" fill="#ecdec4" fillOpacity="0.95">
                <animateMotion dur="4.2s" begin="2.4s" repeatCount="indefinite" path={full.join(" ").replace(/M/g, " M")} calcMode="linear" />
              </circle>
            )}
            {NODES.map((n, i) => (
              <g key={n.id} transform={`translate(${n.x} ${n.y})`}>
              <g className={`sc-node${n.dim ? " dim" : ""}`} style={{ animationDelay: `${(n.dim ? 300 : i * 450) + 200}ms` }}>
                <rect width={NW} height={NH} rx="12" className="sc-node-bg" />
                <rect x="0" y="12" width="3.5" height={NH - 24} rx="1.75" fill={n.c} />
                <text x="18" y="25" className="sc-node-t">{n.t}</text>
                <text x="18" y="43" className="sc-node-s">{n.s}</text>
                {n.chip && (
                  <g transform={`translate(${NW - 44} -9)`}>
                    <rect width="52" height="18" rx="9" fill="var(--sev-crit)" />
                    <text x="26" y="12.5" textAnchor="middle" className="sc-chip-t">{n.chip}</text>
                  </g>
                )}
              </g>
              </g>
            ))}
          </svg>
        </div>
        <div className="panel sc-why">
          <div className="panel-h"><h2>Why it is High</h2></div>
          {[
            ["A decoy was read", "~/.ssh/id_ed25519_backup", "var(--sev-crit)"],
            ["Not asked for", "install script, 2 min after npm install", "var(--sev-high)"],
            ["Real, not a drill", "not from paddock test", "var(--sev-med)"],
            ["Chain", "zsh › npm install › node", "var(--accent)"],
          ].map(([a, b, c], i) => (
            <div className="sc-why-row" key={a} style={{ transitionDelay: `${900 + i * 160}ms` }}>
              <i style={{ background: c }} />
              <div><b>{a}</b><span>{b}</span></div>
            </div>
          ))}
          <div className="sc-cta">Open the catch card <span>→</span></div>
        </div>
      </div>
    </AppWindow>
  );
}

const ROWS = [
  {
    key: "chain",
    title: "Not just a read: the whole chain",
    body: "When something touches a decoy, Paddock names the process and walks up its parents, so you see the shell, the installer and the script that took the bait.",
    points: ["The decoy that was touched, and when", "Parent chain from your shell to the script", "A real catch is marked apart from your own drill"],
  },
  {
    key: "feed",
    title: "Quiet until something bites",
    body: "Backup tools and indexers are on a built-in ignore list, and a 24-hour learning mode settles the rest. What is left is worth reading.",
    points: ["Severity comes from who the parent process is", "Fake SSH key, cloud credentials, .env and wallet", "Decoys are random and work nowhere"],
  },
] as const;

export default function Showcase() {
  const [ref, seen] = useInView<HTMLElement>(0.1);
  const [r1, in1] = useInView<HTMLDivElement>(0.25);
  const [r2, in2] = useInView<HTMLDivElement>(0.25);
  const refs = [r1, r2];
  const ins = [in1, in2];
  return (
    <section className="lp-showcase lp-desktop-only" id="product" ref={ref}>
      <PixelField className="lp-showcase-px" cell={6} animate={false} originX={-0.1} />
      <div className="lp-section-head">
        <span className="lp-eyebrow mono">The product</span>
        <h2>See who took the bait.</h2>
      </div>
      {ROWS.map((r, i) => (
        <div className={`sc-row${i % 2 ? " flip" : ""}`} key={r.key} ref={refs[i]}>
          <div className="sc-copy">
            <h3>{r.title}</h3>
            <p>{r.body}</p>
            <ul>{r.points.map((t) => <li key={t}>{t}</li>)}</ul>
          </div>
          <div className="sc-shot">{r.key === "chain" ? <ChainWindow run={ins[i] && seen} /> : <CatchesWindow run={ins[i] && seen} />}</div>
        </div>
      ))}
      <p className="sc-note mono">Demo data. Every name, path and time here is made up.</p>
    </section>
  );
}
