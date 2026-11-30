import { useEffect, useState } from "react";
import { INSTALL_PS, INSTALL_SH, REPO, TARGETS, copyText, detect, type Target } from "./download";

function CopyLine({ label, cmd }: { label: string; cmd: string }) {
  const [state, setState] = useState<"idle" | "ok" | "fail">("idle");
  const go = async () => {
    const ok = await copyText(cmd);
    setState(ok ? "ok" : "fail");
    window.setTimeout(() => setState("idle"), 2000);
  };
  return (
    <div className="oneliner">
      <span className="ol-label mono">{label}</span>
      <code className="ol-cmd mono" tabIndex={0}>{cmd}</code>
      <button type="button" className="ol-copy" onClick={go} aria-label={`Copy command: ${cmd}`}>
        {state === "ok" ? "Copied" : state === "fail" ? "Select and copy" : "Copy"}
      </button>
    </div>
  );
}

export default function Download() {
  const [me, setMe] = useState<Target | null>(null);
  useEffect(() => setMe(detect()), []);
  const others = TARGETS.filter((t) => t.id !== me?.id);
  return (
    <div className="dl">
      {me ? (
        <a className="dl-primary" href={me.url} rel="noreferrer">
          <span>Download for {me.label.replace(", ", " / ")}</span>
          <span aria-hidden="true">&darr;</span>
        </a>
      ) : (
        <a className="dl-primary" href={`${REPO}/releases/latest`} rel="noreferrer">
          <span>Get the latest release</span>
          <span aria-hidden="true">&rarr;</span>
        </a>
      )}
      <p className="dl-others">
        <span className="mono">{me ? "or" : "pick yours:"}</span>{" "}
        {others.map((t, i) => (
          <span key={t.id}>
            <a href={t.url} rel="noreferrer">{t.label}</a>
            {i < others.length - 1 ? <span className="dot" aria-hidden="true"> / </span> : null}
          </span>
        ))}
      </p>
      <div className="oneliners">
        <CopyLine label="macOS / Linux" cmd={INSTALL_SH} />
        <CopyLine label="Windows (PowerShell)" cmd={INSTALL_PS} />
      </div>
      <a className="dl-star" href={REPO} rel="noreferrer">Star on GitHub <span aria-hidden="true">&#9733;</span></a>
    </div>
  );
}
