import { useEffect, useState } from "react";
import { BUILDS, ONE_LINERS, RELEASES, WINDOWS_ZIP, copyText, detect, refine, urlFor, type Platform } from "./download";

/**
 * The main call to action, in the original pill + row + note layout: a pill with the
 * detected build and its button inside, the other platforms as quiet links, and
 * the copy-the-install-command pills.
 */
export default function CtaBox({ className }: { className?: string }) {
  const [platform, setPlatform] = useState<Platform | null>(detect);
  const [copied, setCopied] = useState<number | null>(null);

  useEffect(() => {
    if (!platform) return;
    let live = true;
    refine(platform).then((p) => { if (live && p !== platform) setPlatform(p); });
    return () => { live = false; };
  }, [platform]);

  const main = BUILDS.find((b) => b.id === platform);
  const others = BUILDS.filter((b) => b !== main).concat(WINDOWS_ZIP);

  const copy = async (i: number, cmd: string) => {
    if (await copyText(cmd)) {
      setCopied(i);
      window.setTimeout(() => setCopied((c) => (c === i ? null : c)), 1800);
    }
  };

  return (
    <div className={`cta ${className ?? ""}`}>
      <div className="cta-main">
        <div className="cta-pill">
          <span className="cta-file mono">{main ? main.asset : "all platforms"}</span>
          <a href={main ? urlFor(main) : RELEASES} {...(main ? {} : { target: "_blank", rel: "noreferrer" })}>
            {main ? `Download for ${main.os}` : "See all downloads"}
          </a>
        </div>
        <p className="cta-others">
          {main ? "Also: " : ""}
          {others.map((b, i) => (
            <span key={b.asset}>
              {i > 0 && " · "}
              <a className="cta-link" href={urlFor(b)}>{b.label}</a>
            </span>
          ))}
        </p>
      </div>
      <div className="cta-cmds">
        {ONE_LINERS.map((o, i) => (
          <button type="button" key={o.cmd} className="cta-cmd" onClick={() => copy(i, o.cmd)} aria-label={`Copy ${o.label} install command: ${o.cmd}`}>
            <code>{o.cmd}</code>
            <span className="cta-copy">
              {copied === i ? "Copied" : "Copy"}
              <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
                {copied === i ? <path d="M3 8.5l3.2 3L13 4.5" /> : (<><rect x="5.5" y="5.5" width="8" height="8" rx="1.8" /><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5" /></>)}
              </svg>
            </span>
          </button>
        ))}
      </div>
      <p className="cta-note">Free and open source (Apache-2.0). No telemetry.</p>
    </div>
  );
}
