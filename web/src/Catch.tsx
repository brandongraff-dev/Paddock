import HorseMark from "./brand/HorseMark";

/**
 * Plate II: the catch card. If public/plates/catch.png exists at build time the
 * real screenshot is shown; until then a drawn stand-in keeps the page whole.
 */
export default function Catch() {
  return (
    <figure className="catch">
      <div className="mat">
        <i className="tk tl" aria-hidden="true" />
        <i className="tk tr" aria-hidden="true" />
        <i className="tk bl" aria-hidden="true" />
        <i className="tk br" aria-hidden="true" />
      {__HAS_CATCH_PNG__ ? (
        <img
          className="catch-img"
          src="/plates/catch.png"
          width={1600}
          height={1000}
          loading="lazy"
          alt="The Paddock dashboard showing a caught process: its parent chain, the decoy it read and a severity."
        />
      ) : (
        <div className="catch-fallback" role="img" aria-label="Illustration of a Paddock catch: the process chain zsh, npm install left-padd, node read a decoy AWS credentials file. Severity critical.">
          <div className="cf-bar" aria-hidden="true">
            <span className="mono">paddock ui / 127.0.0.1:7878</span>
            <span className="mono cf-sample">sample</span>
          </div>
          <div className="cf-body" aria-hidden="true">
            <div className="cf-head">
              <HorseMark size={44} />
              <div>
                <div className="cf-title">Decoy touched</div>
                <div className="cf-sub mono">14:02:11 / pid 48213 / read</div>
              </div>
              <span className="cf-sev mono">CRITICAL</span>
            </div>
            <div className="cf-row">
              <span className="cf-label mono">who</span>
              <span className="cf-chain mono">
                <b>zsh</b><i>&rsaquo;</i><b>npm install left-padd</b><i>&rsaquo;</i><b className="hot">node</b>
              </span>
            </div>
            <div className="cf-row">
              <span className="cf-label mono">took</span>
              <span className="cf-file mono">~/.aws/credentials <em>AWS_SECRET_ACCESS_KEY</em></span>
            </div>
            <div className="cf-row">
              <span className="cf-label mono">why</span>
              <span className="cf-why">A package install script read a credential no real tool asks for. The key was never valid.</span>
            </div>
            <div className="cf-actions">
              <span className="cf-btn hot">Freeze process</span>
              <span className="cf-btn">Open timeline</span>
              <span className="cf-btn">Disarm</span>
            </div>
          </div>
        </div>
      )}
      </div>
      <figcaption className="mono">A catch: who, what they took, how bad.</figcaption>
    </figure>
  );
}
