import PixelSprite from "../brand/PixelSprite";
import type { SpriteName } from "../brand/spriteData";
import { useInView } from "./hooks";
import "../styles/how.css";

const STEPS: { icon: SpriteName; title: string; body: string }[] = [
  { icon: "key", title: "Arm", body: "Plants fake credentials where thieves look: an SSH key, cloud credentials, a .env file, a wallet." },
  { icon: "lighthouse", title: "Bite", body: "Something reads a decoy. A poisoned package, a rogue agent or malware takes the bait." },
  { icon: "spyglass", title: "Name", body: "Traces the read back to the process and its parents, such as zsh, npm install, node." },
  { icon: "compass", title: "Catch", body: "Tells you at once with a severity, the chain and what was touched. Nothing leaves your machine." },
];

/** "How it works": the four steps. */
export default function HowItWorks() {
  const [sRef, sIn] = useInView<HTMLDivElement>(0.2);
  return (
    <section className="lp-how" id="how">
      <div className="lp-section-head">
        <span className="lp-eyebrow mono">How it works</span>
        <h2>From bait to a name in four steps.</h2>
      </div>

      <div className={`how-steps${sIn ? " in" : ""}`} ref={sRef}>
        <div className="how-line" aria-hidden="true" />
        {STEPS.map((s, i) => (
          <article key={s.title} style={{ transitionDelay: `${i * 160}ms` }}>
            <div className="how-ico"><PixelSprite name={s.icon} size={96} /></div>
            <span className="how-no mono">0{i + 1}</span>
            <h3>{s.title}</h3>
            <p>{s.body}</p>
          </article>
        ))}
      </div>
    </section>
  );
}
