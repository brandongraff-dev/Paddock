import { useEffect, useRef } from "react";
import "../styles/bear-footer.css";

const REPO = "https://github.com/brandongraff-dev/Paddock";
const LINKS: [string, string][] = [
  ["Source", REPO],
  ["Issues", `${REPO}/issues`],
  ["Security", `${REPO}/security/policy`],
  ["License", `${REPO}/blob/main/LICENSE`],
];

/**
 * Page footer: the ice-fishing bear scene (vanilla module in ./bear/footer.js, built from /bear)
 * full-bleed, fading into the page, then the one quiet text row. The scene module and its
 * ~320 KB of images load only once the strip is near the viewport; the module itself pauses its
 * rAF loop when the strip is off screen or the tab is hidden, and honours prefers-reduced-motion.
 */
export default function BearFooter() {
  const strip = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const host = strip.current;
    if (!host) return;
    let dead = false;
    let handle: { destroy(): void } | null = null;
    let io: IntersectionObserver | null = null;

    const mount = () => {
      import("./bear/footer.js").then((m) => {
        if (dead) return;
        handle = m.mountBearFooter(host, { src: "/bear/scene.webp" });
      });
    };
    if (typeof IntersectionObserver === "undefined") mount();
    else {
      io = new IntersectionObserver(
        ([e]) => {
          if (!e.isIntersecting) return;
          io?.disconnect();
          io = null;
          mount();
        },
        { rootMargin: "600px 0px" },
      );
      io.observe(host);
    }
    return () => {
      dead = true;
      io?.disconnect();
      handle?.destroy();
    };
  }, []);

  return (
    <footer className="bf">
      <div className="bf__strip" ref={strip} />
      <div className="bf__row">
        <p>Free and open source (Apache-2.0). No telemetry. Made with oats.</p>
        <nav aria-label="Project">
          {LINKS.map(([label, href]) => (
            <a key={label} href={href} target="_blank" rel="noreferrer">{label}</a>
          ))}
        </nav>
      </div>
    </footer>
  );
}
