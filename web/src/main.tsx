import React from "react";
import ReactDOM from "react-dom/client";
import "@fontsource-variable/newsreader/wght.css";
import "@fontsource-variable/newsreader/wght-italic.css";
import "@fontsource/inter/latin-400.css";
import "@fontsource/inter/latin-500.css";
import "@fontsource/inter/latin-600.css";
import "@fontsource/jetbrains-mono/latin-400.css";
import "@fontsource/jetbrains-mono/latin-500.css";
import "./styles/base.css";
import "./styles/landing.css";
import App from "./App";

const el = document.getElementById("root");
if (!el) throw new Error("#root missing");

// The digit horse bakes its glyphs into an atlas at first paint, so give the
// monospace font a moment to arrive (bundled locally; resolves almost at once).
const fontsReady = (async () => {
  try {
    await Promise.race([
      document.fonts.load('500 20px "JetBrains Mono"'),
      new Promise((r) => setTimeout(r, 900)),
    ]);
  } catch { /* render anyway */ }
})();

fontsReady.then(() => {
  ReactDOM.createRoot(el).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  );
});
