import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

// The catch screenshot is optional: when public/plates/catch.png exists the page
// shows it, otherwise it shows the drawn placeholder. Decided at build time so the
// browser never requests a file that is not there.
const hasCatchPng = fs.existsSync(path.resolve(__dirname, "public/plates/catch.png"));

export default defineConfig({
  plugins: [react()],
  base: "/",
  define: { __HAS_CATCH_PNG__: JSON.stringify(hasCatchPng) },
  build: { outDir: "dist", sourcemap: false, target: "es2022", assetsInlineLimit: 0 },
});
