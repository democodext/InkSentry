import { resolve } from "node:path";
import { defineConfig } from "vite";

// Builds content/page-extractor.js as a self-contained IIFE so chrome.scripting.executeScript
// can inject it cleanly without ES module import errors on arbitrary websites.
export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: false,
    sourcemap: false,
    lib: {
      entry: resolve(__dirname, "src/content/page-extractor.ts"),
      name: "InkSentryPageExtractor",
      formats: ["iife"],
      fileName: () => "content/page-extractor.js",
    },
  },
});
