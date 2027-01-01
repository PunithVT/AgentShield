import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    proxy: { "/api": "http://127.0.0.1:8000" },
  },
  build: {
    // Inside the Python package, so that it is installed with the API.
    outDir: "../src/bufferstop/api/page",
    emptyOutDir: true,
    // The page's CSP allows same-origin files only, so nothing may become a data: URL.
    assetsInlineLimit: 0,
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    restoreMocks: true,
    unstubGlobals: true,
  },
});
