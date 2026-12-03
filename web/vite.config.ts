/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// The page ships a strict CSP (index.html). The dev server needs an inline
// preamble for React refresh and a websocket for HMR, so only `vite dev`
// relaxes the policy; the built bundle keeps the strict one.
function devCsp(): Plugin {
  return {
    name: "logsphere-dev-csp",
    transformIndexHtml(html, ctx) {
      if (!ctx.server) return html;
      return html
        .replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")
        .replace("style-src 'self'", "style-src 'self' 'unsafe-inline'")
        .replace("connect-src 'self'", "connect-src 'self' ws:");
    },
  };
}

const proxy = (port: number, prefix: string) => ({
  target: `http://127.0.0.1:${port}`,
  changeOrigin: false,
  rewrite: (path: string) => path.slice(prefix.length) || "/",
});

export default defineConfig({
  plugins: [react(), devCsp()],
  server: {
    host: "127.0.0.1",
    proxy: {
      "/control": proxy(8000, "/control"),
      "/query": proxy(8002, "/query"),
      "/alerts": proxy(8003, "/alerts"),
    },
  },
  build: { sourcemap: false },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    pool: "forks",
    maxWorkers: 1,
    fileParallelism: false,
  },
});
