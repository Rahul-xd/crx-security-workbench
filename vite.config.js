import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { VitePWA } from "vite-plugin-pwa";
import { viteSingleFile } from "vite-plugin-singlefile";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Exposes `virtual:analysis-worker` so workerClient.js uses:
 * - external ES module worker (`?worker`) in dev & PWA builds
 * - inline IIFE Blob worker (`?worker&inline`) in offline single-file builds
 */
function analysisWorkerVirtualPlugin(isOffline) {
  const virtualId = "virtual:analysis-worker";
  const resolvedId = `\0${virtualId}`;
  const workerPath = path
    .resolve(__dirname, "src/worker/analysisWorker.js")
    .replace(/\\/g, "/");

  return {
    name: "crx-analysis-worker-virtual",
    resolveId(id) {
      if (id === virtualId) return resolvedId;
      return null;
    },
    load(id) {
      if (id === resolvedId) {
        const query = isOffline ? "?worker&inline" : "?worker";
        return `export { default } from "${workerPath}${query}";`;
      }
      return null;
    },
  };
}

/**
 * Injects mode-specific CSP headers after all bundling/inlining completes.
 * Must be placed AFTER viteSingleFile() so offline SHA-256 hashes match
 * the exact final inline <script> bodies emitted into dist-offline/index.html.
 */
function modeCspPlugin({ isBuild, isOffline }) {
  return {
    name: "crx-mode-csp",
    enforce: "post",
    generateBundle: {
      order: "post",
      handler(_outputOptions, bundle) {
        if (!isBuild) return;

        for (const [fileName, asset] of Object.entries(bundle)) {
        if (!fileName.endsWith(".html") || asset.type !== "asset") continue;

        let html =
          typeof asset.source === "string"
            ? asset.source
            : Buffer.from(asset.source).toString("utf8");

        // Remove any pre-existing CSP meta tags to avoid duplicate policies
        html = html.replace(
          /<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>\s*/gi,
          ""
        );

        let csp;

        if (isOffline) {
          // Strip any manifest link tags in air-gapped single-file HTML
          html = html.replace(/<link\s+rel=["']manifest["'][^>]*>\s*/gi, "");

          // Hash the exact inner text of every inline <script> tag (no src attribute)
          const scriptHashes = new Set();
          const scriptTagRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
          let match;

          while ((match = scriptTagRe.exec(html)) !== null) {
            const attrs = match[1] || "";
            const body = match[2] || "";
            if (/\bsrc\s*=/i.test(attrs)) continue;
            if (body.length === 0) continue;

            const digest = crypto
              .createHash("sha256")
              .update(body, "utf8")
              .digest("base64");
            scriptHashes.add(`'sha256-${digest}'`);
          }

          if (scriptHashes.size === 0) {
            this.error(
              "Offline CSP hook found 0 inline <script> tags in final HTML. Aborting build to avoid shipping a broken offline bundle."
            );
          }

          csp = [
            "default-src 'none'",
            `script-src ${Array.from(scriptHashes).join(" ")}`,
            "style-src 'unsafe-inline'",
            "img-src data: blob:",
            "font-src data:",
            "connect-src 'none'",
            "worker-src blob:",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
          ].join("; ") + ";";
        } else {
          csp = [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: blob:",
            "font-src 'self' data:",
            "connect-src 'self'",
            "worker-src 'self' blob:",
            "manifest-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
          ].join("; ") + ";";
        }

        const metaTag = `<meta http-equiv="Content-Security-Policy" content="${csp}" />`;

        if (/<meta\s+charset=["'][^"']+["']\s*\/?>/i.test(html)) {
          html = html.replace(
            /(<meta\s+charset=["'][^"']+["']\s*\/?>)/i,
            `$1\n    ${metaTag}`
          );
        } else {
          html = html.replace(/<head>/i, `<head>\n    ${metaTag}`);
        }

          asset.source = html;
        }
      },
    },
  };
}

export default defineConfig(({ command, mode }) => {
  const isBuild = command === "build";
  const isOffline = mode === "offline";
  const pwaBase = process.env.VITE_BASE_PATH || "./";

  const plugins = [
    analysisWorkerVirtualPlugin(isOffline),
    react(),
    tailwindcss(),
  ];

  if (isOffline) {
    plugins.push(
      viteSingleFile({
        removeViteModuleLoader: false,
        deleteInlinedFiles: true,
      })
    );
  } else {
    plugins.push(
      VitePWA({
        registerType: "autoUpdate",
        injectRegister: "script",
        devOptions: {
          enabled: false,
        },
        workbox: {
          globPatterns: ["**/*.{js,css,html,svg,png,ico,woff2}"],
          maximumFileSizeToCacheInBytes: 5 * 1024 * 1024,
          cleanupOutdatedCaches: true,
          clientsClaim: true,
          skipWaiting: true,
        },
        manifest: {
          name: "CRX Security Workbench",
          short_name: "CRX Workbench",
          description:
            "Offline-first Chrome extension static security reviewer, cross-context flow tracer, and Gemini XML bundler.",
          theme_color: "#0b1120",
          background_color: "#0b1120",
          display: "standalone",
          start_url: "./",
          scope: "./",
        },
      })
    );
  }

  // Always keep CSP injection last so it runs after VitePWA and viteSingleFile
  plugins.push(modeCspPlugin({ isBuild, isOffline }));

  return {
    base: isOffline ? "./" : pwaBase,
    define: {
      __OFFLINE_BUILD__: JSON.stringify(isOffline),
    },
    worker: {
      format: isOffline ? "iife" : "es",
    },
    build: {
      outDir: isOffline ? "dist-offline" : "dist",
      emptyOutDir: true,
      sourcemap: false,
      target: "es2022",
    },
    plugins,
  };
});