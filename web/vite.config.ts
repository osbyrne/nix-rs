import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import stylex from "@stylexjs/unplugin";
import { defineConfig, type Plugin } from "vite";

const stylexHtmlPlugin = (): Plugin => {
  let outDir = "dist";
  let base = "/";
  return {
    name: "stylex-html",
    enforce: "post",
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir);
      base = config.base;
    },
    transformIndexHtml(html, ctx) {
      if (!ctx.server) return html;
      return html.replace(
        "</head>",
        `    <link rel="stylesheet" href="${base}virtual:stylex.css" />\n    <script type="module" src="${base}@id/virtual:stylex:runtime"></script>\n  </head>`,
      );
    },
    closeBundle() {
      const htmlPath = resolve(outDir, "index.html");
      const cssRelPath = existsSync(resolve(outDir, "assets/stylex.css"))
        ? "assets/stylex.css"
        : existsSync(resolve(outDir, "stylex.css"))
          ? "stylex.css"
          : null;
      if (!existsSync(htmlPath) || !cssRelPath) {
        return;
      }
      const html = readFileSync(htmlPath, "utf8");
      if (!html.includes(cssRelPath)) {
        const prefix = base.endsWith("/") ? base : `${base}/`;
        writeFileSync(
          htmlPath,
          html.replace(
            "</head>",
            `    <link rel="stylesheet" crossorigin href="${prefix}${cssRelPath}" />\n  </head>`,
          ),
        );
      }
    },
  };
};

export default defineConfig({
  base: "/nix-rs/",
  build: { outDir: "dist/nix-rs" },
  server: {
    allowedHosts: true,
  },
  preview: {
    allowedHosts: true,
  },
  plugins: [
    stylex.vite({
      useCSSLayers: true,
      devMode: "full",
    }),
    stylexHtmlPlugin(),
  ],
});
