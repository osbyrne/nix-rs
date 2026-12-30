import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { register, render } from "pele/core";
import flowchart from "pele/diagrams/flowchart";

register(flowchart);

const rootDir = resolve(import.meta.dirname, "../..");
const sourcePath = resolve(rootDir, "docs/architecture.mmd");
const lightOutPath = resolve(rootDir, "docs/architecture-light.svg");
const darkOutPath = resolve(rootDir, "docs/architecture-dark.svg");

const source = readFileSync(sourcePath, "utf8");

interface ThemeVars {
  bg: string;
  fg: string;
  muted: string;
  line: string;
  surface: string;
  surfaceAlt: string;
  border: string;
  accent: string;
}

const LIGHT: ThemeVars = {
  bg: "#fcfcfc",
  fg: "#141414",
  muted: "#525252",
  line: "#525252",
  surface: "#f2f2f2",
  surfaceAlt: "#f7f7f7",
  border: "#c4c4c4",
  accent: "#141414",
};

const DARK: ThemeVars = {
  bg: "#111111",
  fg: "#ebebeb",
  muted: "#a3a3a3",
  line: "#a3a3a3",
  surface: "#1a1a1a",
  surfaceAlt: "#151515",
  border: "#454545",
  accent: "#ebebeb",
};

function renderThemedSvg(vars: ThemeVars): string {
  const { svg } = render(source);
  const themeStyle = `<style>svg.pele{--pele-bg:${vars.bg};--pele-fg:${vars.fg};--pele-muted:${vars.muted};--pele-line:${vars.line};--pele-surface:${vars.surface};--pele-surface-alt:${vars.surfaceAlt};--pele-border:${vars.border};--pele-accent:${vars.accent};--pele-font:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;--pele-radius:4px;background:var(--pele-bg);}</style>`;
  return svg.replace(/(<svg[^>]*>)/, `$1${themeStyle}`);
}

writeFileSync(lightOutPath, renderThemedSvg(LIGHT), "utf8");
writeFileSync(darkOutPath, renderThemedSvg(DARK), "utf8");

console.log(`Rendered ${lightOutPath}`);
console.log(`Rendered ${darkOutPath}`);
