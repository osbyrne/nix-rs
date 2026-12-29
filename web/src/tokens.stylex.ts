import * as stylex from "@stylexjs/stylex";

const DARK = "@media (prefers-color-scheme: dark)";

export const colors = stylex.defineVars({
  bg: {
    default: "#fafaf8",
    [DARK]: "#0e0e0d",
  },
  text: {
    default: "#181816",
    [DARK]: "#efeee9",
  },
  textMuted: {
    default: "#52514b",
    [DARK]: "#a3a29a",
  },
  link: {
    default: "#181816",
    [DARK]: "#efeee9",
  },
  linkUnderline: {
    default: "#b5b3aa",
    [DARK]: "#4d4c46",
  },
  linkUnderlineHover: {
    default: "#181816",
    [DARK]: "#efeee9",
  },
  surface: {
    default: "#f3f2ed",
    [DARK]: "#161614",
  },
  surfaceHover: {
    default: "#eae8e1",
    [DARK]: "#1f1f1c",
  },
  border: {
    default: "#e2e0d8",
    [DARK]: "#2a2a26",
  },
  borderStrong: {
    default: "#c8c5ba",
    [DARK]: "#3f3e38",
  },
  accent: {
    default: "#9a471f",
    [DARK]: "#d47a47",
  },
  accentSoft: {
    default: "#f5e8e0",
    [DARK]: "#2c1d15",
  },
  barBaseline: {
    default: "#c7c4b8",
    [DARK]: "#3e3d37",
  },
  barFast: {
    default: "#9a471f",
    [DARK]: "#d47a47",
  },
  optInBg: {
    default: "#f3eedd",
    [DARK]: "#272318",
  },
  optInText: {
    default: "#6d5617",
    [DARK]: "#d4b86a",
  },
  passBg: {
    default: "#ecebe5",
    [DARK]: "#1f1f1c",
  },
  passText: {
    default: "#52514b",
    [DARK]: "#a3a29a",
  },
  errorBg: {
    default: "#f6e7e5",
    [DARK]: "#2b1917",
  },
  errorText: {
    default: "#8c2d23",
    [DARK]: "#e0877c",
  },
});

export const fonts = stylex.defineVars({
  serif: "serif",
  mono: 'ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, "Liberation Mono", monospace',
});
