import * as stylex from "@stylexjs/stylex";

const DARK = "@media (prefers-color-scheme: dark)";

export const colors = stylex.defineVars({
  bg: {
    default: "#fcfcfc",
    [DARK]: "#111111",
  },
  text: {
    default: "#141414",
    [DARK]: "#ebebeb",
  },
  textMuted: {
    default: "#525252",
    [DARK]: "#a3a3a3",
  },
  textSubtle: {
    default: "#737373",
    [DARK]: "#8a8a8a",
  },
  link: {
    default: "#141414",
    [DARK]: "#ebebeb",
  },
  linkUnderline: {
    default: "#a3a3a3",
    [DARK]: "#525252",
  },
  linkUnderlineHover: {
    default: "#141414",
    [DARK]: "#ebebeb",
  },
  surface: {
    default: "#f2f2f2",
    [DARK]: "#1a1a1a",
  },
  surfaceSubtle: {
    default: "#f7f7f7",
    [DARK]: "#151515",
  },
  surfaceHover: {
    default: "#e6e6e6",
    [DARK]: "#242424",
  },
  inkStrong: {
    default: "#141414",
    [DARK]: "#ebebeb",
  },
  inkInverse: {
    default: "#fcfcfc",
    [DARK]: "#111111",
  },
  barBaseline: {
    default: "#c4c4c4",
    [DARK]: "#454545",
  },
  barFast: {
    default: "#1c1c1c",
    [DARK]: "#e0e0e0",
  },
});

export const fonts = stylex.defineVars({
  serif: '"CMU Serif", "Computer Modern Serif", Georgia, "Times New Roman", serif',
  mono: 'ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, "Liberation Mono", monospace',
});
