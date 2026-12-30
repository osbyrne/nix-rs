import "@fontsource/cmu-serif/500.css";
import "@fontsource/cmu-serif/500-italic.css";
import "@fontsource/cmu-serif/700.css";
import "@fontsource/cmu-serif/700-italic.css";
import * as stylex from "@stylexjs/stylex";
import { Effect, Layer, Schema } from "effect";
import { Command, UiSchema } from "effect/ui";
import { BrowserHost, Html } from "effect/ui/html";
import { register, render } from "pele/core";
import flowchart from "pele/diagrams/flowchart";
import architectureMmd from "../../docs/architecture.mmd?raw";
import {
  BENCH_HISTORY_URL,
  BREAKING_CHANGES_URL,
  COMPAT_BENCHMARKS,
  COMPAT_MATRIX_URL,
  COMPAT_ROWS,
  CORE_BENCHMARKS,
  CRATES,
  DIRENV_SNIPPET,
  ECOSYSTEM_COMPAT,
  FLAKE_SNIPPET,
  HERO_METRICS,
  KNOWN_GAPS,
  PAIN_POINTS,
  PLAN_URL,
  QUICKSTART_STEPS,
  RELEASES_URL,
  REPO_URL,
  REPRODUCE_SNIPPET,
  STRANGLER_STAGES,
  UNSAFE_AUDIT_URL,
  type BenchmarkCase,
  type DispatchMode,
} from "./data";
import { styles } from "./styles";
import { sx } from "./sx";

register(flowchart);

const renderThemedDiagramDataUri = (vars: {
  bg: string;
  fg: string;
  muted: string;
  line: string;
  surface: string;
  surfaceAlt: string;
  border: string;
  accent: string;
}) => {
  const { svg } = render(architectureMmd);
  const style = `<style>svg.pele{--pele-bg:${vars.bg};--pele-fg:${vars.fg};--pele-muted:${vars.muted};--pele-line:${vars.line};--pele-surface:${vars.surface};--pele-surface-alt:${vars.surfaceAlt};--pele-border:${vars.border};--pele-accent:${vars.accent};--pele-font:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;--pele-radius:4px;background:var(--pele-bg);}</style>`;
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg.replace(/(<svg[^>]*>)/, `$1${style}`))}`;
};

const ARCHITECTURE_SVG_LIGHT = renderThemedDiagramDataUri({
  bg: "#f7f7f7",
  fg: "#141414",
  muted: "#525252",
  line: "#525252",
  surface: "#f2f2f2",
  surfaceAlt: "#fcfcfc",
  border: "#c4c4c4",
  accent: "#141414",
});

const ARCHITECTURE_SVG_DARK = renderThemedDiagramDataUri({
  bg: "#151515",
  fg: "#ebebeb",
  muted: "#a3a3a3",
  line: "#a3a3a3",
  surface: "#1a1a1a",
  surfaceAlt: "#111111",
  border: "#454545",
  accent: "#ebebeb",
});

const CompatFilterSchema = Schema.Literals(["All", "Native", "Opt-in Native", "Passthrough"]);
type CompatFilter = typeof CompatFilterSchema.Type;

const BenchMetricSchema = Schema.Literals(["wall", "rss"]);
type BenchMetric = typeof BenchMetricSchema.Type;

const BenchSuiteSchema = Schema.Literals(["core", "compat"]);

const AppModel = Schema.Struct({
  compatFilter: CompatFilterSchema,
  compatQuery: Schema.String,
  benchMetric: BenchMetricSchema,
  benchSuite: BenchSuiteSchema,
  copiedKey: Schema.NullOr(Schema.String),
});
type Model = typeof AppModel.Type;

const AppMessage = UiSchema.TaggedEnum({
  SetCompatFilter: { filter: CompatFilterSchema },
  SetCompatQuery: { query: Schema.String },
  SetBenchMetric: { metric: BenchMetricSchema },
  SetBenchSuite: { suite: BenchSuiteSchema },
  RequestedCopy: { key: Schema.String, text: Schema.String },
  SucceededCopy: { key: Schema.String },
  FailedCopy: {},
  ClearedCopied: { key: Schema.String },
});
type Message = typeof AppMessage.Type;

type H = Html.Tags<Message>;

const CopyText = Command.make(
  "CopyText",
  { args: { key: Schema.String, text: Schema.String } },
  ({ key, text }) =>
    Effect.tryPromise(() => navigator.clipboard.writeText(text)).pipe(
      Effect.match({
        onSuccess: () => AppMessage.SucceededCopy({ key }),
        onFailure: () => AppMessage.FailedCopy(),
      }),
    ),
);

const ResetCopied = Command.make("ResetCopied", { args: { key: Schema.String } }, ({ key }) =>
  Effect.sleep("1800 millis").pipe(Effect.as(AppMessage.ClearedCopied({ key }))),
);

const BASE_URL = import.meta.env.BASE_URL;
const LOGO_SRC = `${BASE_URL}logo.png`;

const COMPAT_FILTERS: ReadonlyArray<CompatFilter> = [
  "All",
  "Native",
  "Opt-in Native",
  "Passthrough",
];

function formatMs(ms: number): string {
  return `${ms.toFixed(2)} ms`;
}

function formatRssMb(kb: number): string {
  return `${(kb / 1024).toFixed(1)} MiB`;
}

function renderExternalLink(h: H, href: string, label: string) {
  return sx(h.a, stylex.props(styles.link))
    .attrs({ href, target: "_blank", rel: "noopener noreferrer" })
    .children(label);
}

function renderCodeBlock(
  h: H,
  model: Model,
  opts: {
    readonly key: string;
    readonly step?: string;
    readonly title: string;
    readonly code: string;
    readonly caption?: string;
  },
) {
  const isCopied = model.copiedKey === opts.key;
  return h.div.children(
    sx(h.div, stylex.props(styles.codeBlockHeader)).children(
      sx(h.div, stylex.props(styles.codeBlockMeta)).children(
        opts.step ? sx(h.span, stylex.props(styles.stepIndex)).children(`${opts.step}.`) : "",
        sx(h.span, stylex.props(styles.codeBlockTitle)).children(opts.title),
      ),
      sx(h.button, stylex.props(styles.copyBtn, isCopied && styles.copyBtnDone))
        .attr("type", "button")
        .on("click", AppMessage.RequestedCopy({ key: opts.key, text: opts.code }))
        .children(isCopied ? "Copied" : "Copy"),
    ),
    sx(h.pre, stylex.props(styles.pre)).children(h.code.children(opts.code)),
    opts.caption ? sx(h.p, stylex.props(styles.codeBlockCaption)).children(opts.caption) : "",
  );
}

function renderModeLabel(h: H, mode: DispatchMode) {
  return sx(
    h.span,
    stylex.props(
      styles.modeText,
      mode === "Native" && styles.modeNative,
      mode === "Opt-in Native" && styles.modeOptIn,
      mode === "Passthrough" && styles.modePassthrough,
    ),
  ).children(mode);
}

function renderBenchRow(h: H, row: BenchmarkCase, metric: BenchMetric, index: number) {
  const nixVal = metric === "wall" ? row.nixWallMs : row.nixRssKb;
  const rsVal = metric === "wall" ? row.rsWallMs : row.rsRssKb;
  const maxVal = rsVal !== null ? Math.max(nixVal, rsVal) : nixVal;
  const nixPct = Math.max(2, (nixVal / maxVal) * 100);
  const rsPct = rsVal !== null ? Math.max(2, (rsVal / maxVal) * 100) : 0;

  const fmtVal = (v: number) => (metric === "wall" ? formatMs(v) : formatRssMb(v));
  const deltaText =
    row.status === "error"
      ? "error"
      : metric === "wall"
        ? `${row.speedup?.toFixed(2)}×`
        : `${row.rssRatio?.toFixed(3)}×`;

  const isWin =
    metric === "wall" ? (row.speedup ?? 0) >= 1 : (row.rssRatio ?? Number.POSITIVE_INFINITY) <= 1;

  return sx(h.tr, stylex.props(index % 2 === 1 && styles.trAlt)).children(
    sx(h.td, stylex.props(styles.td, styles.tdMono)).children(row.label),
    sx(h.td, stylex.props(styles.td, styles.tdMono, styles.tdMuted)).children(row.check),
    sx(h.td, stylex.props(styles.td, styles.tdMono, styles.tdRight, styles.tdMuted)).children(
      fmtVal(nixVal),
    ),
    sx(h.td, stylex.props(styles.td, styles.tdMono, styles.tdRight)).children(
      rsVal !== null ? fmtVal(rsVal) : "—",
    ),
    sx(h.td, stylex.props(styles.td)).children(
      sx(h.div, stylex.props(styles.miniBarWrap)).children(
        sx(h.div, stylex.props(styles.miniBarTrack)).children(
          sx(h.div, stylex.props(styles.barFillBaseline)).style({
            width: `${nixPct.toFixed(1)}%`,
          }),
        ),
        rsVal !== null
          ? sx(h.div, stylex.props(styles.miniBarTrack)).children(
              sx(h.div, stylex.props(styles.barFillFast)).style({
                width: `${rsPct.toFixed(1)}%`,
              }),
            )
          : sx(h.span, stylex.props(styles.metricSubtle)).children("missing <nix/fetchurl.nix>"),
      ),
    ),
    sx(h.td, stylex.props(styles.td, styles.tdRight)).children(
      sx(
        h.span,
        stylex.props(
          row.status === "error"
            ? styles.metricSubtle
            : isWin
              ? styles.metricWin
              : styles.metricMuted,
        ),
      ).children(deltaText),
    ),
  );
}

const App = Html.component({
  name: "NixRsSite",
  model: AppModel,
  message: AppMessage,
}).make({
  init: (): Model => ({
    compatFilter: "All",
    compatQuery: "",
    benchMetric: "wall",
    benchSuite: "core",
    copiedKey: null,
  }),
  update: {
    SetCompatFilter: ($, { filter }) => $.evolve({ compatFilter: () => filter }),
    SetCompatQuery: ($, { query }) => $.evolve({ compatQuery: () => query }),
    SetBenchMetric: ($, { metric }) => $.evolve({ benchMetric: () => metric }),
    SetBenchSuite: ($, { suite }) => $.evolve({ benchSuite: () => suite }),
    RequestedCopy: ($, { key, text }) => $.run(CopyText.make({ key, text })),
    SucceededCopy: ($, { key }) =>
      $.evolve({ copiedKey: () => key }).run(ResetCopied.make({ key })),
    FailedCopy: ($) => $.model,
    ClearedCopied: ($, { key }) =>
      $.model.copiedKey === key ? $.evolve({ copiedKey: () => null }) : $.model,
  },
  view: (h, model) => {
    const query = model.compatQuery.trim().toLowerCase();
    const visibleCompat = COMPAT_ROWS.filter((row) => {
      if (model.compatFilter !== "All" && row.mode !== model.compatFilter) {
        return false;
      }
      if (query.length === 0) return true;
      return (
        row.command.toLowerCase().includes(query) ||
        row.subsystem.toLowerCase().includes(query) ||
        row.flags.toLowerCase().includes(query) ||
        row.notes.toLowerCase().includes(query) ||
        row.activation.toLowerCase().includes(query)
      );
    });

    const benchRows = model.benchSuite === "core" ? CORE_BENCHMARKS : COMPAT_BENCHMARKS;

    return sx(h.main, stylex.props(styles.page)).children(
      sx(h.div, stylex.props(styles.container)).children(
        sx(h.header, stylex.props(styles.header)).children(
          sx(h.a, stylex.props(styles.brand))
            .attr("href", "#top")
            .children(
              sx(h.img, stylex.props(styles.brandLogo)).attrs({
                src: LOGO_SRC,
                alt: "",
                width: "28",
                height: "28",
              }),
              "nix-rs",
            ),
          sx(h.nav, stylex.props(styles.nav)).children(
            sx(h.a, stylex.props(styles.navLink))
              .attr("href", "#quickstart")
              .children("Quickstart"),
            sx(h.a, stylex.props(styles.navLink))
              .attr("href", "#benchmarks")
              .children("Benchmarks"),
            sx(h.a, stylex.props(styles.navLink)).attr("href", "#compat").children("Compatibility"),
            sx(h.a, stylex.props(styles.navLink))
              .attr("href", "#architecture")
              .children("Architecture"),
            sx(h.a, stylex.props(styles.navLink))
              .attrs({ href: REPO_URL, target: "_blank", rel: "noopener noreferrer" })
              .children("GitHub ↗"),
          ),
        ),

        sx(h.section, stylex.props(styles.hero))
          .attr("id", "top")
          .children(
            sx(h.h1, stylex.props(styles.heroTitle)).children(
              "Drop-in, bit-for-bit compatible Rust rewrite of Nix.",
            ),
            sx(h.p, stylex.props(styles.heroLead)).children(
              "Exact derivation hashes keep cache.nixos.org intact while replacing C++ bottlenecks one verified subsystem at a time.",
            ),
            sx(h.ul, stylex.props(styles.bulletList)).children(
              ...HERO_METRICS.map((m) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  sx(h.span, stylex.props(styles.metricValue)).children(m.value),
                  " — ",
                  sx(h.span, stylex.props(styles.metricLabel)).children(m.label),
                ),
              ),
            ),
            sx(h.div, stylex.props(styles.ctaRow)).children(
              sx(h.a, stylex.props(styles.primaryCta))
                .attr("href", "#quickstart")
                .children("30-second quickstart ↓"),
              sx(h.a, stylex.props(styles.secondaryCta))
                .attrs({ href: REPO_URL, target: "_blank", rel: "noopener noreferrer" })
                .children("View source on GitHub ↗"),
              sx(h.a, stylex.props(styles.secondaryCta))
                .attrs({ href: RELEASES_URL, target: "_blank", rel: "noopener noreferrer" })
                .children("Release v0.1.5"),
            ),
          ),

        sx(h.section, stylex.props(styles.section))
          .attr("id", "quickstart")
          .children(
            sx(h.h2, stylex.props(styles.sectionHeading)).children("30-second safe quickstart"),
            sx(h.p, stylex.props(styles.sectionIntro)).children(
              "Adopt incrementally without modifying your host Nix installation. Start by inspecting status, compare outputs via ShadowVerify, opt in to native builds, or turn off bootstrap Nix entirely.",
            ),
            sx(h.ul, stylex.props(styles.itemList)).children(
              ...QUICKSTART_STEPS.map((s) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  renderCodeBlock(h, model, {
                    key: s.id,
                    step: s.step,
                    title: s.title,
                    code: s.command,
                    caption: s.caption,
                  }),
                ),
              ),
            ),
          ),

        sx(h.section, stylex.props(styles.section))
          .attr("id", "benchmarks")
          .children(
            sx(h.h2, stylex.props(styles.sectionHeading)).children(
              "Pain points & paired benchmarks",
            ),
            sx(h.p, stylex.props(styles.sectionIntro)).children(
              "Every number below is measured directly against ",
              sx(h.code, stylex.props(styles.inlineCode)).children(
                "nix (Determinate Nix 3.26.0) 2.36.1",
              ),
              " on Linux-x86_64 (",
              sx(h.code, stylex.props(styles.inlineCode)).children("air"),
              "). Muted grey bars show upstream Nix; high-contrast bars show ",
              sx(h.code, stylex.props(styles.inlineCode)).children("nix-rs"),
              " (shorter is faster).",
            ),
            sx(h.ul, stylex.props(styles.itemList)).children(
              ...PAIN_POINTS.map((p) => {
                const maxVal = Math.max(p.nixValue, p.rsValue);
                const nixPct = Math.max(2, (p.nixValue / maxVal) * 100);
                const rsPct = Math.max(2, (p.rsValue / maxVal) * 100);
                return sx(h.li, stylex.props(styles.bulletItem)).children(
                  sx(h.div, stylex.props(styles.painHeader)).children(
                    sx(h.div, stylex.props(styles.painTitleRow)).children(
                      sx(h.span, stylex.props(styles.stepIndex)).children(`${p.index}.`),
                      sx(h.h3, stylex.props(styles.painTitle)).children(p.pain),
                    ),
                    sx(h.span, stylex.props(styles.painMetrics)).children(
                      sx(h.span, stylex.props(styles.painMetricStrong)).children(p.speedupBadge),
                      ` · ${p.rssBadge}`,
                    ),
                  ),
                  sx(h.p, stylex.props(styles.painBody)).children(
                    sx(h.strong, stylex.props(styles.strong)).children("Problem: "),
                    p.cause,
                    " ",
                    sx(h.strong, stylex.props(styles.strong)).children("Fix: "),
                    p.fix,
                  ),
                  sx(h.div, stylex.props(styles.barGroup)).children(
                    sx(h.div, stylex.props(styles.barRow)).children(
                      sx(h.span, stylex.props(styles.barRowLabel)).children(p.nixLabel),
                      sx(h.div, stylex.props(styles.barTrack)).children(
                        sx(h.div, stylex.props(styles.barFillBaseline)).style({
                          width: `${nixPct.toFixed(1)}%`,
                        }),
                      ),
                      sx(h.span, stylex.props(styles.barRowValue)).children(
                        `${p.nixValue.toFixed(2)} ${p.unit}`,
                      ),
                    ),
                    sx(h.div, stylex.props(styles.barRow)).children(
                      sx(h.span, stylex.props(styles.barRowLabel)).children(p.rsLabel),
                      sx(h.div, stylex.props(styles.barTrack)).children(
                        sx(h.div, stylex.props(styles.barFillFast)).style({
                          width: `${rsPct.toFixed(1)}%`,
                        }),
                      ),
                      sx(h.span, stylex.props(styles.barRowValue)).children(
                        `${p.rsValue.toFixed(2)} ${p.unit}`,
                      ),
                    ),
                  ),
                  sx(h.div, stylex.props(styles.metaNote)).children(p.source),
                );
              }),
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children("Complete benchmark tables"),
            sx(h.div, stylex.props(styles.controlsBar)).children(
              sx(h.div, stylex.props(styles.pillRow)).children(
                sx(
                  h.button,
                  stylex.props(styles.pillBtn, model.benchSuite === "core" && styles.pillBtnActive),
                )
                  .attr("type", "button")
                  .on("click", AppMessage.SetBenchSuite({ suite: "core" }))
                  .children("run_bench.py · v0.1.5"),
                sx(
                  h.button,
                  stylex.props(
                    styles.pillBtn,
                    model.benchSuite === "compat" && styles.pillBtnActive,
                  ),
                )
                  .attr("type", "button")
                  .on("click", AppMessage.SetBenchSuite({ suite: "compat" }))
                  .children("compat_bench.py · suite v1 (8/12)"),
              ),
              sx(h.div, stylex.props(styles.pillRow)).children(
                sx(
                  h.button,
                  stylex.props(
                    styles.pillBtn,
                    model.benchMetric === "wall" && styles.pillBtnActive,
                  ),
                )
                  .attr("type", "button")
                  .on("click", AppMessage.SetBenchMetric({ metric: "wall" }))
                  .children("Wall time"),
                sx(
                  h.button,
                  stylex.props(styles.pillBtn, model.benchMetric === "rss" && styles.pillBtnActive),
                )
                  .attr("type", "button")
                  .on("click", AppMessage.SetBenchMetric({ metric: "rss" }))
                  .children("Peak RSS"),
              ),
            ),
            sx(h.div, stylex.props(styles.tableWrap)).children(
              sx(h.table, stylex.props(styles.table)).children(
                h.thead.children(
                  h.tr.children(
                    sx(h.th, stylex.props(styles.th)).children("Benchmark"),
                    sx(h.th, stylex.props(styles.th)).children("Check"),
                    sx(h.th, stylex.props(styles.th, styles.thRight)).children("Nix 2.36.1"),
                    sx(h.th, stylex.props(styles.th, styles.thRight)).children("nix-rs"),
                    sx(h.th, stylex.props(styles.th)).children("Comparison"),
                    sx(h.th, stylex.props(styles.th, styles.thRight)).children(
                      model.benchMetric === "wall" ? "Speedup" : "RSS ratio",
                    ),
                  ),
                ),
                h.tbody.children(
                  ...benchRows.map((row, idx) => renderBenchRow(h, row, model.benchMetric, idx)),
                ),
              ),
            ),
            sx(h.p, stylex.props(styles.tableNote)).children(
              "Source: ",
              model.benchSuite === "core"
                ? renderExternalLink(h, BENCH_HISTORY_URL, "bench/HISTORY.md")
                : renderExternalLink(h, COMPAT_MATRIX_URL, "docs/COMPAT_MATRIX.md"),
              model.benchSuite === "core"
                ? " (commit 3ecfc55, 5 measured runs after warm-up, median wall time & peak RSS; startup included)."
                : " (commit a66a50f48e80, nixos-27.05pre1152056.08188e722768, 3 runs/case). JSON 5/5 (100%), .drv 3/7 (42.86%). Includes the recorded nixpkgs/versions regression (0.493× / 2.831× RSS) and 4 stage0-posix/hex0.nix <nix/fetchurl.nix> misses.",
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children("Reproduce these benchmarks"),
            sx(h.p, stylex.props(styles.paragraph)).children(
              "Baseline host runs ",
              sx(h.code, stylex.props(styles.inlineCode)).children(
                "nix (Determinate Nix 3.26.0) 2.36.1",
              ),
              ". The immutable ",
              sx(h.code, stylex.props(styles.inlineCode)).children("oracle/differential.py"),
              " harness verifies 12/12 bit-for-bit hash, NAR, eval, and ",
              sx(h.code, stylex.props(styles.inlineCode)).children(".drv"),
              " path parity on every commit.",
            ),
            sx(h.div, stylex.props(styles.standaloneCodeBlock)).children(
              renderCodeBlock(h, model, {
                key: "repro",
                title: "Oracle & benchmark harness",
                code: REPRODUCE_SNIPPET,
              }),
            ),
          ),

        sx(h.section, stylex.props(styles.section))
          .attr("id", "compat")
          .children(
            sx(h.h2, stylex.props(styles.sectionHeading)).children(
              "Drop-in replacement compatibility",
            ),
            sx(h.p, stylex.props(styles.sectionIntro)).children(
              "Every CLI command routes through the Strangler Fig dispatcher. Filter by default mode or search flags and notes. Full details live in ",
              renderExternalLink(h, COMPAT_MATRIX_URL, "docs/COMPAT_MATRIX.md"),
              ".",
            ),
            sx(h.div, stylex.props(styles.controlsBar)).children(
              sx(h.div, stylex.props(styles.pillRow)).children(
                ...COMPAT_FILTERS.map((filter) =>
                  sx(
                    h.button,
                    stylex.props(
                      styles.pillBtn,
                      model.compatFilter === filter && styles.pillBtnActive,
                    ),
                  )
                    .attr("type", "button")
                    .on("click", AppMessage.SetCompatFilter({ filter }))
                    .children(filter),
                ),
              ),
              sx(h.input, stylex.props(styles.searchInput))
                .attrs({
                  type: "search",
                  "aria-label": "Filter compatibility commands",
                  placeholder: "Filter command or flag…",
                })
                .value(model.compatQuery)
                .on("input", ({ value }) => AppMessage.SetCompatQuery({ query: value })),
            ),
            sx(h.div, stylex.props(styles.tableWrap)).children(
              visibleCompat.length === 0
                ? sx(h.div, stylex.props(styles.emptyState)).children(
                    `No commands match "${model.compatQuery}".`,
                  )
                : sx(h.table, stylex.props(styles.table)).children(
                    h.thead.children(
                      h.tr.children(
                        sx(h.th, stylex.props(styles.th)).children("Command"),
                        sx(h.th, stylex.props(styles.th)).children("Default Mode"),
                        sx(h.th, stylex.props(styles.th)).children("Supported Flags / Behavior"),
                      ),
                    ),
                    h.tbody.children(
                      ...visibleCompat.map((row, idx) =>
                        sx(h.tr, stylex.props(idx % 2 === 1 && styles.trAlt)).children(
                          sx(h.td, stylex.props(styles.td)).children(
                            sx(h.div, stylex.props(styles.tdMono)).children(row.command),
                            sx(h.div, stylex.props(styles.metaNote)).children(
                              `${row.subsystem} · ${row.activation}`,
                            ),
                          ),
                          sx(h.td, stylex.props(styles.td)).children(renderModeLabel(h, row.mode)),
                          sx(h.td, stylex.props(styles.td)).children(
                            sx(h.div, stylex.props(styles.tdMuted)).children(row.flags),
                            h.div.children(row.notes),
                          ),
                        ),
                      ),
                    ),
                  ),
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children("Ecosystem compatibility"),
            sx(h.ul, stylex.props(styles.bulletList)).children(
              ...ECOSYSTEM_COMPAT.map((eco) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  sx(h.strong, stylex.props(styles.strong)).children(eco.name),
                  " ",
                  sx(h.span, stylex.props(styles.statusInline)).children(`(${eco.status})`),
                  " — ",
                  eco.detail,
                ),
              ),
            ),
          ),

        sx(h.section, stylex.props(styles.section))
          .attr("id", "architecture")
          .children(
            sx(h.h2, stylex.props(styles.sectionHeading)).children(
              "Strangler Fig architecture & safety",
            ),
            sx(h.p, stylex.props(styles.sectionIntro)).children(
              "nix-rs migrates Nix safely one subsystem at a time. No command flips its default to Native until it passes byte-for-bit differential verification with measurable speed and memory gains.",
            ),
            sx(h.div, stylex.props(styles.diagramWrap)).children(
              h.picture.children(
                h.source
                  .attr("media", "(prefers-color-scheme: dark)")
                  .attr("srcset", ARCHITECTURE_SVG_DARK),
                sx(h.img, stylex.props(styles.diagramImg))
                  .attr("src", ARCHITECTURE_SVG_LIGHT)
                  .attr("alt", "nix-rs architecture diagram"),
              ),
            ),
            sx(h.ul, stylex.props(styles.itemListCompact)).children(
              ...STRANGLER_STAGES.map((stage) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  h.div.children(
                    sx(h.span, stylex.props(styles.stageTitle)).children(stage.mode),
                    sx(h.span, stylex.props(styles.stageMeta)).children(
                      `${stage.badge} · ${stage.trigger}`,
                    ),
                  ),
                  sx(h.p, stylex.props(styles.stageDesc)).children(stage.description),
                ),
              ),
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children(
              "6-crate Rust workspace (~50.6k LoC, zero C++)",
            ),
            sx(h.p, stylex.props(styles.paragraph)).children(
              "50,557 total lines of Rust across source and tests. Pure-logic crates forbid ",
              sx(h.code, stylex.props(styles.inlineCode)).children("unsafe"),
              " at compile time; 21 unsafe sites were eliminated (54 → 33 total) using safe ",
              sx(h.code, stylex.props(styles.inlineCode)).children("rustix"),
              " wrappers and cyclic arena builders. Every remaining block carries a ",
              sx(h.code, stylex.props(styles.inlineCode)).children("// SAFETY:"),
              " justification in ",
              renderExternalLink(h, UNSAFE_AUDIT_URL, "docs/UNSAFE_AUDIT.md"),
              ".",
            ),
            sx(h.ul, stylex.props(styles.itemListCompact)).children(
              ...CRATES.map((c) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  h.div.children(
                    sx(h.span, stylex.props(styles.crateName)).children(c.name),
                    sx(h.span, stylex.props(styles.crateMeta)).children(
                      `${c.srcLoc} src LoC · ${c.unsafeStatus} · ${c.unsafeCount} unsafe`,
                    ),
                  ),
                  sx(h.p, stylex.props(styles.crateDesc)).children(c.role),
                ),
              ),
            ),
            sx(h.p, stylex.props(styles.tableNote)).children(
              "*nix-rs-store/src/lib.rs enforces #![forbid(unsafe_code)] with 0 unsafe sites; 1 non-Linux #[ignore]d benchmark test uses libc::getrusage. On macOS, Seatbelt sandboxing has 0 unsafe sites and APFS clonefile runs through safe rustix::fs::fclonefileat.",
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children("Not yet native / known gaps"),
            sx(h.p, stylex.props(styles.paragraph)).children(
              "Honest status as of v0.1.5. See ",
              renderExternalLink(h, COMPAT_MATRIX_URL, "docs/COMPAT_MATRIX.md"),
              " and ",
              renderExternalLink(h, BREAKING_CHANGES_URL, "docs/BREAKING_CHANGES.md"),
              " for exact flags and migration notes.",
            ),
            sx(h.ul, stylex.props(styles.bulletList)).children(
              ...KNOWN_GAPS.map((gap) =>
                sx(h.li, stylex.props(styles.bulletItem)).children(
                  sx(h.strong, stylex.props(styles.strong)).children(`${gap.label}: `),
                  gap.detail,
                ),
              ),
            ),

            sx(h.h3, stylex.props(styles.subHeading)).children("Integration snippets"),
            sx(h.ul, stylex.props(styles.itemList)).children(
              sx(h.li, stylex.props(styles.bulletItem)).children(
                renderCodeBlock(h, model, {
                  key: "flake-snippet",
                  title: "flake.nix",
                  code: FLAKE_SNIPPET,
                }),
              ),
              sx(h.li, stylex.props(styles.bulletItem)).children(
                renderCodeBlock(h, model, {
                  key: "direnv-snippet",
                  title: ".envrc (nix-direnv fast path)",
                  code: DIRENV_SNIPPET,
                }),
              ),
            ),
          ),

        sx(h.footer, stylex.props(styles.footer)).children(
          h.span.children(
            "nix-rs by ",
            renderExternalLink(h, "https://github.com/osbyrne", "Oscar Byrne"),
            " · MIT OR Apache-2.0 · ",
            renderExternalLink(h, PLAN_URL, "PLAN.md"),
            " · ",
            renderExternalLink(h, UNSAFE_AUDIT_URL, "Unsafe Audit"),
            ".",
          ),
        ),
      ),
    );
  },
});

const applyDocumentStyles = () => {
  const htmlProps = stylex.props(styles.html);
  if (htmlProps.className) {
    document.documentElement.className = htmlProps.className;
  }
  const bodyProps = stylex.props(styles.body);
  if (bodyProps.className) {
    document.body.className = bodyProps.className;
  }
};

applyDocumentStyles();

const root = document.getElementById("app");
if (!root) {
  throw new Error("Missing #app mount element");
}

const Main = BrowserHost.mount(App, {}, root);

Effect.runFork(Layer.launch(Main));
