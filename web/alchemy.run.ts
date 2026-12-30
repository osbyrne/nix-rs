import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Effect from "effect/Effect";

export default Alchemy.Stack(
  "nix-rs",
  {
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
  },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage;
    const site = yield* Cloudflare.Website.StaticSite("Website", {
      name: stage === "prod" ? "nix-rs" : `nix-rs-${stage}`,
      main: "./src/worker.ts",
      workersDev: stage !== "prod",
      routes:
        stage === "prod"
          ? [
              { pattern: "osbyrne.me/nix-rs", zoneId: "0cb5a43c6c2deaef9350d35778c30df4" },
              { pattern: "osbyrne.me/nix-rs/*", zoneId: "0cb5a43c6c2deaef9350d35778c30df4" },
            ]
          : [],
      command: "bun run build",
      outdir: "dist",
      memo: {
        include: ["src/**", "public/**", "index.html", "package.json", "vite.config.ts"],
        lockfile: true,
      },
      dev: {
        command: "bun run dev",
      },
      assets: {
        htmlHandling: "none",
        notFoundHandling: "none",
        runWorkerFirst: true,
      },
    });

    return {
      url: stage === "prod" ? "https://osbyrne.me/nix-rs/" : site.url,
    };
  }),
);
