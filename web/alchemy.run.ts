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
    yield* Cloudflare.Website.StaticSite("Website", {
      name: "nix-rs",
      main: "./src/worker.ts",
      routes: [{ pattern: "osbyrne.me/nix-rs*", zoneName: "osbyrne.me" }],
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
        runWorkerFirst: true,
      },
    });

    return {
      url: "https://osbyrne.me/nix-rs",
    };
  }),
);
