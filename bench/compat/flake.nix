{
  description = "Development environment with a locked local input";
  inputs.tools.url = "path:./tools";

  outputs = { self, tools }: {
    devShells.x86_64-linux.default = derivation {
      name = "project-shell";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-c" ''mkdir "$out"'' ];
      manifest = tools.packages.x86_64-linux.default;
      shellHook = "export RUST_BACKTRACE=1";
    };

    lib.ci = map (target: {
      inherit target;
      inherit (tools.lib.toolchain) compiler components;
      checks = [ "build" "test" ];
    }) tools.lib.toolchain.targets;
  };
}
