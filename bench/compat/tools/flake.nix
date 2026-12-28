{
  description = "Small, dependency-free development tools";

  outputs = { self }: {
    lib.toolchain = {
      compiler = "rustc";
      components = [ "clippy" "rustfmt" ];
      targets = [ "aarch64-linux" "x86_64-linux" ];
    };

    packages.x86_64-linux.default = derivation {
      name = "toolchain-manifest";
      system = "x86_64-linux";
      builder = "/bin/sh";
      args = [ "-c" ''echo "$manifest" > "$out"'' ];
      manifest = builtins.toJSON self.lib.toolchain;
    };
  };
}
