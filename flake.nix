{
  description = "nix-rs: high-performance drop-in Rust rewrite of Nix built with Forge";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    forge = {
      url = "github:0xtlt/forge";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, forge }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system:
          let
            pkgs = import nixpkgs { inherit system; };
          in
          f { inherit pkgs system; });
    in
    {
      devShells = forAllSystems ({ pkgs, system }: {
        default = pkgs.mkShell {
          name = "nix-rs-dev";
          packages = [
            forge.packages.${system}.default
            pkgs.python3
            pkgs.git
            pkgs.hyperfine
            pkgs.time
            pkgs.jq
          ];
          shellHook = ''
            export NIX_RS_BUILD_TOOL="forge"
          '';
        };
        website = pkgs.mkShell {
          name = "nix-rs-website";
          packages = [
            pkgs.bun
            pkgs.typescript
            pkgs.oxlint
            pkgs.oxfmt
          ];
        };
      });

      packages = forAllSystems ({ pkgs, ... }: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "nix-rs";
          version = "0.0.1";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeCheckInputs = [ pkgs.git ];
        };
      });
    };
}
