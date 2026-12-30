request: outputs:
let
  # Only force the leaves belonging to a known output schema. In particular
  # 'lib' may contain functions, infinite structures or platform-specific code.
  descriptions = {
    packages = "package";
    legacyPackages = "package";
    defaultPackage = "package";
    checks = "CI test";
    devShells = "development environment";
    devShell = "development environment";
    formatter = "formatter";
    apps = "app";
    defaultApp = "app";
  };
  grouped = [ "packages" "legacyPackages" "checks" "devShells" "apps" ];
  children = f: attrs: { children = builtins.mapAttrs f attrs; };
  leaf = kind: system: name: v:
    let
      what = if kind == "hydraJobs" then "Hydra CI test"
        else if kind == "nixosConfigurations" then "NixOS configuration"
        else descriptions.${kind};
      path = kind + "." + system + "." + name;
      common = {
        inherit what;
        forSystems = [ system ];
        shortDescription = let d = builtins.tryEval (v.meta.description or ""); in if d.success then d.value else "";
      };
    in if what == "app" then
      if request.check && ((v.type or null) != "app" || !(builtins.isString (v.program or null)))
      then throw ("invalid app at " + path) else common
    else if (v.type or null) != "derivation" || !(builtins.isString (v.name or null))
      || (request.check && !(builtins.isString (v.drvPath or null)))
    then throw ("expected a derivation at " + path)
    else common // { derivation.name = v.name; };
  systemOutput = kind: system: v:
    if !request.all && system != request.system then { filtered = true; }
    else if kind == "legacyPackages" && !request.legacy then { isLegacy = true; }
    else if builtins.elem kind grouped then children (leaf kind system) v
    else leaf kind system "default" v;
  hydra = depth: name: job:
    if (job.type or null) == "derivation" then leaf "hydraJobs" job.system name job
    else if depth >= request.maxDepth then throw ("hydraJobs nesting limit exceeded at " + name)
    else children (hydra (depth + 1)) job;
  machine = name: cfg:
    let system = cfg.pkgs.stdenv.system;
    in if !request.all && system != request.system then { filtered = true; }
    else builtins.removeAttrs (leaf "nixosConfigurations" system name cfg.config.system.build.toplevel)
      [ "shortDescription" ];
  inspect = kind: v:
    if builtins.hasAttr kind descriptions then children (systemOutput kind) v
    else if kind == "hydraJobs" then children (hydra 0) v
    else if kind == "nixosConfigurations" then children machine v
    else if kind == "templates" then children (name: t:
      if request.check && (!(t ? path) || !(builtins.isString (t.description or null)))
      then throw ("invalid template " + name)
      else { what = "template"; shortDescription = t.description or ""; }) v
    else if kind == "overlays" then children (name: f:
      if request.check && (!(builtins.isFunction f) || !(builtins.isFunction (f {})))
      then throw ("invalid overlay " + name) else { what = "Nixpkgs overlay"; }) v
    else if kind == "nixosModules" then children (name: m:
      if request.check && !(builtins.isFunction m || builtins.isAttrs m)
      then throw ("invalid module " + name) else { what = "NixOS module"; }) v
    else { unknown = true; };
in builtins.mapAttrs inspect outputs
