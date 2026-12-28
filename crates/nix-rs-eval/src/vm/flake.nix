fetch: request:
let
  # Each lock node has one shared thunk, including nodes reached via follows.
  load = args: fetch (builtins.toJSON args);
  make = src: inputs: isFlake:
    let
      sourceInfo = src.info;
      outPath = sourceInfo.outPath + (if src.dir == "" then "" else "/" + src.dir);
      manifest = import src.file;
      outputs = manifest.outputs (inputs // { self = result; });
      result = outputs // sourceInfo // {
        inherit inputs outputs sourceInfo outPath;
        _type = "flake";
      };
    in if isFlake then result else sourceInfo // { inherit sourceInfo outPath; };

  locked = src:
    let
      lock = src.lock;
      sources = builtins.mapAttrs (id: node:
        if id == lock.root then src else
        let
          parent = sources.${node.parent or lock.root};
          child = load { parent = parent.id; inherit (node) locked; };
        in if node ? parent && node.locked.type == "path" then
          child // {
            info = parent.info;
            dir = (if parent.dir == "" then "" else parent.dir + "/") + node.locked.path;
          }
        else child
      ) lock.nodes;
      flakes = builtins.mapAttrs (id: node:
        make sources.${id} (builtins.mapAttrs (name: target: flakes.${target}) node.inputs)
          (node.flake or true)
      ) lock.nodes;
    in flakes.${lock.root};

  # Without a lock, resolve explicit URLs relative to the declaring flake.
  # A child with its own lock starts a fresh lock scope.
  resolve = src:
    if src.lock != null then locked src else
    let
      manifest = import src.file;
      declarations = builtins.removeAttrs (manifest.inputs or {}) [ "self" ];
      follow = path: builtins.foldl' (flake: name: flake.inputs.${name}) result
        (builtins.filter builtins.isString (builtins.split "/" path));
      inputs = builtins.mapAttrs (name: spec:
        if spec ? follows then follow spec.follows
        else if request.noUpdate then throw ("missing lock for flake input " + name)
        else let
          isFlake = spec.flake or true;
          child = load {
            parent = src.id;
            readLock = isFlake;
            url = toString (spec.url or (throw ("missing URL for input " + name)));
          };
        in if isFlake then resolve child else make child {} false
      ) declarations;
      result = make src inputs true;
    in result;
  root = resolve (load { root = true; readLock = request.readLock; });
in root.outputs
