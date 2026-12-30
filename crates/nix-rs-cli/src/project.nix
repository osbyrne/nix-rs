kind: target:
let
  optional = value:
    let result = builtins.tryEval (builtins.deepSeq value value);
    in if result.success then result.value else null;
  outputs = target.outputs or [];
in
  if kind == "run" && (target.type or null) == "app" && builtins.isString (target.program or null)
  then {
    kind = "app";
    program = builtins.unsafeDiscardStringContext target.program;
    context = builtins.getContext target.program;
  }
  else if builtins.isAttrs target && target ? drvPath then
    { kind = "drv"; drvPath = target.drvPath; }
    // (if kind == "dev" then {} else {
      outputName = target.outputName or null;
      firstOutput = if builtins.isList outputs && outputs != [] then builtins.head outputs else null;
    })
    // (if kind == "run" then {
      mainProgram = optional (target.meta.mainProgram or null);
      pname = target.pname or null;
      name = target.name or null;
    } else if kind == "build" then {
      outputsToInstall = optional (target.meta.outputsToInstall or null);
    } else {})
  else throw "selected attribute is not a derivation or runnable app"
