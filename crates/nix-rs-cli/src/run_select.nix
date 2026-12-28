request: outputs:
let
  step = state: key:
    if state.found && builtins.isAttrs state.value && builtins.hasAttr key state.value
    then { found = true; value = builtins.getAttr key state.value; }
    else { found = false; };
  select = paths:
    if paths == [] then throw ("flake does not provide attribute '" + request.fragment + "'")
    else let selected = builtins.foldl' step { found = true; value = outputs; } (builtins.head paths);
    in if selected.found then selected.value else select (builtins.tail paths);
  target = select request.paths;
in
  if builtins.isAttrs target
     && builtins.hasAttr "type" target
     && target.type == "app"
     && builtins.hasAttr "program" target
     && builtins.isString target.program
  then {
    kind = "app";
    program = builtins.unsafeDiscardStringContext target.program;
    context = builtins.getContext target.program;
  }
  else if builtins.isAttrs target && builtins.hasAttr "drvPath" target then {
    kind = "drv";
    drvPath = target.drvPath;
    outputName = if builtins.hasAttr "outputName" target then target.outputName else null;
    firstOutput =
      if builtins.hasAttr "outputs" target
         && builtins.isList target.outputs
         && target.outputs != []
      then builtins.head target.outputs
      else null;
    mainProgram =
      if builtins.hasAttr "meta" target
         && builtins.isAttrs target.meta
         && builtins.hasAttr "mainProgram" target.meta
         && builtins.isString target.meta.mainProgram
      then target.meta.mainProgram
      else null;
    pname =
      if builtins.hasAttr "pname" target && builtins.isString target.pname
      then target.pname
      else null;
    name =
      if builtins.hasAttr "name" target && builtins.isString target.name
      then target.name
      else null;
  }
  else throw ("attribute '" + request.fragment + "' is neither an app nor a derivation")
