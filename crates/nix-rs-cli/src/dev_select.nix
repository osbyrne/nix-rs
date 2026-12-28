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
  if builtins.isAttrs target && builtins.hasAttr "drvPath" target
  then target.drvPath
  else throw ("attribute '" + request.fragment + "' is not a derivation")
