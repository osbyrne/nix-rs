let
  mk = attrs: derivation ({ system = "x86_64-linux"; builder = "/bin/sh"; } // attrs);
  multi = mk { name = "p0-multi"; outputs = [ "out" "dev" ]; args = [ "hello\nworld" "a\tb\r" "a\"\\b" ]; zzz = "foo"; aaa = "bar"; };
  fixed = mk { name = "p0-fixed"; outputHashMode = "recursive"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" "abc"; };
  structured = mk { name = "p0-structured"; __structuredAttrs = true; example = { z = true; x = [ "foo" 2 null ]; }; };
in mk { name = "p0-root"; inherit fixed structured; libs = [ multi multi.dev ]; src = builtins.toFile "src" "abc"; }
