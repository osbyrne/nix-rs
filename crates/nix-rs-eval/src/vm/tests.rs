use super::*;
use crate::{compile, parse};

fn eval(source: &str, output: Output) -> Result<String> {
    evaluate(&compile(&parse(source).unwrap()), output)
}

fn json(source: &str) -> String {
    eval(source, Output::Json).unwrap()
}

#[test]
fn compact_values_and_shared_thunks() {
    assert!(std::mem::size_of::<Value>() <= 16);
    // Recomputing x would allocate a different set and print it twice.
    let shared = "let x = { a = 1; }; in [ x x ]";
    assert_eq!(
        eval(shared, Output::Nix).unwrap(),
        "[ { a = 1; } «repeated» ]"
    );
    assert_eq!(json(shared), r#"[{"a":1},{"a":1}]"#);
}

#[test]
fn output_matches_nix_for_sharing_functions_and_exponents() {
    assert_eq!(json("let x = [x]; in x == x"), "true");
    assert_eq!(
        eval("let x = [x]; in x", Output::Nix).unwrap(),
        "[ [ «repeated» ] ]"
    );
    assert_eq!(
        eval("let x = []; in [x x]", Output::Nix).unwrap(),
        "[ [ ] [ ] ]"
    );
    assert_eq!(
        eval("let f = x: y: x; in f 1", Output::Nix).unwrap(),
        "«lambda f @ «string»:1:12»"
    );
    assert_eq!(
        json("[ (1.0 / 100000) 1000000000000000.0 ]"),
        "[1e-05,1e+15]"
    );
}

#[test]
fn cycles_are_detected_only_when_demanded() {
    for s in [
        "let x = x; in x",
        "let x = y; y = x; in x + 1",
        "(rec { a = a; }).a",
        "let x = [x]; in x",
        "let x = [x]; in toString x",
        "let x = [x]; y = [y]; in x == y",
        "let x = { outPath = x; }; in toString x",
    ] {
        assert!(
            eval(s, Output::Json)
                .unwrap_err()
                .contains("infinite recursion"),
            "{s}"
        );
    }
    assert_eq!(json("let x = x; in (y: 7) x"), "7");
    assert_eq!(json("let s = { self = s; n = 5; }; in s.self.self.n"), "5");
    assert_eq!(
        json("let x = x; in [ (false && x) (true || x) (false -> x) ({ a = x; } ? a) ]"),
        "[false,true,true,true]"
    );
}

#[test]
fn lexical_captures_defaults_and_namespaces() {
    assert_eq!(
        json("with { a = 3; }; let f = b: c: a + b + c; in with { a = 10; }; f 4 5"),
        "12"
    );
    assert_eq!(json("let a = 1; in with (throw \"unused\"); a"), "1");
    assert_eq!(json("with { a = 4; }; with { b = a + 1; }; a * b"), "20");
    assert_eq!(
        json("({a ? b + 1, b ? 4, ...}@args: [ a b args ]) { c = true; }"),
        r#"[5,4,{"c":true}]"#
    );
    assert_eq!(json("({a ? a}: a) { a = 42; }"), "42");
    for s in ["({x}: x) {}", "({x}: x) { x = 1; y = 2; }", "({x}: x) 1"] {
        assert!(eval(s, Output::Json).is_err());
    }
}

#[test]
fn recursive_sets_dynamic_keys_and_inheritance() {
    assert_eq!(
        json(
            r#"let n = 9; in rec {
        inherit n; inherit (source) x; source.x = n;
        key = "a"; __overrides.key = "b";
        ${key} = x; ${null} = assert false; null;
    }"#
        ),
        r#"{"__overrides":{"key":"b"},"b":9,"key":"b","n":9,"source":{"x":9},"x":9}"#
    );
    assert_eq!(json("({a.b = 1; a.c = 2;} // {a.d = 3;}).a.b or 42"), "42");
    assert_eq!(json(r#"{} ? absent.${throw "unused"}"#), "false");
    assert!(eval(r#"let k = "a"; in { a = 1; ${k} = 2; }"#, Output::Json).is_err());
}

#[test]
fn builtin_applications_remain_lazy() {
    assert_eq!(
        json("let f = map (x: 2 * x); in builtins.head (f [ 3 (throw \"unused\") ])"),
        "6"
    );
    assert_eq!(
        json("builtins.elemAt (builtins.genList (n: assert n == 7; n) 10) 7"),
        "7"
    );
    assert_eq!(
        json("builtins.length (builtins.genList (x: throw \"bad\") 10)"),
        "10"
    );
    assert_eq!(json("builtins.tail ([ 1 2 ] ++ [ 3 ])"), "[2,3]");
    assert!(eval("builtins.seq (throw \"bad\") 2", Output::Json)
        .unwrap_err()
        .contains("bad"));
}

#[test]
fn operators_and_coercions() {
    assert_eq!(
        json("[ (-7 / 3) (5 * 0.5) (1 < 2) (2 >= 3) (!false) (true -> false) ]"),
        "[-2,2.5,true,false,true,false]"
    );
    assert_eq!(
        json(r#"[ ({a = [1 2];} == {a = [1 2];}) ([1 (throw "bad")] != [2 3]) ]"#),
        "[true,true]"
    );
    assert_eq!(
        eval(
            r#""x${toString [1 true 2]}-${{ __toString = self: "ok"; }}""#,
            Output::Raw
        )
        .unwrap(),
        "x1 1 2-ok"
    );
    assert_eq!(json(r#""a\n" + "${"λ"}""#), r#""a\nλ""#);
    for s in [
        "assert false; 1",
        "1 / 0",
        "9223372036854775807 + 1",
        "true && 1",
        r#""${42}""#,
        "builtins.length (builtins.genList 2 1)",
        "builtins.genList (x: x) 9223372036854775807",
    ] {
        assert!(eval(s, Output::Json).is_err(), "{s}");
    }
}

#[test]
fn deep_execution_forcing_rendering_and_drop_use_the_heap() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            assert_eq!(
                json("let f = n: if n == 0 then 0 else 1 + f (n - 1); in f 30000"),
                "30000"
            );
            assert_eq!(
                json("let f = n: x: if n == 0 then x else f (n - 1) (x + 1); in f 20000 0"),
                "20000"
            );
            let s = json("let f = n: if n == 0 then [] else [ (f (n - 1)) ]; in f 12000");
            assert_eq!(s, format!("{}{}", "[".repeat(12001), "]".repeat(12001)));
            assert_eq!(
                json("builtins.foldl' (acc: x: acc + x) 0 (builtins.genList (i: i + 1) 10000)"),
                "50005000"
            );
            assert_eq!(
                json("builtins.length (builtins.filter (x: x < 100) (builtins.genList (i: i) 5000))"),
                "100"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn core_builtins_lists_attrs_json_hashes_and_placeholder() {
    assert_eq!(
        json("builtins.attrNames { z = 1; a = 2; m = 3; }"),
        r#"["a","m","z"]"#
    );
    assert_eq!(
        json("builtins.attrValues { b = 2; a = 1; }"),
        "[1,2]"
    );
    assert_eq!(
        json(
            r#"builtins.listToAttrs [
                { name = "a"; value = 1; }
                { name = "a"; value = throw "shadowed"; }
                { name = "b"; value = 2; }
            ]"#
        ),
        r#"{"a":1,"b":2}"#
    );
    assert_eq!(
        json(
            r#"builtins.attrNames (builtins.listToAttrs [ { name = "x"; value = throw "lazy"; } ])"#
        ),
        r#"["x"]"#
    );
    assert_eq!(
        json("builtins.foldl' (acc: x: acc + x) 0 [ 1 2 3 4 5 ]"),
        "15"
    );
    assert_eq!(
        json(r#"builtins.foldl' (acc: x: acc + 1) 0 [ (throw "a") (throw "b") ]"#),
        "2"
    );
    assert!(
        eval(r#"builtins.foldl' (acc: x: acc) (throw "init") []"#, Output::Json)
            .unwrap_err()
            .contains("init")
    );
    assert_eq!(
        json("builtins.filter (x: x > 2) [ 1 2 3 4 5 ]"),
        "[3,4,5]"
    );
    assert_eq!(
        json(r#"builtins.length (builtins.filter (x: true) [ (throw "lazy") ])"#),
        "1"
    );
    assert_eq!(
        json(r#"builtins.fromJSON (builtins.toJSON { b = [ 1 1.5 true false null "hi" ]; a = {}; })"#),
        r#"{"a":{},"b":[1,1.5,true,false,null,"hi"]}"#
    );
    assert_eq!(
        json(r#"[ (builtins.typeOf (builtins.fromJSON "1")) (builtins.typeOf (builtins.fromJSON "1.0")) (builtins.typeOf (builtins.fromJSON "1e2")) ]"#),
        r#"["int","float","float"]"#
    );
    assert_eq!(
        json(r#"[ (builtins.hashString "md5" "abc") (builtins.hashString "sha1" "abc") (builtins.hashString "sha256" "abc") (builtins.hashString "sha512" "abc") ]"#),
        r#"["900150983cd24fb0d6963f7d28e17f72","a9993e364706816aba3e25717850c26c9cd0d89d","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"]"#
    );
    assert_eq!(
        json(r#"[ (builtins.placeholder "out") (builtins.placeholder "dev") ]"#),
        r#"["/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9","/02qcpld1y6xhs5gz9bchpxaw0xdhmsp5dv88lh25r2ss44kh8dxz"]"#
    );
}

#[test]
fn filesystem_builtins_and_paths() {
    use std::{fs, os::unix::fs::symlink};
    let root = std::env::temp_dir().join(format!("nix-rs-eval-fs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("sub")).unwrap();
    let file = root.join("hello.txt");
    fs::write(&file, "hello world\n").unwrap();
    symlink("/does/not/exist", root.join("dangling")).unwrap();

    let dir_s = root.to_str().unwrap();
    let file_s = file.to_str().unwrap();
    let expr = format!(
        r#"{{
            content = builtins.readFile "{file_s}";
            contentPath = builtins.readFile {file_s};
            sha256 = builtins.hashFile "sha256" "{file_s}";
            md5 = builtins.hashFile "md5" {file_s};
            sha1 = builtins.hashFile "sha1" "{file_s}";
            sha512 = builtins.hashFile "sha512" "{file_s}";
            dir = builtins.readDir "{dir_s}";
            existsReg = builtins.pathExists "{file_s}";
            existsDangling = builtins.pathExists "{dir_s}/dangling";
            existsMissing = builtins.pathExists "{dir_s}/missing";
            joined = toString ({dir_s} + "/hello.txt");
        }}"#
    );
    let out = json(&expr);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["content"], "hello world\n");
    assert_eq!(parsed["contentPath"], "hello world\n");
    assert_eq!(
        parsed["sha256"],
        "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"
    );
    assert_eq!(parsed["md5"], "6f5902ac237024bdd0c176cb93063dc4");
    assert_eq!(parsed["sha1"], "22596363b3de40b06f981fb85d82312e8c0ed511");
    assert_eq!(
        parsed["sha512"],
        "db3974a97f2407b7cae1ae637c0030687a11913274d578492558e39c16c017de84eacdc8c62fe34ee4e12b4b1428817f09b6a2760c3f8a664ceae94d2434a593"
    );
    assert_eq!(
        parsed["dir"],
        serde_json::json!({
            "dangling": "symlink",
            "hello.txt": "regular",
            "sub": "directory"
        })
    );
    assert_eq!(parsed["existsReg"], true);
    assert_eq!(parsed["existsDangling"], true);
    assert_eq!(parsed["existsMissing"], false);
    assert_eq!(parsed["joined"], file_s);

    assert!(eval(&format!(r#"builtins.hashFile "sha256" "{dir_s}""#), Output::Json).is_err());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn derivations_and_string_contexts_match_upstream_bit_for_bit() {
    // Exact graph from crates/nix-rs-core/tests/drvs/graph.nix
    let graph = r#"
      let
        mk = attrs: derivation ({ system = "x86_64-linux"; builder = "/bin/sh"; } // attrs);
        multi = mk { name = "p0-multi"; outputs = [ "out" "dev" ]; args = [ "hello\nworld" "a\tb\r" "a\"\\b" ]; zzz = "foo"; aaa = "bar"; };
        fixed = mk { name = "p0-fixed"; outputHashMode = "recursive"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" "abc"; };
        structured = mk { name = "p0-structured"; __structuredAttrs = true; example = { z = true; x = [ "foo" 2 null ]; }; };
        root = mk { name = "p0-root"; inherit fixed structured; libs = [ multi multi.dev ]; src = builtins.toFile "src" "abc"; };
      in {
        multiDrv = multi.drvPath;
        multiOut = multi.outPath;
        multiDev = multi.dev.outPath;
        fixedDrv = fixed.drvPath;
        fixedOut = fixed.outPath;
        structuredDrv = structured.drvPath;
        structuredOut = structured.outPath;
        rootDrv = root.drvPath;
        rootOut = root.outPath;
      }
    "#;
    let parsed: serde_json::Value = serde_json::from_str(&json(graph)).unwrap();
    assert_eq!(
        parsed["multiDrv"],
        "/nix/store/w6yc8f0i8q4gclklwz3xdzyrdncy931l-p0-multi.drv"
    );
    assert_eq!(
        parsed["multiOut"],
        "/nix/store/pkp38sm7ff352kdv58pas07q2wy71wbj-p0-multi"
    );
    assert_eq!(
        parsed["multiDev"],
        "/nix/store/lwqd71gzmifxsf6isb8ha0h5z6x5hkb3-p0-multi-dev"
    );
    assert_eq!(
        parsed["fixedDrv"],
        "/nix/store/419zysfmivrmjsb5g2xjir12kfzga90j-p0-fixed.drv"
    );
    assert_eq!(
        parsed["fixedOut"],
        "/nix/store/dscha2z3mjqnnbwjm9ny71b5vd7kf4mn-p0-fixed"
    );
    assert_eq!(
        parsed["structuredDrv"],
        "/nix/store/vns6jk28kgaadr864h8bl78drkmjk6xn-p0-structured.drv"
    );
    assert_eq!(
        parsed["structuredOut"],
        "/nix/store/77zcfm0p69j7i95w97h3xkd7bm72098x-p0-structured"
    );
    assert_eq!(
        parsed["rootDrv"],
        "/nix/store/kfzc339rkwhq3h3s3prb6mv53z36ya5v-p0-root.drv"
    );
    assert_eq!(
        parsed["rootOut"],
        "/nix/store/2qj88wp0k5izwds7zymdyx9i228kfiqn-p0-root"
    );

    // Transitive drvPath (DrvDeep) closure matches upstream Nix
    assert_eq!(
        eval(
            r#"let
                a = derivation { name = "a"; system = "x86_64-linux"; builder = "/bin/sh"; };
                b = derivation { name = "b"; system = "x86_64-linux"; builder = "/bin/sh"; dep = a; };
                c = derivation { name = "c"; system = "x86_64-linux"; builder = "/bin/sh"; drvRef = b.drvPath; };
            in c.outPath"#,
            Output::Raw
        )
        .unwrap(),
        "/nix/store/jyrhpjs0s5jj21h1jq02mjai2hd2235q-c"
    );

    // String context propagation across +, interpolation, toString, toJSON, concatStringsSep
    let ctx_test = r#"
      let
        a = derivation { name = "a"; system = "x86_64-linux"; builder = "/bin/sh"; };
        b = derivation { name = "b"; system = "x86_64-linux"; builder = "/bin/sh"; };
        f = builtins.toFile "src" "abc";
        concat = a.outPath + "-" + b.drvPath;
        interp = "${a} ${f}";
        asJson = builtins.toJSON { x = a; y = [ b.drvPath f ]; };
        discarded = builtins.unsafeDiscardStringContext concat;
      in {
        concatCtx = builtins.getContext concat;
        interpCtx = builtins.getContext interp;
        jsonCtx = builtins.getContext asJson;
        hasConcat = builtins.hasContext concat;
        hasDiscarded = builtins.hasContext discarded;
        eqIgnoresCtx = a.outPath == builtins.unsafeDiscardStringContext a.outPath;
        appended = builtins.getContext (builtins.appendContext "hi" (builtins.getContext a.outPath));
      }
    "#;
    let parsed: serde_json::Value = serde_json::from_str(&json(ctx_test)).unwrap();
    assert_eq!(parsed["hasConcat"], true);
    assert_eq!(parsed["hasDiscarded"], false);
    assert_eq!(parsed["eqIgnoresCtx"], true);
    assert_eq!(
        parsed["concatCtx"],
        serde_json::json!({
            "/nix/store/7g5giqf764p3y3zv7a8rqsy9sqqq5kw4-a.drv": { "outputs": ["out"] },
            "/nix/store/dsvph895is8lh67mkss2l0hk90ps1lgb-b.drv": { "allOutputs": true }
        })
    );
    assert_eq!(
        parsed["interpCtx"],
        serde_json::json!({
            "/nix/store/7g5giqf764p3y3zv7a8rqsy9sqqq5kw4-a.drv": { "outputs": ["out"] },
            "/nix/store/f9hn90l51x8z13cis7w3d4z3933pqkh4-src": { "path": true }
        })
    );
    assert_eq!(
        parsed["jsonCtx"],
        serde_json::json!({
            "/nix/store/7g5giqf764p3y3zv7a8rqsy9sqqq5kw4-a.drv": { "outputs": ["out"] },
            "/nix/store/dsvph895is8lh67mkss2l0hk90ps1lgb-b.drv": { "allOutputs": true },
            "/nix/store/f9hn90l51x8z13cis7w3d4z3933pqkh4-src": { "path": true }
        })
    );
    assert_eq!(
        parsed["appended"],
        serde_json::json!({
            "/nix/store/7g5giqf764p3y3zv7a8rqsy9sqqq5kw4-a.drv": { "outputs": ["out"] }
        })
    );

    // Disallowed context sites must reject strings with context
    let mk_a = r#"let a = derivation { name = "a"; system = "x86_64-linux"; builder = "/bin/sh"; }; in "#;
    for expr in [
        r#"{ ${a.outPath} = 1; }"#,
        r#"{ a = 1; }.${a.outPath} or 2"#,
        r#"{ a = 1; } ? ${a.outPath}"#,
        r#"builtins.listToAttrs [ { name = a.outPath; value = 1; } ]"#,
        r#"builtins.fromJSON (builtins.toJSON a.outPath)"#,
        r#"builtins.placeholder a.outPath"#,
        r#"builtins.toFile "x" a.outPath"#,
        r#"/etc + a.outPath"#,
    ] {
        assert!(
            eval(&format!("{mk_a}{expr}"), Output::Json).is_err(),
            "expected context error for: {expr}"
        );
    }
}
