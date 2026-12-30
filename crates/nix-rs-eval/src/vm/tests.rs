use super::*;
use crate::{compile, parse};

fn eval(source: &str, output: Output) -> std::result::Result<String, String> {
    evaluate(&compile(&parse(source).unwrap()), output)
}

fn json(source: &str) -> String {
    eval(source, Output::Json).unwrap()
}

#[test]
fn compact_values_and_shared_thunks() {
    assert_eq!(std::mem::size_of::<Value>(), 8);
    assert_eq!(std::mem::size_of::<EvalCell>(), 8);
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
                json(
                    "builtins.length (builtins.filter (x: x < 100) (builtins.genList (i: i) 5000))"
                ),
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
    assert_eq!(json("builtins.attrValues { b = 2; a = 1; }"), "[1,2]");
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
    assert!(eval(
        r#"builtins.foldl' (acc: x: acc) (throw "init") []"#,
        Output::Json
    )
    .unwrap_err()
    .contains("init"));
    assert_eq!(json("builtins.filter (x: x > 2) [ 1 2 3 4 5 ]"), "[3,4,5]");
    assert_eq!(
        json(r#"builtins.length (builtins.filter (x: true) [ (throw "lazy") ])"#),
        "1"
    );
    assert_eq!(
        json(
            r#"builtins.fromJSON (builtins.toJSON { b = [ 1 1.5 true false null "hi" ]; a = {}; })"#
        ),
        r#"{"a":{},"b":[1,1.5,true,false,null,"hi"]}"#
    );
    assert_eq!(
        json(
            r#"[ (builtins.typeOf (builtins.fromJSON "1")) (builtins.typeOf (builtins.fromJSON "1.0")) (builtins.typeOf (builtins.fromJSON "1e2")) ]"#
        ),
        r#"["int","float","float"]"#
    );
    assert_eq!(
        json(
            r#"[ (builtins.hashString "md5" "abc") (builtins.hashString "sha1" "abc") (builtins.hashString "sha256" "abc") (builtins.hashString "sha512" "abc") ]"#
        ),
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
            named = builtins.path {{ name = "renamed" + ".txt"; path = {file_s}; }};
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
    assert_eq!(
        parsed["named"],
        "/nix/store/akr48svyi8n6b08fz5sqljn6qsaqbjaw-renamed.txt"
    );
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

    assert!(eval(
        &format!(r#"builtins.hashFile "sha256" "{dir_s}""#),
        Output::Json
    )
    .is_err());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn derivations_and_string_contexts_match_upstream_bit_for_bit() {
    assert_eq!(eval(r#"(derivation { name="explicit-false"; system="x86_64-linux"; builder="/bin/sh"; __structuredAttrs=false; }).drvPath"#,Output::Raw).unwrap(),
        "/nix/store/77h5dybnz77dqwl8s8cyp6m0wnzrl1cv-explicit-false.drv");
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
    let mk_a =
        r#"let a = derivation { name = "a"; system = "x86_64-linux"; builder = "/bin/sh"; }; in "#;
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

fn eval_threads(
    source: &str,
    output: Output,
    threads: usize,
) -> std::result::Result<String, String> {
    let program = compile(&parse(source).unwrap());
    evaluate_with_options(&program, EvalOptions { output, threads })
}

#[test]
fn builtin_discriminants_and_value_encoding_roundtrip() {
    for (idx, &(builtin, _, _, _)) in call::BUILTINS.iter().enumerate() {
        assert_eq!(builtin as u8 as usize, idx);
        assert_eq!(Builtin::from_u8(idx as u8), builtin);
    }
    let heap = SharedHeap::new(1);
    for i in [
        i64::MIN,
        -(1 << 47) - 1,
        -(1 << 47),
        (1 << 47) - 1,
        1 << 47,
        i64::MAX,
    ] {
        assert_eq!(Value::integer(i, &heap, 0).kind(&heap), Kind::Int(i));
    }
    let samples = [
        Value::Null,
        Value::Bool(false),
        Value::Bool(true),
        Value::integer(i64::MIN, &heap, 0),
        Value::integer(0, &heap, 0),
        Value::integer(i64::MAX, &heap, 0),
        Value::Float(-0.0),
        Value::Float(std::f64::consts::PI),
        Value::String(ArenaId::new(3, 42)),
        Value::Path(ArenaId::new(1, 999)),
        Value::List(ArenaId::new(2, 123456)),
        Value::Set(ArenaId::new(7, 0)),
        Value::Closure(ArenaId::new(0, 5)),
        Value::Thunk(ArenaId::new(5, 888)),
        Value::With(ArenaId::new(4, 17)),
        Value::Builtin(Builtin::Parallel),
        Value::Partial(Builtin::Foldl, ArenaId::new(6, 777)),
        Value::Partial(Builtin::Parallel, ArenaId::new(2, 333)),
    ];
    for v in samples {
        let cell = EvalCell::new(Value::EMPTY);
        assert_eq!(cell.read(), None);
        cell.write(v);
        let decoded = cell.read().unwrap();
        assert_eq!(decoded.kind(&heap), v.kind(&heap));
        assert_eq!(decoded, v);
    }
}

#[test]
fn atomic_thunk_state_machine_transitions() {
    use std::sync::{Arc, Barrier};

    let heap = SharedHeap::new(1);
    // Uncontended: Unevaluated -> Pending -> Evaluated (no waiter notification needed)
    let t1 = AtomicThunk::new(ThunkExpr::Apply(Value::Null, Value::Null));
    assert!(t1.is_unevaluated());
    assert!(matches!(t1.try_claim(0), ClaimResult::Claimed(_)));
    assert!(!t1.is_unevaluated());
    assert_eq!(t1.owner(), 0);
    assert!(!t1.finish_ok(Value::integer(42, &heap, 0)));
    assert!(matches!(
        t1.try_read_finished(),
        Some(Ok(v)) if v == Value::integer(42, &heap, 0)
    ));

    // Contended: Unevaluated -> Pending -> Awaited -> Evaluated (must notify waiters)
    let t2 = AtomicThunk::new(ThunkExpr::Apply(Value::Null, Value::Null));
    assert!(matches!(t2.try_claim(1), ClaimResult::Claimed(_)));
    assert!(matches!(t2.try_claim(2), ClaimResult::InProgress(1)));
    assert_eq!(t2.mark_awaited(), Ok(1));
    assert!(t2.finish_ok(Value::Bool(true)));
    assert!(matches!(
        t2.try_read_finished(),
        Some(Ok(v)) if v == Value::Bool(true)
    ));

    // Contended failure: Unevaluated -> Pending -> Awaited -> Failed
    let t3 = AtomicThunk::new(ThunkExpr::Apply(Value::Null, Value::Null));
    assert!(matches!(t3.try_claim(0), ClaimResult::Claimed(_)));
    assert_eq!(t3.mark_awaited(), Ok(0));
    assert!(t3.finish_err(0, 17, "boom".into(), false));
    match t3.try_read_finished() {
        Some(Err((prog, off, msg, catchable))) => {
            assert_eq!(prog, 0);
            assert_eq!(off, 17);
            assert_eq!(msg.as_ref(), "boom");
            assert!(!catchable);
        }
        _ => panic!("expected Failed state"),
    }

    // Multi-threaded race on one thunk: exactly 1 winner claims it, all 8 see the result
    let heap = Arc::new(SharedHeap::new(8));
    let tid = heap.thunks.push(
        0,
        AtomicThunk::new(ThunkExpr::Apply(Value::Null, Value::Null)),
    );
    let barrier = Arc::new(Barrier::new(8));
    let winners = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::scope(|s| {
        for worker in 0..8 {
            let heap = Arc::clone(&heap);
            let barrier = Arc::clone(&barrier);
            let winners = Arc::clone(&winners);
            s.spawn(move || {
                barrier.wait();
                let thunk = heap.thunks.get(tid);
                match thunk.try_claim(worker) {
                    ClaimResult::Claimed(_) => {
                        winners.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        if thunk.finish_ok(Value::integer(999, &heap, 0)) {
                            heap.notify_thunk(tid);
                        }
                    }
                    ClaimResult::Evaluated(v) => assert_eq!(v, Value::integer(999, &heap, 0)),
                    ClaimResult::InProgress(_) => {
                        let stripe = heap.wait_stripe(tid);
                        let mut g = stripe.mutex.lock().unwrap();
                        loop {
                            if let Some(Ok(v)) = thunk.try_read_finished() {
                                assert_eq!(v, Value::integer(999, &heap, 0));
                                break;
                            }
                            let _ = thunk.mark_awaited();
                            if let Some(Ok(v)) = thunk.try_read_finished() {
                                assert_eq!(v, Value::integer(999, &heap, 0));
                                break;
                            }
                            g = stripe.cv.wait(g).unwrap();
                        }
                    }
                    ClaimResult::Failed(..) => panic!("unexpected failure"),
                }
            });
        }
    });
    assert_eq!(winners.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn builtins_parallel_and_deep_seq_semantics() {
    for threads in [1, 4] {
        assert_eq!(
            eval_threads("builtins.parallel [ 1 2 ] 3", Output::Json, threads).unwrap(),
            "3"
        );
        assert_eq!(
            eval_threads("builtins.parallel [] 7", Output::Json, threads).unwrap(),
            "7"
        );
        assert_eq!(
            eval_threads(
                r#"builtins.parallel [ (throw "boom") (1 / 0) ] 42"#,
                Output::Json,
                threads
            )
            .unwrap(),
            "42"
        );
        assert!(eval_threads(
            r#"builtins.parallel [ (throw "boom") ] (throw "second")"#,
            Output::Json,
            threads
        )
        .unwrap_err()
        .contains("second"));
        assert!(eval_threads(
            r#"let x = throw "boom"; in builtins.parallel [ x ] x"#,
            Output::Json,
            threads
        )
        .unwrap_err()
        .contains("boom"));
        assert_eq!(
            eval_threads(
                "let x = builtins.parallel [ x ] 42; in x",
                Output::Json,
                threads
            )
            .unwrap(),
            "42"
        );
        assert_eq!(
            eval_threads(
                "let x = builtins.parallel [ (x + 1) (x + 2) ] 42; in x",
                Output::Json,
                threads
            )
            .unwrap(),
            "42"
        );
        assert!(eval_threads("builtins.parallel 1 2", Output::Json, threads).is_err());
        assert!(eval_threads(
            r#"builtins.seq (builtins.parallel [ 1 ] (throw "res")) 42"#,
            Output::Json,
            threads
        )
        .unwrap_err()
        .contains("res"));
        assert_eq!(
            eval_threads("builtins.parallel", Output::Nix, threads).unwrap(),
            "«primop parallel»"
        );
        assert_eq!(
            eval_threads("builtins.parallel [ 1 ]", Output::Nix, threads).unwrap(),
            "«partially applied primop parallel»"
        );
        // deepSeq handles cycles and forces nested errors
        assert_eq!(
            eval_threads(
                "let x = [x]; in builtins.deepSeq x 1",
                Output::Json,
                threads
            )
            .unwrap(),
            "1"
        );
        assert!(eval_threads(
            r#"builtins.deepSeq { a = 1; b = [ (throw "deep") ]; } 42"#,
            Output::Json,
            threads
        )
        .unwrap_err()
        .contains("deep"));
    }
}

#[test]
fn concurrent_thunk_stress_no_races_or_deadlocks() {
    // 1. Heavy shared diamond DAG under contention across 4 and 8 threads
    let diamond = r#"
      let
        work = n: builtins.foldl' (acc: i: acc + i) 0 (builtins.genList (i: i + n) 80);
        shared0 = { tag = "s0"; v = work 10; };
        shared1 = { tag = "s1"; a = shared0; v = work 20 + shared0.v; };
        shared2 = { tag = "s2"; a = shared1; b = shared0; v = work 30 + shared1.v; };
        items = builtins.genList (i:
          let
            local = work (i * 3);
            nested = builtins.parallel [ shared0 shared1 shared2 ] (shared2.v + shared1.v + shared0.v + local);
          in { inherit shared0 shared1 nested; idx = i; }
        ) 48;
      in builtins.parallel items items
    "#;
    let prog = compile(&parse(diamond).unwrap());
    let expected_json = evaluate_with_options(
        &prog,
        EvalOptions {
            output: Output::Json,
            threads: 1,
        },
    )
    .unwrap();
    let expected_nix = evaluate_with_options(
        &prog,
        EvalOptions {
            output: Output::Nix,
            threads: 1,
        },
    )
    .unwrap();

    for iter in 0..8 {
        let threads = if iter % 2 == 0 { 4 } else { 8 };
        let got_json = evaluate_with_options(
            &prog,
            EvalOptions {
                output: Output::Json,
                threads,
            },
        )
        .unwrap();
        assert_eq!(got_json, expected_json);
        let got_nix = evaluate_with_options(
            &prog,
            EvalOptions {
                output: Output::Nix,
                threads,
            },
        )
        .unwrap();
        assert_eq!(got_nix, expected_nix);
    }

    // 2. Cross-thread mutual recursion cycles (2-way, 3-way, and nested parallel batch cycles)
    let cycle_cases = [
        "let x = y + 1; y = x + 1; in builtins.parallel [ x y ] x",
        "let a = b + 1; b = c + 1; c = a + 1; in builtins.parallel [ a b c ] a",
        "let x = builtins.parallel [ (y + 1) ] (y + 1); y = x + 1; in builtins.parallel [ x y ] x",
        "let f = n: if n == 0 then y else f (n - 1); x = f 50; y = x + 1; in builtins.parallel [ x y ] (x + y)",
    ];
    for expr in cycle_cases {
        let p = compile(&parse(expr).unwrap());
        for _ in 0..10 {
            let err = evaluate_with_options(
                &p,
                EvalOptions {
                    output: Output::Json,
                    threads: 4,
                },
            )
            .unwrap_err();
            assert!(
                err.contains("infinite recursion"),
                "expected infinite recursion for `{expr}`, got `{err}`"
            );
        }
    }
}

#[test]
fn bit_for_bit_determinism_single_vs_multi_thread() {
    let cases = [
        // Large attrset via listToAttrs with duplicates (first-wins) and computed values
        r#"
          let
            xs = builtins.genList (i: {
              name = "k${toString (i - (i / 200) * 200)}";
              value = builtins.hashString "sha256" "val-${toString i}";
            }) 260;
          in builtins.listToAttrs xs
        "#,
        // Large list of derivations with shared dependency DAG
        r#"
          let
            base = derivation {
              name = "shared-base";
              system = "x86_64-linux";
              builder = "/bin/sh";
              args = [ "-c" "echo base > $out" ];
            };
            drvs = builtins.genList (i: derivation {
              name = "pkg-${toString i}";
              system = "x86_64-linux";
              builder = "/bin/sh";
              inherit base;
              idx = toString i;
              args = [ "-c" "echo ${toString i} > $out" ];
            }) 40;
          in {
            inherit drvs;
            drvPaths = map (d: d.drvPath) drvs;
            outPaths = map (d: d.outPath) drvs;
            asJson = builtins.toJSON drvs;
          }
        "#,
        // Parallel filter + concatLists + concatStringsSep with contexts
        r#"
          let
            xs = builtins.genList (i: i) 150;
            evens = builtins.filter (x: (x / 2) * 2 == x) xs;
            chunks = builtins.genList (i: [ i (i + 1) ]) 40;
            flat = builtins.concatLists chunks;
            strs = builtins.genList (i: "item-${toString i}") 50;
          in {
            inherit evens flat;
            joined = builtins.concatStringsSep "," strs;
          }
        "#,
    ];

    for source in cases {
        let program = compile(&parse(source).unwrap());
        for output in [Output::Json, Output::Nix] {
            let single =
                evaluate_with_options(&program, EvalOptions { output, threads: 1 }).unwrap();
            let multi4 =
                evaluate_with_options(&program, EvalOptions { output, threads: 4 }).unwrap();
            let multi8 =
                evaluate_with_options(&program, EvalOptions { output, threads: 8 }).unwrap();
            assert_eq!(multi4, single, "threads=4 diverged for {output:?}");
            assert_eq!(multi8, single, "threads=8 diverged for {output:?}");
        }
    }

    // Deterministic first-error ordering across parallel rendering, listToAttrs, and filter
    let error_cases = [
        r#"builtins.listToAttrs (builtins.genList (i: { name = "k${toString i}"; value = if i == 10 then throw "err-10" else if i == 25 then throw "err-25" else i; }) 40)"#,
        r#"builtins.listToAttrs (builtins.genList (i: { name = if i == 70 then throw "name-70" else if i == 90 then throw "name-90" else "k${toString i}"; value = i; }) 100)"#,
        r#"builtins.filter (x: if x == 12 then throw "pred-12" else if x == 50 then throw "pred-50" else true) (builtins.genList (i: i) 100)"#,
    ];
    for source in error_cases {
        let program = compile(&parse(source).unwrap());
        let err1 = evaluate_with_options(
            &program,
            EvalOptions {
                output: Output::Json,
                threads: 1,
            },
        )
        .unwrap_err();
        let err4 = evaluate_with_options(
            &program,
            EvalOptions {
                output: Output::Json,
                threads: 4,
            },
        )
        .unwrap_err();
        assert_eq!(err4, err1, "error diverged for `{source}`");
    }
}

#[test]
fn parallel_evaluation_achieves_multicore_speedup() {
    use std::time::Instant;

    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if cores < 2 {
        return;
    }

    // Heavy derivation list + CPU-intensive hashing across 160 attrset entries
    let heavy_expr = r#"
      let
        payload = builtins.concatStringsSep "" (builtins.genList (i: "0123456789abcdef") 256);
        hashMany = n: s: if n == 0 then s else hashMany (n - 1) (builtins.hashString "sha512" s);
        mkDrv = i: derivation {
          name = "par-bench-${toString i}";
          system = "x86_64-linux";
          builder = "/bin/sh";
          digest = hashMany 40 "${payload}-${toString i}";
          args = [ "-c" "echo ${toString i} > $out" ];
        };
      in builtins.listToAttrs (builtins.genList (i: {
        name = "pkg-${toString i}";
        value = (mkDrv i).drvPath;
      }) 64)
    "#;
    let program = compile(&parse(heavy_expr).unwrap());

    // Warmup & correctness check
    let t1_start = Instant::now();
    let out_single = evaluate_with_options(
        &program,
        EvalOptions {
            output: Output::Json,
            threads: 1,
        },
    )
    .unwrap();
    let single_dur = t1_start.elapsed();

    let tn_start = Instant::now();
    let out_parallel = evaluate_with_options(
        &program,
        EvalOptions {
            output: Output::Json,
            threads: cores,
        },
    )
    .unwrap();
    let parallel_dur = tn_start.elapsed();

    assert_eq!(out_parallel, out_single);
    let speedup = single_dur.as_secs_f64() / parallel_dur.as_secs_f64().max(1e-9);
    eprintln!(
        "parallel speedup ({cores} cores): single={single_dur:?}, parallel={parallel_dur:?}, speedup={speedup:.2}x"
    );
    assert!(
        speedup > 1.35,
        "expected measurable multi-core speedup > 1.35x on {cores} cores, got {speedup:.2}x (single={single_dur:?}, parallel={parallel_dur:?})"
    );
}

#[test]
fn nixpkgs_lib_builtins_tail_semantics() {
    for (src, expected) in [
        // Regex match & split
        (
            r#"[ (builtins.match "ab" "ab") (builtins.match "ab" "abc") (builtins.match "(a)(b)?" "a") (builtins.match "([0-9]+)\\.([0-9]+)" "12.34") (builtins.match "a.*b" "a\nb") (builtins.match "[[:digit:]]+" "42") (builtins.match "[\\]" "\\") (builtins.match "[]a]" "]") ]"#,
            r#"[[],null,["a",null],["12","34"],[],[],[],[]]"#,
        ),
        (
            r#"[ (builtins.split "([a-z])" "1a2b3") (builtins.split "a" "aaa") (builtins.split "(a)|(b)" "ab") (builtins.split "^" "ab") (builtins.split "" "ab") (builtins.split "$" "ab") ]"#,
            r#"[["1",["a"],"2",["b"],"3"],["",[],"",[],"",[],""],["",["a",null],"",[null,"b"],""],["",[],"ab"],["",[],"a",[],"b",[],""],["ab",[],""]]"#,
        ),
        // replaceStrings, stringLength, substring
        (
            r#"[ (builtins.replaceStrings ["a" "ab"] ["X" "Y"] "aab") (builtins.replaceStrings [""] ["-"] "abc") (builtins.replaceStrings [""] ["-"] "") (builtins.replaceStrings ["o" ""] ["O" "."] "foo") ]"#,
            r#"["XXb","-a-b-c-","-",".fOO."]"#,
        ),
        (
            r#"[ (builtins.stringLength "abcdef") (builtins.substring 0 3 "abcdef") (builtins.substring 2 100 "abcdef") (builtins.substring 10 5 "abcdef") (builtins.substring 2 (-1) "abcdef") (builtins.substring 0 0 "abcdef") ]"#,
            r#"[6,"abc","cdef","","cdef",""]"#,
        ),
        // Context preservation
        (
            r#"let f = builtins.toFile "x" "hello"; in [ (builtins.hasContext (builtins.substring 0 5 f)) (builtins.hasContext (builtins.replaceStrings ["h"] ["H"] f)) (builtins.hasContext (builtins.replaceStrings ["a"] [f] "abc")) (builtins.hasContext (builtins.replaceStrings ["z"] [f] "abc")) (builtins.hasContext (builtins.head (builtins.match "(.*)" f))) (builtins.hasContext (builtins.head (builtins.split "e" f))) ]"#,
            r#"[true,true,true,false,false,false]"#,
        ),
        // Versions & drv names
        (
            r#"[ (builtins.compareVersions "1.0" "1.0") (builtins.compareVersions "1.0" "2.0") (builtins.compareVersions "2.0" "1.0") (builtins.compareVersions "1.0pre1" "1.0") (builtins.compareVersions "1.0" "1.0pre1") (builtins.compareVersions "1.0.0" "1.0a") (builtins.compareVersions "1.01" "1.1") (builtins.compareVersions "1.2.3" "1.10.0") ]"#,
            r#"[0,-1,1,-1,1,1,0,-1]"#,
        ),
        (
            r#"[ (builtins.splitVersion "1.2.3-pre1") (builtins.splitVersion "1.0a2.3") (builtins.splitVersion "") (builtins.splitVersion "1..2--3") ]"#,
            r#"[["1","2","3","pre","1"],["1","0","a","2","3"],[],["1","2","3"]]"#,
        ),
        (
            r#"[ (builtins.parseDrvName "nix-0.12pre12876") (builtins.parseDrvName "foo-bar-1.2.3") (builtins.parseDrvName "foo") (builtins.parseDrvName "foo-") (builtins.parseDrvName "-1.0") (builtins.parseDrvName "foo--1") ]"#,
            r#"[{"name":"nix","version":"0.12pre12876"},{"name":"foo-bar","version":"1.2.3"},{"name":"foo","version":""},{"name":"foo-","version":""},{"name":"","version":"1.0"},{"name":"foo","version":"-1"}]"#,
        ),
        // tryEval & error handling
        (
            r#"let boom = throw "x"; in [ (builtins.tryEval 42) (builtins.tryEval boom) (builtins.tryEval boom) (builtins.tryEval (assert false; 1)) (builtins.tryEval (builtins.addErrorContext "ctx" (throw "y"))) ]"#,
            r#"[{"success":true,"value":42},{"success":false,"value":false},{"success":false,"value":false},{"success":false,"value":false},{"success":false,"value":false}]"#,
        ),
        // Lists, attrsets, functions, genericClosure
        (
            r#"[ (builtins.elem 2 [ 1 2 (throw "lazy") ]) (builtins.elem 9 [ 1 2 3 ]) (builtins.all (x: x > 0) [ 1 0 (throw "lazy") ]) (builtins.any (x: x > 0) [ 0 1 (throw "lazy") ]) (builtins.concatMap (x: [ x (x * 2) ]) [ 1 2 3 ]) ]"#,
            r#"[true,false,false,true,[1,2,2,4,3,6]]"#,
        ),
        (
            r#"{ part = builtins.partition (x: x > 2) [ 1 2 3 4 ]; grp = builtins.groupBy (x: if x > 2 then "big" else "small") [ 1 2 3 4 ]; cat = builtins.catAttrs "a" [ { a = 1; } { b = 2; } { a = 3; } ]; inter = builtins.intersectAttrs { a = throw "lazy"; b = 1; } { b = 20; c = 30; }; zip = builtins.zipAttrsWith (n: vs: { inherit n vs; }) [ { a = 1; b = 2; } { a = 3; c = 4; } ]; }"#,
            r#"{"cat":[1,3],"grp":{"big":[3,4],"small":[1,2]},"inter":{"b":20},"part":{"right":[3,4],"wrong":[1,2]},"zip":{"a":{"n":"a","vs":[1,3]},"b":{"n":"b","vs":[2]},"c":{"n":"c","vs":[4]}}}"#,
        ),
        (
            r#"builtins.sort (a: b: a.k < b.k) [ { k = 2; v = 1; } { k = 1; v = 2; } { k = 2; v = 3; } { k = 1; v = 4; } ]"#,
            r#"[{"k":1,"v":2},{"k":1,"v":4},{"k":2,"v":1},{"k":2,"v":3}]"#,
        ),
        (
            r#"builtins.genericClosure { startSet = [ { key = "a"; } { key = "b"; } ]; operator = x: if x.key == "a" then [ { key = "c"; } { key = "d"; } ] else if x.key == "b" then [ { key = "d"; } { key = "e"; } ] else []; }"#,
            r#"[{"key":"a"},{"key":"b"},{"key":"c"},{"key":"d"},{"key":"e"}]"#,
        ),
        (
            r#"{ f1 = builtins.functionArgs (x: x); f2 = builtins.functionArgs ({ a, b ? 1, ... }: a); f3 = builtins.functionArgs builtins.add; isFn = [ (builtins.isFunction (x: x)) (builtins.isFunction { __functor = s: x: x; }) (builtins.isFunction builtins.add) ]; }"#,
            r#"{"f1":{},"f2":{"a":false,"b":true},"f3":{},"isFn":[true,false,true]}"#,
        ),
        // Arithmetic, bitwise, ceil/floor, list comparison, dirOf/baseNameOf
        (
            r#"[ (builtins.add 1 2) (builtins.sub 5 2) (builtins.mul 3 4) (builtins.div 9 2) (builtins.bitAnd 6 3) (builtins.bitOr 6 3) (builtins.bitXor 6 3) (builtins.ceil 1.1) (builtins.ceil (-1.1)) (builtins.floor 1.9) (builtins.floor (-1.1)) ]"#,
            r#"[3,3,12,4,2,7,5,2,-1,1,-2]"#,
        ),
        (
            r#"[ ([1 2] < [1 3]) ([1 2] < [1 2 0]) ([1 2] <= [1 2]) (builtins.lessThan [1 (throw "lazy")] [2 (throw "lazy")]) (dirOf "/a/b/") (dirOf "/a/b/c") (dirOf "/") (dirOf "foo") (baseNameOf "/a/b/") ]"#,
            r#"[true,true,true,true,"/a/b","/a/b","/",".","b"]"#,
        ),
        // fromTOML (both builtins.fromTOML and top-level global fromTOML)
        (
            r#"fromTOML ''
              # comment
              a = 1_000
              hex = 0x10
              oct = 0o10
              bin = 0b10
              fl = 1.5
              b = [ true, "hi\nworld", 'a\b' ]
              ml = """
              line1
              line2"""
              inl = { x = 1, y.z = 2 }
              [sec.sub]
              k = "v"
              [[arr]]
              n = 1
              [[arr]]
              n = 2
            ''"#,
            r#"{"a":1000,"arr":[{"n":1},{"n":2}],"b":[true,"hi\nworld","a\\b"],"bin":2,"fl":1.5,"hex":16,"inl":{"x":1,"y":{"z":2}},"ml":"line1\nline2","oct":8,"sec":{"sub":{"k":"v"}}}"#,
        ),
        // convertHash
        (
            r#"builtins.convertHash { hash = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="; toHashFormat = "base16"; }"#,
            r#""e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855""#,
        ),
    ] {
        assert_eq!(
            eval(src, Output::Json).unwrap(),
            expected,
            "failed on: {src}"
        );
    }

    // tryEval must NOT catch abort or type errors
    assert!(eval(r#"builtins.tryEval (abort "fatal")"#, Output::Json).is_err());
    assert!(eval(r#"builtins.tryEval (1 + "a")"#, Output::Json).is_err());
    assert!(eval(r#"builtins.match "(?:a)" "a""#, Output::Json).is_err());
    assert!(eval(r#"builtins.match "a\\sb" "a b""#, Output::Json).is_err());
    assert!(eval(
        r#"builtins.functionArgs { __functor = s: x: x; }"#,
        Output::Json
    )
    .is_err());
}

#[test]
fn file_import_scoped_import_and_nix_path_lookup() {
    let dir = std::env::temp_dir().join(format!("nix-rs-import-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sub = dir.join("pkg");
    std::fs::create_dir_all(&sub).unwrap();

    std::fs::write(sub.join("helper.nix"), "x: x * 2\n").unwrap();
    std::fs::write(
        sub.join("default.nix"),
        "let h = import ./helper.nix; in { val = h 21; hasPos = __curPos != null && __curPos.line == 1; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("scoped.nix"),
        "{ a = injected; b = import ./scoped_child.nix; }\n",
    )
    .unwrap();
    std::fs::write(dir.join("scoped_child.nix"), "injected + 1\n").unwrap();

    // Parse NIX_PATH with URI schemes intact
    let parsed = parse_nix_path("nixpkgs=flake:nixpkgs:/nix/var/nix/profiles/channels:foo=/tmp");
    assert_eq!(
        parsed,
        vec![
            SearchPathEntry {
                prefix: "nixpkgs".into(),
                path: "flake:nixpkgs".into(),
            },
            SearchPathEntry {
                prefix: "".into(),
                path: "/nix/var/nix/profiles/channels".into(),
            },
            SearchPathEntry {
                prefix: "foo".into(),
                path: "/tmp".into(),
            },
        ]
    );

    // Pure mode rejects <searchPath> and omits currentSystem
    let pure_prog = compile(&parse("<mylib>").unwrap());
    assert!(
        evaluate_with_config(&pure_prog, &EvalConfig::default().with_output(Output::Json)).is_err()
    );
    let pure_sys = compile(&parse("builtins ? currentSystem").unwrap());
    assert_eq!(
        evaluate_with_config(&pure_sys, &EvalConfig::default().with_output(Output::Json)).unwrap(),
        "false"
    );

    // Impure mode with NIX_PATH resolves <mylib>, imports directory default.nix, relative imports, scopedImport
    let cfg = EvalConfig::default()
        .with_output(Output::Json)
        .with_impure(true)
        .with_nix_path(vec![SearchPathEntry {
            prefix: "mylib".into(),
            path: dir.to_string_lossy().into_owned(),
        }]);

    let expr = r#"
      let
        pkg = import <mylib/pkg>;
        sc = scopedImport { injected = 41; } <mylib/scoped.nix>;
      in {
        inherit pkg sc;
        hasSys = builtins ? currentSystem;
        pathLen = builtins.length builtins.nixPath;
      }
    "#;
    let got = evaluate_with_config(&compile(&parse(expr).unwrap()), &cfg).unwrap();
    assert_eq!(
        got,
        r#"{"hasSys":true,"pathLen":1,"pkg":{"hasPos":true,"val":42},"sc":{"a":41,"b":42}}"#
    );

    // evaluate_file directly on a directory resolves default.nix
    let file_out = evaluate_file(&sub, &cfg).unwrap();
    assert_eq!(file_out, r#"{"hasPos":true,"val":42}"#);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn boxed_boundaries_and_nan_payloads_are_distinct() {
    let heap = SharedHeap::new(1);
    for bits in [
        0_u64,
        1,
        1 << 63,
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7ff5_0000_0000_0001,
        0xffff_ffff_ffff_ffff,
    ] {
        let f = f64::from_bits(bits);
        let cell = EvalCell::new(Value::Float(f));
        let Kind::Float(decoded) = cell.read().unwrap().kind(&heap) else {
            panic!("tag collision")
        };
        if f.is_nan() {
            assert!(decoded.is_nan());
        } else {
            assert_eq!(decoded.to_bits(), bits);
        }
    }
    assert_eq!(
        json("[ (140737488355327 + 1) (140737488355328 == 140737488355328) (0.0 == (-0.0)) ]"),
        "[140737488355328,true,true]"
    );
    assert!(std::mem::size_of::<NixString>() <= 24);
}

#[test]
fn concurrent_interning_canonicalizes_spelling_and_keeps_lexical_order() {
    let heap = SharedHeap::new(8);
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|id| {
                let (heap, barrier) = (&heap, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    (0..256)
                        .map(|i| heap.intern(id, &format!("key{i}")))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert!(results.windows(2).all(|pair| pair[0] == pair[1]));
    });
    let expr = r#"builtins.attrValues ({ z = 2; a = 1; q = 3; } // { z = 7; b = 4; })"#;
    for n in [1, 2, 4, 8] {
        assert_eq!(eval_threads(expr, Output::Json, n).unwrap(), "[1,4,3,7]");
    }
}

#[test]
fn builtin_unwind_restores_locals_and_private_set_construction() {
    let expr = r#"let f = x: builtins.tryEval (builtins.all (v:
        (rec { ${throw "key"} = x; }).missing) [ 1 ]);
        in { z = builtins.map (i: (f i).success) [ 1 2 ]; a = 3; }"#;
    assert_eq!(json(expr), r#"{"a":3,"z":[false,false]}"#);
    let expr = "let f = xs: if xs == [] then 42 else f (builtins.tail xs); in f (builtins.genList (x: x) 10000)";
    assert_eq!(json(expr), "42");
}

#[test]
fn string_fast_paths_keep_first_match_and_unicode_boundaries() {
    let text = "abé".repeat(100);
    let source = format!(
        r#"builtins.replaceStrings ["a" "ab" "é" "b" "d" "f" "g" "h"] ["X" "Z" "Y" "" "" "" "" ""] "{text}""#
    );
    assert_eq!(eval(&source, Output::Raw).unwrap(), "XY".repeat(100));
    assert_eq!(
        json(r#"builtins.replaceStrings [""] ["-"] "é""#),
        r#""-é-""#
    );
    assert_eq!(
        json(
            r#"[ (builtins.match "(a|ab)" "ab") (builtins.split "(a|ab)" "ab") (builtins.match "(a|ab)" "c") ]"#
        ),
        r#"[["ab"],["",["a"],"b"],null]"#
    );
}

#[test]
fn derivation_equality_forces_only_type_and_output_path() {
    let source = r#"let d = { type = "deri" + "vation"; outPath = "x"; unused = throw "unused"; }; in [
        (d == { type = "derivation"; outPath = "x"; })
        (d == { type = "derivation"; outPath = "y"; })
        ({type = "derivation"; a = 1;} == {type = "derivation"; b = 1;})
        ({a = 1;} == {type = throw "lazy";})
    ]"#;
    assert_eq!(json(source), "[true,false,false,false]");
}

#[test]
fn import_eviction_keeps_recent_modules_and_stable_ids() {
    let mut imports = ImportCache::default();
    for i in 0..crate::limits::IMPORTS {
        imports
            .modules_by_path
            .put(PathBuf::from(i.to_string()), u32::try_from(i).unwrap());
    }
    assert_eq!(imports.modules_by_path.get(Path::new("0")), Some(&0));
    imports.modules_by_path.put("new".into(), 42);
    assert_eq!(imports.modules_by_path.len(), crate::limits::IMPORTS);
    assert_eq!(imports.modules_by_path.get(Path::new("0")), Some(&0));
    assert!(!imports.modules_by_path.contains(Path::new("1")));
}

#[test]
#[should_panic(expected = "STATE_PENDING")]
fn unclaimed_thunk_cannot_publish() {
    let thunk = AtomicThunk::new(ThunkExpr::Apply(Value::Null, Value::Null));
    thunk.finish_ok(Value::Null);
}
