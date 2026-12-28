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
        })
        .unwrap()
        .join()
        .unwrap();
}
