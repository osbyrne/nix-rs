use crate::{ast::*, parse, Fragment, Span};

fn binary(tree: &Ast<'_>, id: NodeId, expected: BinaryOp) -> (NodeId, NodeId) {
    let Expr::Binary { op, left, right } = tree[id].expr else {
        panic!("{:?}", tree[id]);
    };
    assert_eq!(op, expected);
    (left, right)
}

#[test]
fn precedence_and_associativity() {
    use BinaryOp::*;
    let t = parse("x |> f a.b or c |> g").unwrap();
    let (pipe, g) = binary(&t, t.root, PipeInto);
    let (_, call) = binary(&t, pipe, PipeInto);
    let Expr::Apply { argument, .. } = t[call].expr else {
        panic!()
    };
    assert!(matches!(
        t[argument].expr,
        Expr::Select {
            default: Some(_),
            ..
        }
    ));
    assert_eq!(&t[t[argument].span], "a.b or c");
    assert_eq!(&t[t[g].span], "g");

    for (input, a, b) in [
        ("f <| g <| x", PipeFrom, PipeFrom),
        ("a -> b -> c", Imply, Imply),
        ("a ++ b ++ c", Concat, Concat),
        ("a // b // c", Update, Update),
        ("a |> b -> c", PipeInto, Imply),
        ("a -> b || c", Imply, Or),
        ("a || b && c", Or, And),
        ("a && b == c", And, Equal),
        ("a != b <= c", NotEqual, LessEqual),
        ("a > b // c", Greater, Update),
        ("a // b + c", Update, Add),
        ("a - b * c", Subtract, Multiply),
        ("a / b ++ c", Divide, Concat),
    ] {
        let t = parse(input).unwrap();
        let (_, right) = binary(&t, t.root, a);
        binary(&t, right, b);
        assert_eq!(&t[t[right].span], input.splitn(3, ' ').nth(2).unwrap());
    }
    let t = parse("1 - 2 + 3").unwrap();
    let (left, _) = binary(&t, t.root, Add);
    binary(&t, left, Subtract);
}

#[test]
fn prefix_powers_relative_to_application_and_has_attr() {
    let tree = parse("! -f x ? a + y // z").unwrap();
    let (left, _) = binary(&tree, tree.root, BinaryOp::Update);
    let Expr::Unary {
        op: UnaryOp::Not,
        operand,
    } = tree[left].expr
    else {
        panic!()
    };
    let (has, _) = binary(&tree, operand, BinaryOp::Add);
    let Expr::HasAttr { base, .. } = tree[has].expr else {
        panic!()
    };
    let Expr::Unary {
        op: UnaryOp::Negate,
        operand,
    } = tree[base].expr
    else {
        panic!()
    };
    assert!(matches!(tree[operand].expr, Expr::Apply { .. }));
    assert_eq!(&tree[tree[operand].span], "f x");
}

#[test]
fn list_entries_are_selections_not_calls() {
    let t = parse("[ f a.b or c (f x) [y z] ]").unwrap();
    let Expr::List(ids) = t[t.root].expr else {
        panic!()
    };
    let [f, selection, group, list] = t[ids] else {
        panic!()
    };
    assert_eq!(&t[t[f].span], "f");
    assert_eq!(&t[t[selection].span], "a.b or c");
    let Expr::Group(call) = t[group].expr else {
        panic!()
    };
    assert!(matches!(t[call].expr, Expr::Apply { .. }));
    let Expr::List(inner) = t[list].expr else {
        panic!()
    };
    assert_eq!(t[inner].len(), 2);
}

#[test]
fn nested_formals_and_bindings_are_contiguous() {
    let t = parse(
        r#"args@{ a ? {x}: x, b, ... }: rec {
        inherit (args) b "c";
        x.${a {x = b;}}.or = { y = 2; };
    }"#,
    )
    .unwrap();
    let Expr::Lambda { param, body } = t[t.root].expr else {
        panic!()
    };
    let pattern = t[param.as_pattern().expect("lambda pattern")];
    assert!(param.is_pattern());
    let alias = pattern.alias.expect("pattern alias");
    assert_eq!(&t[alias], "args");
    assert!(pattern.ellipsis);
    let [a, b] = t[pattern.formals] else { panic!() };
    assert_eq!(&t[t[a.default.unwrap()].span], "{x}: x");
    assert_eq!(&t[b.name], "b");
    let Expr::Set {
        recursive: true,
        bindings,
    } = t[body].expr
    else {
        panic!()
    };
    let [Binding::Inherit {
        from: Some(from),
        names,
        ..
    }, Binding::Assign { path, value, .. }] = t[bindings]
    else {
        panic!()
    };
    assert_eq!(&t[t[from].span], "args");
    assert!(matches!(t[names], [Attr::Ident(_), Attr::Quoted(_)]));
    let [Attr::Ident(_), Attr::Dynamic { span, .. }, Attr::Ident(or)] = t[path] else {
        panic!()
    };
    assert_eq!(&t[span], "${a {x = b;}}");
    assert_eq!(&t[or], "or");
    assert_eq!(&t[t[value].span], "{ y = 2; }");
}

fn decoded(input: &str) -> String {
    let t = parse(input).unwrap();
    t.fragments(t.root)
        .unwrap()
        .map(|part| match part {
            Fragment::Text(s) => s,
            Fragment::Interpolation(_) => "<expr>",
        })
        .collect()
}

#[test]
fn indentation_counts_escapes_and_interpolations_as_content() {
    assert_eq!(
        decoded("''  \n    abc\n\n  ${x}\n    end\n      ''"),
        "  abc\n\n<expr>\n  end\n"
    );
    assert_eq!(decoded("''\n    a\n  ''\\n   b\n   ''"), "  a\n\n   b\n");
    assert_eq!(decoded("''\n   \n     ''"), "\n");
    assert_eq!(decoded("''  a\n b''"), " a\nb");
    assert_eq!(decoded("''\n  \tfoo\n   x\n''"), "\tfoo\n x\n");
}

#[test]
fn escapes_and_line_endings() {
    assert_eq!(decoded(r#""a\n\r\t\"\\\${foo} \q""#), "a\n\r\t\"\\${foo} q");
    assert_eq!(decoded(r#"''x''${foo}'''z''\t\raw''"#), "x${foo}''z\t\\raw");
    assert_eq!(decoded("\"a\r\nb\rc\""), "a\nb\nc");
    assert_eq!(decoded("\"$${x}${y}\""), "$${x}<expr>");
    assert_eq!(decoded("./foo/${x}${y}/a"), "./foo/<expr><expr>/a");
}

#[test]
fn raw_and_decoded_string_parts_borrow_the_input() {
    let input = String::from(r#""prefix${ "inner${x}" }suffix""#);
    let t = parse(&input).unwrap();
    let Expr::String { parts, .. } = t[t.root].expr else {
        panic!()
    };
    let [Part::Literal(span), Part::Interpolation { value, .. }, Part::Literal(_)] = t[parts]
    else {
        panic!()
    };
    assert_eq!(t[span].as_ptr(), input[1..].as_ptr());
    let Some(Fragment::Text(s)) = t.fragments(t.root).unwrap().next() else {
        panic!()
    };
    assert_eq!(s.as_ptr(), input[1..].as_ptr());
    assert_eq!(&t[t[value].span], r#""inner${x}""#);
}

#[test]
fn diagnostic_columns_and_byte_offsets() {
    let src = "let\n  x = \"é\" + ;\nin x";
    let err = parse(src).unwrap_err();
    assert_eq!((err.line, err.column), (2, 13));
    assert_eq!(err.span, Span { start: 17, end: 18 });
    assert_eq!(err.span.text(src), ";");
    assert_eq!(
        err.to_string(),
        "2:13: expected an expression, found `;`\n2 |   x = \"é\" + ;\n  |             ^"
    );
}

#[test]
fn diagnostic_points_to_missing_delimiter_or_opening_token() {
    for (input, token, message) in [
        ("let a = 1;", "", "`in`"),
        ("{ a = 1 }", "}", "`;`"),
        ("if c then x", "", "`else`"),
        ("\"abc${x", "${", "interpolation"),
        ("/* unfinished", "/*", "comment"),
        ("''bad", "''", "indented"),
        ("a <| b |> c", "|>", "mixed pipe"),
        ("\"a\0b\"", "\0", "NUL"),
    ] {
        let e = parse(input).unwrap_err();
        assert_eq!(e.span.text(input), token);
        assert!(e.message.contains(message), "{e}");
    }
}

#[test]
fn long_chains_and_nested_input() {
    for prefix in ["assert true; ", "x: ", "f <| ", "x |> ", "f ", "1 + "] {
        let s = prefix.repeat(2000) + "x";
        let t = parse(&s).unwrap();
        crate::compiler_tests::check_program(&t);
        assert_eq!(&t[t[t.root].span], s);
    }
    for prefix in ["(", "{ a = ", "\"${", "a.${", "[", "x: ("] {
        let e = parse(&prefix.repeat(1000)).unwrap_err();
        assert!(e.message.contains("nesting limit"), "{e}");
    }
    for op in [" ++ ", " // ", " -> "] {
        let s = format!("x{}", format!("{op}x").repeat(500));
        let t = parse(&s).unwrap();
        crate::compiler_tests::check_program(&t);
        assert_eq!(&t[t[t.root].span], s);
    }
}


#[test]
fn indented_strings_normalize_crlf_and_cr() {
    assert_eq!(decoded("''\r\n  a\r\n  b\r\n''"), "a\nb\n");
    assert_eq!(decoded("''\r  a\r  b\r''"), "a\nb\n");
    assert_eq!(decoded("''\r\n    a\r\n  b\r\n''"), "  a\nb\n");
    assert_eq!(decoded("''\r\n  ${x}\r\n  y\r\n''"), "<expr>\ny\n");
}

#[test]
fn trailing_formal_comma_is_rejected() {
    for input in ["{ a, b, }: a", "{ a, }: a", "{ ..., }: a"] {
        assert!(parse(input).is_err(), "expected rejection: {input}");
    }
    assert!(parse("{ a, b }: a").is_ok());
    assert!(parse("{ a, b, ... }: a").is_ok());
}

#[test]
fn path_edge_cases_parse_as_specified() {
    for input in ["./a//b", "./a/", "foo/bar/"] {
        assert!(parse(input).is_err(), "expected rejection: {input}");
    }
    for input in ["~/${x}", "./a//${x}", "a/b${c}${d}/x"] {
        let ast = parse(input).unwrap();
        crate::compiler_tests::check_program(&ast);
    }
}

#[test]
fn nested_parser_uses_bounded_heap_frames() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for n in [120, crate::limits::PARSE_DEPTH + 1] {
                let source = format!("{}x{}", "(".repeat(n), ")".repeat(n));
                assert_eq!(parse(&source).is_ok(), n <= crate::limits::PARSE_DEPTH);
            }
            let source = "a: ".repeat(crate::limits::PARSE_FRAMES + 1) + "a";
            assert!(parse(&source).is_err());
        })
        .unwrap()
        .join()
        .unwrap();
}
