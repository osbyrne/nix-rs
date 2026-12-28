use crate::{
    ast::BinaryOp,
    bytecode::{Capture, ChunkKind, Formal, Op, Program, Symbol},
    compile, parse,
};

fn lower(source: &str) -> Program {
    check_program(&parse(source).unwrap())
}

#[test]
fn forward_reference_snapshot() {
    let program = lower("let x = y;\n    y = 1;\nin z: x + z");
    assert_eq!(
        program.disassemble(),
        r#"s0 = "x"
s1 = "y"
s2 = "z"
n0 = Integer(1)
chunk 0 Entry locals=2 captures=[]
  0000 L1 [8..9] Thunk(1)
  0001 L1 [4..5] Init(0)
  0002 L2 [19..20] Thunk(2)
  0003 L2 [15..16] Init(1)
  0004 L3 [25..33] Closure(3)
  0005 L1 [0..33] Return
chunk 1 Thunk locals=0 captures=[Local(1)]
  0000 L1 [8..9] Upvalue(0)
  0001 L1 [8..9] Return
chunk 2 Thunk locals=0 captures=[]
  0000 L2 [19..20] Number(0)
  0001 L2 [19..20] Return
chunk 3 Lambda(Symbol(2)) locals=1 captures=[Local(0)]
  0000 L3 [28..29] Upvalue(0)
  0001 L3 [32..33] Local(0)
  0002 L3 [28..33] Binary(Add)
  0003 L3 [25..33] Return
"#
    );
}

#[test]
fn with_chain_and_interpolation_snapshot() {
    let program = lower(r#"with outer; with inner; x: "${x}:${y}""#);
    assert_eq!(
        program.disassemble(),
        r#"s0 = "outer"
s1 = "inner"
s2 = "x"
s3 = ":"
s4 = "y"
chunk 0 Entry locals=2 captures=[]
  0000 L1 [0..38] EmptyWith
  0001 L1 [5..10] Thunk(1)
  0002 L1 [5..10] ExtendWith
  0003 L1 [12..38] Init(0)
  0004 L1 [12..38] Local(0)
  0005 L1 [17..22] Thunk(2)
  0006 L1 [17..22] ExtendWith
  0007 L1 [24..38] Init(1)
  0008 L1 [24..38] Closure(3)
  0009 L1 [0..38] Return
chunk 1 Thunk locals=0 captures=[]
  0000 L1 [5..10] Global(Symbol(0))
  0001 L1 [5..10] Return
chunk 2 Thunk locals=0 captures=[Local(0)]
  0000 L1 [17..22] Upvalue(0)
  0001 L1 [17..22] ResolveWith(Symbol(1))
  0002 L1 [17..22] Return
chunk 3 Lambda(Symbol(2)) locals=1 captures=[Local(1)]
  0000 L1 [30..31] Local(0)
  0001 L1 [30..31] ToStringWithContext
  0002 L1 [27..38] Text(Symbol(3))
  0003 L1 [35..36] Upvalue(0)
  0004 L1 [35..36] ResolveWith(Symbol(4))
  0005 L1 [35..36] ToStringWithContext
  0006 L1 [27..38] JoinString(3)
  0007 L1 [24..38] Return
"#
    );
}

#[test]
fn lexical_and_dynamic_cells_forwarded_once_through_intermediate_closure() {
    let p = lower("x: with outer; with inner; y: z: x + z + free + x");
    assert_eq!(p.chunks[4].captures, [Capture::Local(0), Capture::Local(2)]);
    assert_eq!(
        p.chunks[5].captures,
        [Capture::Upvalue(0), Capture::Upvalue(1)]
    );
    use Op::*;
    let add = Binary(BinaryOp::Add);
    assert_eq!(
        p.chunks[5].code,
        [
            Upvalue(0),
            Local(0),
            add,
            Upvalue(1),
            ResolveWith(Symbol(5)),
            add,
            Upvalue(0),
            add,
            Return,
        ]
    );
}

#[test]
fn scopes_end_before_sibling_expressions() {
    let p = lower("x: (let x = 1; in with s; x) + x + missing");
    let ops = &p.chunks[1].code;
    assert!(ops.ends_with(&[
        Op::Local(1),
        Op::Local(0),
        Op::Binary(BinaryOp::Add),
        Op::Global(Symbol(2)),
        Op::Binary(BinaryOp::Add),
        Op::Return,
    ]));
}

#[test]
fn recursive_inherit_uses_outer_name_and_shares_inner_source() {
    let p = lower("a: rec { inherit a; inherit (source) x y; source = a; }");
    let c = &p.chunks;
    assert_eq!(c[2].captures, [Capture::Local(5)]); // forward reference to source
    assert_eq!(c[3].captures, [Capture::Local(0)]); // argument, not self
    for (index, key) in [(4, "x"), (5, "y")] {
        assert_eq!(c[index].captures, [Capture::Local(1)]);
        let [Op::Upvalue(0), Op::Text(name), Op::Select, Op::Return] = c[index].code[..] else {
            panic!()
        };
        assert_eq!(p.string(name), key);
    }
    assert_eq!(c[6].captures, [Capture::Local(2)]); // inherited a
}

#[test]
fn dotted_merge_keeps_first_sets_scope_and_decodes_keys() {
    let recursive = lower(r#"let x = 1; in { a = rec { y = x; }; "a".x = 2; }"#);
    let plain = lower(r#"let x = 1; in { a.y = x; ${"a"} = rec { x = 2; }; }"#);
    for p in [&recursive, &plain] {
        assert_eq!(p.chunks.len(), 5);
        assert_eq!(
            p.chunks[0]
                .code
                .iter()
                .filter(|op| matches!(op, Op::Insert(_)))
                .count(),
            1
        );
    }
    assert_eq!(recursive.chunks[2].locals, 2);
    assert_eq!(recursive.chunks[3].captures, [Capture::Local(1)]);
    assert_eq!(plain.chunks[2].captures, [Capture::Local(0)]);
    assert_eq!(plain.chunks[3].captures, [Capture::Upvalue(0)]);
}

#[test]
fn dynamic_keys_see_static_cells_after_overrides() {
    let p = lower(r#"rec { ${x} = x; x = "k"; __overrides = { x = "z"; }; }"#);
    let code = &p.chunks[0].code;
    let at = code
        .iter()
        .position(|op| *op == Op::ApplyOverrides)
        .unwrap();
    assert!(code[at..].contains(&Op::Init(0)));
    assert!(code.ends_with(&[Op::Local(0), Op::Thunk(4), Op::InsertDynamic, Op::Return]));
    assert_eq!(p.chunks[4].captures, [Capture::Local(0)]);
}

#[test]
fn defaults_capture_forward_formals_and_unmodified_argument() {
    let p = lower("args@{ a ? b, b ? args.c, c, ... }: a");
    assert_eq!(
        p.chunks[1].kind,
        ChunkKind::Pattern {
            alias: Some(Symbol(0)),
            ellipsis: true,
            formals: vec![
                Formal {
                    name: Symbol(1),
                    optional: true
                },
                Formal {
                    name: Symbol(2),
                    optional: true
                },
                Formal {
                    name: Symbol(3),
                    optional: false
                },
            ],
        }
    );
    use Op::*;
    assert_eq!(
        p.chunks[1].code,
        [
            Thunk(2),
            InitDefault(1),
            Thunk(3),
            InitDefault(2),
            Local(1),
            Return,
        ]
    );
    assert_eq!(p.chunks[2].captures, [Capture::Local(2)]);
    assert_eq!(p.chunks[3].captures, [Capture::Local(0)]);
}

#[test]
fn applications_and_pipes_delay_only_the_argument() {
    for input in ["f x", "x |> f", "f <| x"] {
        let p = lower(input);
        assert_eq!(
            p.chunks[0].code,
            [Op::Global(Symbol(0)), Op::Thunk(1), Op::Call, Op::Return,]
        );
        assert_eq!(p.chunks[1].code, [Op::Global(Symbol(1)), Op::Return]);
        assert_eq!(p.string(Symbol(0)), "f");
        assert_eq!(p.string(Symbol(1)), "x");
    }
}

#[test]
fn mutually_recursive_functions_capture_the_opposite_cell() {
    let p = lower("let f = x: g x; g = y: f y; in f");
    for (initializer, slot) in [(1, 1), (4, 0)] {
        assert_eq!(p.chunks[initializer].captures, [Capture::Local(slot)]);
        assert_eq!(p.chunks[initializer + 1].captures, [Capture::Upvalue(0)]);
        assert_eq!(p.chunks[initializer + 2].captures, [Capture::Local(0)]);
    }
}

#[test]
fn branches_skip_untaken_operands_and_remaining_keys() {
    let p = lower("if a && b then c.d.${e} or f else g ? h.i");
    use Op::*;
    assert!(matches!(
        p.chunks[0].code[..],
        [
            Global(_),
            AndJump(4),
            Global(_),
            CheckBool,
            JumpIfFalse(13),
            Global(_),
            Text(_),
            TrySelect(11),
            Global(_),
            TrySelect(11),
            Jump(12),
            Global(_),
            Jump(20),
            Global(_),
            Text(_),
            TrySelect(19),
            Text(_),
            HasAttr,
            Jump(20),
            Bool(false),
            Return
        ]
    ));
}

#[test]
fn paths_and_strings_have_distinct_coercions() {
    let p = lower(r#"[ "é\n${./foo/${x}}" "${x}" ]"#);
    use Op::*;
    assert_eq!(p.chunks[0].code, [Thunk(1), Thunk(2), List(2), Return]);
    assert!(matches!(
        p.chunks[1].code[..],
        [
            Text(_),
            Text(_),
            Global(_),
            ToPathPart,
            JoinPath(2),
            ToStringWithContext,
            JoinString(2),
            Return,
        ]
    ));
    assert_eq!(p.string(Symbol(0)), "é\n");
    assert!(matches!(
        p.chunks[2].code[..],
        [Global(_), ToStringWithContext, Return]
    ));
}

#[test]
fn deep_dotted_path_and_captures_need_no_recursive_compiler_stack() {
    assert!(std::mem::size_of::<Op>() <= 8);
    let source = format!("x: {{ {}leaf = x; }}", "a.".repeat(10_000));
    let p = lower(&source);
    assert_eq!(p.chunks.len(), 10_003);
    assert_eq!(p.chunks.last().unwrap().captures, [Capture::Upvalue(0)]);
}

/// Check every path through each chunk without executing user code. All
/// edges are forward, so a single pass suffices to check join heights.
pub(crate) fn check_program(ast: &crate::ast::Ast<'_>) -> Program {
    use Op::*;
    let p = compile(ast);
    for chunk in &p.chunks {
        assert_eq!(chunk.code.len(), chunk.spans.len());
        assert_eq!(chunk.code.last(), Some(&Return));
        let mut heights = vec![None; chunk.code.len()];
        heights[0] = Some(0u32);
        for (pc, &op) in chunk.code.iter().enumerate() {
            let _ = &ast[chunk.spans[pc]];
            let height = heights[pc].expect("unreachable instruction");
            let mut edge = |target: usize, h: u32| {
                assert!(target > pc);
                assert_eq!(*heights[target].get_or_insert(h), h, "join at {target}");
            };
            let (pop, push) = match op {
                Closure(id) | Thunk(id) => {
                    let child = &p.chunks[id as usize];
                    assert_eq!(matches!(op, Thunk(_)), child.kind == ChunkKind::Thunk);
                    for &source in &child.captures {
                        match source {
                            Capture::Local(i) => assert!(i < chunk.locals),
                            Capture::Upvalue(i) => assert!((i as usize) < chunk.captures.len()),
                        }
                    }
                    (0, 1)
                }
                Local(i) | Init(i) | InitDefault(i) => {
                    assert!(i < chunk.locals);
                    if matches!(op, Local(_)) {
                        (0, 1)
                    } else {
                        (1, 0)
                    }
                }
                Upvalue(i) => {
                    assert!((i as usize) < chunk.captures.len());
                    (0, 1)
                }
                Number(_) | Text(_) | Bool(_) | CurrentPosition | SearchPath(_) | Global(_)
                | EmptyWith | NewSet => (0, 1),
                ResolveWith(_) | ApplyOverrides | Unary(_) | CheckBool | ToStringWithContext
                | ToPathPart => (1, 1),
                Call | ExtendWith | Insert(_) | Select | HasAttr | Binary(_) => (2, 1),
                InsertDynamic => (3, 1),
                Dup => (1, 2),
                List(n) | JoinString(n) | JoinPath(n) => (n, 1),
                Assert => (1, 0),
                Jump(to) => {
                    edge(to as usize, height);
                    continue;
                }
                JumpIfFalse(to) => {
                    edge(to as usize, height - 1);
                    (1, 0)
                }
                AndJump(to) | OrJump(to) | ImplyJump(to) => {
                    edge(to as usize, height);
                    (1, 0)
                }
                TrySelect(to) => {
                    edge(to as usize, height - 2);
                    (2, 1)
                }
                Return => {
                    assert_eq!(height, 1);
                    continue;
                }
            };
            assert!(height >= pop, "underflow at {pc}: {op:?}");
            edge(pc + 1, height - pop + push);
        }
    }
    p
}
