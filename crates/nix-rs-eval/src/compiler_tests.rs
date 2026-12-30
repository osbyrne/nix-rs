use crate::{
    ast::BinaryOp,
    bytecode::{Capture, ChunkKind, Formal, Instr, OpCode, Program, Symbol},
    compile, evaluate, parse, Output,
};

fn lower(source: &str) -> Program {
    check_program(&parse(source).unwrap())
}

fn code(p: &Program, chunk: usize) -> &[Instr] {
    p.chunks[chunk].code(p)
}

fn captures(p: &Program, chunk: usize) -> &[Capture] {
    p.chunks[chunk].captures(p)
}

#[test]
fn forward_reference_snapshot() {
    let program = lower("let x = y;\n    y = 1;\nin z: x + z");
    assert_eq!(
        program.disassemble(),
        r#"s0 = "x"
s1 = "y"
s2 = "z"
chunk 0 Entry locals=2 captures=[]
  0006 L1 [8..8] Thunk(1)
  0007 L1 [4..4] Init(0)
  0008 L2 [19..19] SmallInt(1)
  0009 L2 [15..15] Init(1)
  0010 L3 [25..25] Closure(2)
  0011 L1 [0..0] Return
chunk 1 Thunk locals=0 captures=[Local(1)]
  0000 L1 [8..8] Upvalue(0)
  0001 L1 [8..8] Return
chunk 2 Lambda(Symbol(2)) locals=1 captures=[Local(0)]
  0002 L3 [28..28] Upvalue(0)
  0003 L3 [32..32] Local(0)
  0004 L3 [28..28] Binary(Add)
  0005 L3 [25..25] Return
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
  0013 L1 [0..0] EmptyWith
  0014 L1 [5..5] Thunk(1)
  0015 L1 [5..5] ExtendWith
  0016 L1 [12..12] Init(0)
  0017 L1 [12..12] Local(0)
  0018 L1 [17..17] Thunk(2)
  0019 L1 [17..17] ExtendWith
  0020 L1 [24..24] Init(1)
  0021 L1 [24..24] Closure(3)
  0022 L1 [0..0] Return
chunk 1 Thunk locals=0 captures=[]
  0000 L1 [5..5] Global(0)
  0001 L1 [5..5] Return
chunk 2 Thunk locals=0 captures=[Local(0)]
  0002 L1 [17..17] Upvalue(0)
  0003 L1 [17..17] ResolveWith(1)
  0004 L1 [17..17] Return
chunk 3 Lambda(Symbol(2)) locals=1 captures=[Local(1)]
  0005 L1 [30..30] Local(0)
  0006 L1 [30..30] ToStringWithContext
  0007 L1 [27..27] Text(3)
  0008 L1 [35..35] Upvalue(0)
  0009 L1 [35..35] ResolveWith(4)
  0010 L1 [35..35] ToStringWithContext
  0011 L1 [27..27] JoinString(3)
  0012 L1 [24..24] Return
"#
    );
}

#[test]
fn lexical_and_dynamic_cells_forwarded_once_through_intermediate_closure() {
    let p = lower("x: with outer; with inner; y: z: x + z + free + x");
    assert_eq!(
        captures(&p, 4),
        [Capture::Local(0), Capture::Local(2)]
    );
    assert_eq!(
        captures(&p, 5),
        [Capture::Upvalue(0), Capture::Upvalue(1)]
    );
    let add = Instr::Binary(BinaryOp::Add);
    assert_eq!(
        code(&p, 5),
        [
            Instr::Upvalue(0),
            Instr::Local(0),
            add,
            Instr::Upvalue(1),
            Instr::ResolveWith(Symbol(5)),
            add,
            Instr::Upvalue(0),
            add,
            Instr::Return(),
        ]
    );
}

#[test]
fn scopes_end_before_sibling_expressions() {
    let p = lower("x: (let x = 1; in with s; x) + x + missing");
    let ops = code(&p, 1);
    assert!(ops.ends_with(&[
        Instr::Local(1),
        Instr::Local(0),
        Instr::Binary(BinaryOp::Add),
        Instr::Global(Symbol(2)),
        Instr::Binary(BinaryOp::Add),
        Instr::Return(),
    ]));
}

#[test]
fn recursive_inherit_uses_outer_name_and_shares_inner_source() {
    let p = lower("a: rec { inherit a; inherit (source) x y; source = a; }");
    assert_eq!(p.chunks.len(), 3);
    // The shared source expression is evaluated once in the recursive scope.
    assert_eq!(captures(&p, 2), [Capture::Local(5)]);
    let ops = code(&p, 1);
    // Plain `inherit a` reads the outer lambda argument, not the new cell.
    assert!(ops.windows(2).any(|w| w == [Instr::Local(0), Instr::Init(2)]));
    // Projections share one initialized source local and use SelectThunk.
    let x_symbol = p.strings.iter().position(|s| s.as_ref() == "x").unwrap() as u32;
    let y_symbol = p.strings.iter().position(|s| s.as_ref() == "y").unwrap() as u32;
    let x_line = [
        Instr::Local(1),
        Instr::SelectThunk(Symbol(x_symbol)),
    ];
    let y_line = [
        Instr::Local(1),
        Instr::SelectThunk(Symbol(y_symbol)),
    ];
    assert!(ops.windows(2).any(|w| w == x_line));
    assert!(ops.windows(2).any(|w| w == y_line));
    // The recursive definition of source sees the recursive `a` cell.
    assert!(ops.windows(2).any(|w| w == [Instr::Local(2), Instr::Init(5)]));
}

#[test]
fn dotted_merge_keeps_first_sets_scope_and_decodes_keys() {
    let explicit = lower(r#"let x = 1; in { a = { y = x; }; "a".x = 2; }"#);
    let dynamic = lower(r#"let x = 1; in { a.y = x; ${"a"} = { x = 2; }; }"#);
    assert_eq!(explicit.chunks.len(), 2);
    assert_eq!(
        code(&explicit, 0)
            .iter()
            .filter(|op| op.opcode() == OpCode::Insert)
            .count(),
        1
    );
    assert_eq!(captures(&explicit, 1), [Capture::Local(0)]);
    assert_eq!(
        code(&explicit, 1)
            .iter()
            .filter(|op| op.opcode() == OpCode::Insert)
            .count(),
        2
    );
    // `${"a"}` is a dynamic key and must not merge with the static `a.y`.
    assert_eq!(dynamic.chunks.len(), 3);
    let entry = code(&dynamic, 0);
    assert_eq!(
        entry
            .iter()
            .filter(|op| op.opcode() == OpCode::Insert)
            .count(),
        1
    );
    assert!(entry.iter().any(|op| op.opcode() == OpCode::InsertDynamic));
    assert!(entry.iter().any(|op| op.opcode() == OpCode::Text));
    assert_eq!(captures(&dynamic, 1), [Capture::Local(0)]);
    assert_eq!(captures(&dynamic, 2), []);
}

#[test]
fn dynamic_keys_see_static_cells_after_overrides() {
    let p = lower(r#"rec { ${x} = x; x = "k"; __overrides = { x = "z"; }; }"#);
    let ops = code(&p, 0);
    let at = ops
        .iter()
        .position(|op| op.opcode() == OpCode::ApplyOverrides)
        .unwrap();
    assert!(ops[at..].iter().any(|op| op.opcode() == OpCode::Init && op.arg() == 0));
    assert_eq!(
        &ops[ops.len() - 5..],
        &[
            Instr::Local(0),
            Instr::Thunk(2),
            Instr::InsertDynamic(),
            Instr::FinishSet(),
            Instr::Return()
        ]
    );
    assert_eq!(captures(&p, 2), [Capture::Local(0)]);
    assert!(ops.windows(3).any(|w| {
        w == [
            Instr::Dup(),
            Instr::SelectConst(Symbol(0)),
            Instr::Init(0)
        ]
    }));
}

#[test]
fn defaults_capture_forward_formals_and_unmodified_argument() {
    let p = lower("args@{ a ? b, b ? args.c, c, ... }: a");
    assert_eq!(
        p.chunks[1].kind,
        ChunkKind::Pattern {
            alias: Some(Symbol(0)),
            ellipsis: true,
            formals_start: 0,
            formals_len: 3,
        }
    );
    assert_eq!(
        p.chunks[1].formals(&p),
        [
            Formal::new(Symbol(1), true),
            Formal::new(Symbol(2), true),
            Formal::new(Symbol(3), false),
        ]
    );
    assert_eq!(
        code(&p, 1),
        [
            Instr::Thunk(2),
            Instr::InitDefault(1),
            Instr::Thunk(3),
            Instr::InitDefault(2),
            Instr::Local(1),
            Instr::Return(),
        ]
    );
    assert_eq!(captures(&p, 2), [Capture::Local(2)]);
    assert_eq!(captures(&p, 3), [Capture::Local(0)]);
}

#[test]
fn applications_and_pipes_delay_only_the_argument() {
    for input in ["f x", "x |> f", "f <| x"] {
        let p = lower(input);
        assert_eq!(
            code(&p, 0),
            [
                Instr::Global(Symbol(0)),
                Instr::Thunk(1),
                Instr::TailCall(),
                Instr::Return(),
            ]
        );
        assert_eq!(code(&p, 1), [Instr::Global(Symbol(1)), Instr::Return()]);
        assert_eq!(p.string(Symbol(0)), "f");
        assert_eq!(p.string(Symbol(1)), "x");
    }
}

#[test]
fn mutually_recursive_functions_capture_the_opposite_cell() {
    let p = lower("let f = x: g x; g = y: f y; in f");
    assert_eq!(p.chunks.len(), 3);
    // f captures g's cell (slot 1) and g captures f's cell (slot 0).
    assert_eq!(captures(&p, 1), [Capture::Local(1)]);
    assert_eq!(captures(&p, 2), [Capture::Local(0)]);
    for chunk in [1, 2] {
        let ops = code(&p, chunk);
        assert_eq!(ops[ops.len() - 2].opcode(), OpCode::TailCall);
        assert_eq!(ops[ops.len() - 1], Instr::Return());
    }
}

#[test]
fn branches_skip_untaken_operands_and_remaining_keys() {
    let p = lower("if a && b then c.d.${e} or f else g ? h.i");
    assert_eq!(
        code(&p, 0),
        [
            Instr::Global(Symbol(0)),
            Instr::AndJump(4),
            Instr::Global(Symbol(1)),
            Instr::CheckBool(),
            Instr::JumpIfFalse(13),
            Instr::Global(Symbol(3)),
            Instr::TrySelectConst(0),
            Instr::CheckSetJump(11),
            Instr::Global(Symbol(4)),
            Instr::TrySelect(11),
            Instr::Jump(12),
            Instr::Global(Symbol(5)),
            Instr::Jump(18),
            Instr::Global(Symbol(8)),
            Instr::TrySelectConst(1),
            Instr::HasAttrConst(Symbol(7)),
            Instr::Jump(18),
            Instr::bool(false),
            Instr::Return(),
        ]
    );
    assert_eq!(
        p.try_consts,
        [
            (Symbol(2), 11),
            (Symbol(6), 17),
        ]
    );
}

#[test]
fn paths_and_strings_have_distinct_coercions() {
    let p = lower(r#"[ "é\n${./foo/${x}}" "${x}" ]"#);
    assert_eq!(
        code(&p, 0),
        [
            Instr::Thunk(1),
            Instr::Thunk(2),
            Instr::List(2),
            Instr::Return()
        ]
    );
    let first = code(&p, 1);
    assert_eq!(first[0].opcode(), OpCode::Text);
    assert_eq!(first[1].opcode(), OpCode::Text);
    assert_eq!(first[2].opcode(), OpCode::Global);
    assert_eq!(first[3], Instr::ToPathPart());
    assert_eq!(first[4], Instr::JoinPath(2));
    assert_eq!(first[5], Instr::ToStringWithContext());
    assert_eq!(first[6], Instr::JoinString(2));
    assert_eq!(first[7], Instr::Return());
    assert_eq!(p.string(Symbol(0)), "é\n");
    assert_eq!(
        code(&p, 2),
        [
            Instr::Global(Symbol(2)),
            Instr::ToStringWithContext(),
            Instr::Return()
        ]
    );
}

#[test]
fn cur_pos_lexical_binding_shadows_builtin() {
    let shadowed = lower("let __curPos = { line = 42; }; in __curPos.line");
    assert!(!shadowed
        .code
        .iter()
        .any(|op| op.opcode() == OpCode::CurrentPosition));
    assert_eq!(evaluate(&shadowed, Output::Json).unwrap(), "42");
    let with_shadow = lower("let __curPos = 1; in with { __curPos = 2; }; __curPos");
    assert!(!with_shadow
        .code
        .iter()
        .any(|op| op.opcode() == OpCode::CurrentPosition));
    assert_eq!(evaluate(&with_shadow, Output::Json).unwrap(), "1");
    let free = lower("__curPos");
    assert_eq!(code(&free, 0)[0].opcode(), OpCode::CurrentPosition);
    let with_scope = lower("with { __curPos = 2; }; __curPos");
    assert!(code(&with_scope, 0)
        .iter()
        .any(|op| op.opcode() == OpCode::CurrentPosition));
}

#[test]
fn dynamic_attributes_are_not_folded_to_static() {
    let p = lower(r#"{ ${"a"} = 1; }"#);
    let ops = code(&p, 0);
    assert!(ops.iter().any(|op| op.opcode() == OpCode::InsertDynamic));
    assert!(ops.iter().any(|op| op.opcode() == OpCode::Text));
    assert!(!ops.iter().any(|op| op.opcode() == OpCode::Insert));
    // Quoted strings remain statically decodable attribute names.
    let quoted = lower(r#"{ "a".b = 1; }"#);
    assert!(code(&quoted, 0)
        .iter()
        .any(|op| op.opcode() == OpCode::Insert));
    for input in [
        r#"{ inherit ${"x"}; }"#,
        r#"let ${"x"} = 1; in x"#,
        r#"let a.${"x"} = 1; in a"#,
    ] {
        assert!(parse(input).is_err(), "expected rejection: {input}");
    }
}

#[test]
fn rec_and_double_explicit_set_merges_are_rejected() {
    for input in [
        r#"{ a = rec { b = c; }; a = { c = 1; }; }"#,
        r#"{ a = rec { b = 1; }; a = rec { c = 2; }; }"#,
        r#"{ a = rec { b = 1; }; a.c = 2; }"#,
        r#"{ a = { x = 1; }; a = { y = 2; }; }"#,
    ] {
        let error = parse(input).unwrap_err();
        assert!(error.message.contains("already defined"), "{error}");
    }
    for input in [
        r#"{ a = { x = 1; }; a.y = 2; }"#,
        r#"{ a.x = 1; a = { y = 2; }; }"#,
        r#"{ a.x = 1; a.y = 2; }"#,
    ] {
        let ast = parse(input).unwrap();
        check_program(&ast);
    }
}

#[test]
fn dynamic_select_and_has_attr_guard_non_sets_before_keys() {
    for input in [
        r#"let x = 1; in x.${throw "boom"} or 42"#,
        r#"let x = 1; in x ? ${throw "boom"}"#,
    ] {
        let p = lower(input);
        let ops = code(&p, 0);
        let guard = ops
            .iter()
            .position(|op| op.opcode() == OpCode::CheckSetJump)
            .expect("non-set guard");
        let key = ops
            .iter()
            .position(|op| op.opcode() == OpCode::Text)
            .expect("key expression");
        assert!(guard < key, "{input}: guard must precede key evaluation");
    }
    for (input, expected) in [
        (r#"let x = 1; in x.${throw "boom"} or 42"#, "42"),
        (r#"let x = 1; in x ? ${throw "boom"}"#, "false"),
        (r#"let x = { a = 2; }; in x.${"a"} or 42"#, "2"),
        (r#"let x = { a = 2; }; in x ? ${"a"}"#, "true"),
        (r#"let x = { a = 2; }; in x.${"b"} or 42"#, "42"),
        (r#"let x = { a = 2; }; in x ? ${"b"}"#, "false"),
        (r#"let x = 1; in x.a.b or 7"#, "7"),
        (r#"let x = 1; in x ? a.b"#, "false"),
    ] {
        let p = lower(input);
        assert_eq!(evaluate(&p, Output::Json).unwrap(), expected, "{input}");
    }
    // A set base still evaluates dynamic keys before selecting.
    for input in [
        r#"let x = { a = 2; }; in x.${throw "boom"} or 42"#,
        r#"let x = { a = 2; }; in x ? ${throw "boom"}"#,
    ] {
        let p = lower(input);
        assert!(evaluate(&p, Output::Json).is_err(), "{input}");
    }
}

#[test]
fn thunk_elision_avoids_wrapper_chunks_for_immediates_and_simple_delays() {
    let p = lower(r#"let x = 1; y = 1.5; z = "s"; u = https://example.com; f = a: a; in [ x y z u f ]"#);
    assert_eq!(p.chunks.len(), 2);
    assert!(p.chunks.iter().all(|c| c.kind != ChunkKind::Thunk));
    let thrift = lower("let x = 1; in y: x");
    assert_eq!(thrift.chunks.len(), 2);
    assert!(thrift.chunks.iter().all(|c| c.kind != ChunkKind::Thunk));
    assert_eq!(captures(&thrift, 1), [Capture::Local(0)]);
    let inherit = lower("f: { inherit (f) x; }");
    assert_eq!(inherit.chunks.len(), 2);
    assert!(inherit.chunks.iter().all(|c| c.kind != ChunkKind::Thunk));
    assert!(code(&inherit, 1)
        .iter()
        .any(|op| op.opcode() == OpCode::SelectThunk));
    let apply = lower("let f = x: x; g = f 1; in g");
    assert_eq!(apply.chunks.len(), 2);
    assert!(apply.chunks.iter().all(|c| c.kind != ChunkKind::Thunk));
    assert!(code(&apply, 0)
        .iter()
        .any(|op| op.opcode() == OpCode::ApplyThunk));
    // Forward references are not initialized yet, so they keep a thunk chunk.
    let forward = lower("let x = y; y = 1; in x");
    assert_eq!(
        forward
            .chunks
            .iter()
            .filter(|c| c.kind == ChunkKind::Thunk)
            .count(),
        1
    );
}

#[test]
fn packed_bytecode_and_superinstructions() {
    assert_eq!(std::mem::size_of::<Instr>(), 4);
    assert_eq!(std::mem::size_of::<Capture>(), 4);
    assert_eq!(std::mem::size_of::<Formal>(), 4);
    assert_eq!(std::mem::size_of::<crate::ast::Node>(), 24);
    assert!(std::mem::size_of::<crate::bytecode::Chunk>() <= 48);

    let select = lower("let x = { a = 5; }; in x.a");
    assert!(code(&select, 0)
        .iter()
        .any(|op| op.opcode() == OpCode::LoadLocalSelect));
    assert_eq!(evaluate(&select, Output::Json).unwrap(), "5");

    let constant_path = lower("./foo");
    assert_eq!(code(&constant_path, 0)[0].opcode(), OpCode::PathConst);
    assert_eq!(constant_path.path_constants.len(), 1);

    for input in [
        "x.a",
        "x.a or 1",
        "x ? a",
        "let x = { a = { b = 1; }; }; in x.a.b",
    ] {
        let p = lower(input);
        assert!(code(&p, 0).iter().any(|op| matches!(
            op.opcode(),
            OpCode::SelectConst | OpCode::TrySelectConst | OpCode::HasAttrConst
        )), "{input}");
    }

    let numbers = lower("[ 10000000 10000000 1.5 1.5 1 ]");
    assert_eq!(numbers.numbers.len(), 2);
    assert_eq!(numbers.chunks.len(), 1);
    assert!(!code(&numbers, 0)
        .iter()
        .any(|op| matches!(op.opcode(), OpCode::Thunk | OpCode::ApplyThunk)));
}

#[test]
fn deep_dotted_path_and_captures_need_no_recursive_compiler_stack() {
    assert!(std::mem::size_of::<Instr>() == 4);
    let source = format!("x: {{ {}leaf = x; }}", "a.".repeat(10_000));
    let p = lower(&source);
    assert_eq!(p.chunks.len(), 10_002);
    assert_eq!(captures(&p, p.chunks.len() - 1), [Capture::Upvalue(0)]);
}

#[test]
fn program_memory_footprint_drops_at_least_half() {
    // Footprints of the same programs compiled at parent commit 63a2cea,
    // measured with the identical accounting as `program_footprint` below.
    const MEDIUM_BASELINE: usize = 7_900;
    const LARGE_BASELINE: usize = 421_456;
    let medium = r#"
let
  lib = { map = f: xs: xs; fold = f: x: xs: x; };
  mk = name: value: { inherit name; inherit (value) meta; };
  values = [ 1 2 3 "abc" ./foo ./bar ];
in rec {
  inherit values;
  result = lib.map (x: x + 1) values;
  meta = mk "demo" { description = "hello"; };
}
"#;
    let mut large = String::from("let\n");
    for i in 0..100 {
        large.push_str(&format!(
            "  f{i} = x: y: {{ a = x + {i}; b = \"s{i}\"; c = [ 1 2 3 ]; d = x.y or {i}; }};\n"
        ));
    }
    large.push_str("in [ ");
    for i in 0..100 {
        large.push_str(&format!("(f{i} 1 {{ y = 2; }}) "));
    }
    large.push_str("]\n");
    for (name, source, baseline) in [
        ("medium", medium, MEDIUM_BASELINE),
        ("large", large.as_str(), LARGE_BASELINE),
    ] {
        let p = lower(source);
        let current = program_footprint(&p);
        assert!(
            current * 2 <= baseline,
            "{name}: footprint {current} bytes must be at most half of baseline {baseline}"
        );
    }
}

fn program_footprint(p: &Program) -> usize {
    std::mem::size_of::<Program>()
        + p.chunks.capacity() * std::mem::size_of::<crate::bytecode::Chunk>()
        + p.code.capacity() * std::mem::size_of::<Instr>()
        + p.captures.capacity() * std::mem::size_of::<Capture>()
        + p.formals.capacity() * std::mem::size_of::<Formal>()
        + p.strings.capacity() * std::mem::size_of::<std::sync::Arc<str>>()
        + p.strings.iter().map(|s| s.len() + 1).sum::<usize>()
        + p.numbers.capacity() * std::mem::size_of::<crate::bytecode::Number>()
        + p.path_constants.capacity() * 4
        + p.try_consts.capacity() * 8
        + p.local_selects.capacity() * 8
        + p.spans.capacity() * 8
        + p.lambda_names.len() * 24
        + p.line_starts.capacity() * 4
}

/// Check every path through each chunk without executing user code. All
/// edges are forward, so a single pass suffices to check join heights.
pub(crate) fn check_program(ast: &crate::ast::Ast<'_>) -> Program {
    let p = compile(ast);
    for chunk in &p.chunks {
        let code = chunk.code(&p);
        let spans = chunk.spans(&p);
        for &(pc, _offset) in spans {
            assert!(pc >= chunk.code_start);
            assert!(pc < chunk.code_start + chunk.code_len);
        }
        assert_eq!(chunk.code_len as usize, code.len());
        assert_eq!(code.last(), Some(&Instr::Return()));
        let mut heights = vec![None; code.len()];
        heights[0] = Some(0u32);
        let base = chunk.code_start as usize;
        for (offset, &op) in code.iter().enumerate() {
            let pc = base + offset;
            let height = heights[offset].expect("unreachable instruction");
            let mut edge = |target: usize, h: u32| {
                assert!(target > pc);
                let local = target - base;
                assert!(local < code.len());
                assert_eq!(*heights[local].get_or_insert(h), h, "join at {target}");
            };
            let arg = op.arg() as usize;
            let (pop, push) = match op.opcode() {
                OpCode::Closure | OpCode::Thunk => {
                    let child = &p.chunks[arg];
                    let is_thunk = op.opcode() == OpCode::Thunk;
                    assert_eq!(is_thunk, child.kind == ChunkKind::Thunk);
                    for &source in child.captures(&p) {
                        if let Some(i) = source.local_slot() {
                            assert!(i < chunk.locals);
                        } else if let Some(i) = source.upvalue_index() {
                            assert!((i as usize) < chunk.captures(&p).len());
                        }
                    }
                    (0, 1)
                }
                OpCode::Local | OpCode::Init | OpCode::InitDefault => {
                    assert!(op.arg() < chunk.locals);
                    if op.opcode() == OpCode::Local {
                        (0, 1)
                    } else {
                        (1, 0)
                    }
                }
                OpCode::Upvalue => {
                    assert!(arg < chunk.captures(&p).len());
                    (0, 1)
                }
                OpCode::SmallInt
                | OpCode::Number
                | OpCode::Text
                | OpCode::Bool
                | OpCode::CurrentPosition
                | OpCode::SearchPath
                | OpCode::Global
                | OpCode::EmptyWith
                | OpCode::NewSet
                | OpCode::PathConst => (0, 1),
                OpCode::ResolveWith
                | OpCode::FinishSet
                | OpCode::ApplyOverrides
                | OpCode::Unary
                | OpCode::CheckBool
                | OpCode::ToStringWithContext
                | OpCode::ToPathPart
                | OpCode::SelectConst
                | OpCode::HasAttrConst
                | OpCode::SelectThunk => (1, 1),
                OpCode::LoadLocalSelect => (0, 1),
                OpCode::TrySelectConst => {
                    let (_, target) = p.try_consts[arg];
                    edge(target as usize, height - 1);
                    (1, 1)
                }
                OpCode::TrySelect => {
                    edge(arg, height - 2);
                    (2, 1)
                }
                OpCode::Call | OpCode::TailCall | OpCode::ExtendWith | OpCode::Insert
                | OpCode::Select | OpCode::HasAttr | OpCode::Binary | OpCode::ApplyThunk => {
                    (2, 1)
                }
                OpCode::InsertDynamic => (3, 1),
                OpCode::Dup => (1, 2),
                OpCode::List | OpCode::JoinString | OpCode::JoinPath => (op.arg(), 1),
                OpCode::Assert => (1, 0),
                OpCode::Jump => {
                    edge(arg, height);
                    continue;
                }
                OpCode::JumpIfFalse => {
                    edge(arg, height - 1);
                    (1, 0)
                }
                OpCode::AndJump | OpCode::OrJump | OpCode::ImplyJump => {
                    edge(arg, height);
                    (1, 0)
                }
                OpCode::CheckSetJump => {
                    edge(arg, height - 1);
                    (0, 0)
                }
                OpCode::Return => {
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
