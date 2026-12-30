//! Iterative lowering. Enqueue instructions and subexpressions in execution
//! order, then reverse just that suffix to resume the depth-first walk.

mod bindings;
mod expr;

use crate::{
    ast::{Ast, NodeId, Param, Pattern},
    bytecode::{Capture, Chunk, ChunkKind, Formal, Instr, Number, OpCode, Program, Symbol},
    Span,
};
use bindings::Group;
use rustc_hash::FxHashMap;
use std::sync::Arc;

/// Compile a validated arena AST. Free names are linked against the VM's
/// global environment, which can vary with the enabled builtins.
///
/// ```
/// use nix_rs_eval::{compile, parse, bytecode::OpCode};
/// let program = compile(&parse("x: x").unwrap());
/// assert_eq!(program.chunks[1].code(&program), [nix_rs_eval::bytecode::Instr::Local(0), nix_rs_eval::bytecode::Instr::Return()]);
/// assert_eq!(program.chunks[1].code(&program)[0].opcode(), OpCode::Local);
/// ```
pub fn compile(ast: &Ast<'_>) -> Program {
    let mut compiler = Compiler {
        ast,
        program: Program::default(),
        symbols: FxHashMap::default(),
        numbers: FxHashMap::default(),
        path_symbols: FxHashMap::default(),
        frames: Vec::new(),
        spare: Vec::new(),
        names: Vec::new(),
        declarations: Vec::new(),
        with: None,
        work: Vec::new(),
    };
    compiler.program.line_starts.push(0);
    compiler.program.line_starts.extend(
        ast.source
            .match_indices('\n')
            .map(|(i, _)| crate::limits::index32(i) + 1),
    );
    compiler.enter(ChunkKind::Entry);
    compiler.work.push(Task::End(ast[ast.root].span));
    compiler.work.push(Task::Expr(ast.root));
    while let Some(task) = compiler.work.pop() {
        let start = compiler.work.len();
        compiler.step(task);
        compiler.work[start..].reverse();
    }
    compiler.program
}

/// An address in the stack of currently active compiler frames.
#[derive(Clone, Copy)]
pub(super) struct Local {
    pub(super) depth: usize,
    pub(super) slot: u32,
}

#[derive(Default)]
pub(super) struct Frame {
    chunk: usize,
    scope: usize,
    code: Vec<Instr>,
    spans: Vec<(u32, u32)>,
    labels: Vec<u32>,
    captures: Vec<Capture>,
    locals: u32,
    initialized: Vec<bool>,
    volatile: Vec<bool>,
    try_labels: Vec<(u32, u32)>,
}

pub(super) struct Compiler<'a> {
    pub(super) ast: &'a Ast<'a>,
    pub(super) program: Program,
    pub(super) symbols: FxHashMap<Arc<str>, Symbol>,
    numbers: FxHashMap<(u8, u64), u32>,
    path_symbols: FxHashMap<Symbol, u32>,
    pub(super) frames: Vec<Frame>,
    spare: Vec<Frame>,
    /// `names` is indexed by symbol index. `None` means unbound.
    pub(super) names: Vec<Option<Local>>,
    declarations: Vec<(Symbol, Option<Local>)>,
    pub(super) with: Option<Local>,
    work: Vec<Task<'a>>,
}

pub(super) enum Task<'a> {
    Expr(NodeId),
    Emit(Instr, Span),
    Label(u32),
    Lazy(Body<'a>, Span),
    End(Span),
    LeaveScope(usize),
    WithBody(NodeId),
    RestoreWith(Option<Local>),
}

/// Some lazy values (dotted sets and inherit projections) are implicit
/// in the syntax and therefore have no expression node of their own.
pub(super) enum Body<'a> {
    Expr(NodeId),
    Set(Group<'a>),
    Inherit(Symbol, Option<Local>),
    Project(Local, Symbol),
}

impl<'a> Compiler<'a> {
    fn step(&mut self, task: Task<'a>) {
        match task {
            Task::Expr(id) => self.expr(id),
            Task::Emit(op, span) => {
                self.emit(op, span);
                match op.opcode() {
                    OpCode::Init | OpCode::InitDefault => {
                        let slot = op.arg();
                        self.mark_initialized(slot);
                    }
                    _ => {}
                }
            }
            Task::Label(label) => {
                let pc = crate::limits::index32(self.current_frame().code.len());
                self.current_frame().labels[label as usize] = pc;
            }
            Task::End(span) => self.end(span),
            Task::LeaveScope(mark) => self.leave_scope(mark),
            Task::WithBody(body) => {
                let chain = self.reserve_slot(false, false);
                self.emit(Instr::Init(chain.slot), self.ast[body].span);
                self.mark_initialized(chain.slot);
                let outer = self.with.replace(chain);
                self.work.push(Task::Expr(body));
                self.work.push(Task::RestoreWith(outer));
            }
            Task::RestoreWith(outer) => self.with = outer,
            Task::Lazy(body, span) => self.lazy_body(body, span),
        }
    }

    fn lazy_body(&mut self, body: Body<'a>, span: Span) {
        match body {
            Body::Project(source, name) => {
                self.load(source, span);
                self.emit(Instr::SelectThunk(name), span);
            }
            Body::Expr(id) => {
                let ungrouped = self.ast.ungroup(id);
                if self.is_immediate(ungrouped) {
                    self.work.push(Task::Expr(id));
                    return;
                }
                if let crate::ast::Expr::Apply { function, argument } = self.ast[ungrouped].expr
                {
                    let func = self.ast.ungroup(function);
                    if self.is_immediate(func) {
                        self.work.push(Task::Expr(function));
                        self.work.push(Task::Lazy(
                            Body::Expr(argument),
                            self.ast[argument].span,
                        ));
                        self.later(Instr::ApplyThunk(), span);
                        return;
                    }
                }
                self.make_thunk(body, span);
            }
            Body::Inherit(name, local) => {
                if let Some(local) = local {
                    if self.local_is_immediate(local) {
                        self.reference(name, Some(local), span);
                        return;
                    }
                }
                self.make_thunk(body, span);
            }
            Body::Set(_) => self.make_thunk(body, span),
        }
    }

    fn make_thunk(&mut self, body: Body<'a>, span: Span) {
        let chunk = crate::limits::index32(self.program.chunks.len());
        self.emit(Instr::Thunk(chunk), span);
        self.enter(ChunkKind::Thunk);
        match body {
            Body::Expr(id) => self.work.push(Task::Expr(id)),
            Body::Set(group) => self.group(group, None, span),
            Body::Inherit(name, outer) => self.reference(name, outer, span),
            Body::Project(source, name) => {
                self.load(source, span);
                self.emit(Instr::SelectThunk(name), span);
            }
        }
        self.work.push(Task::End(span));
    }

    pub(super) fn local_is_immediate(&self, local: Local) -> bool {
        let frame = &self.frames[local.depth];
        let slot = local.slot as usize;
        frame.initialized[slot] && !frame.volatile[slot]
    }

    pub(super) fn is_immediate(&self, id: NodeId) -> bool {
        use crate::ast::{Expr, Part};
        let id = self.ast.ungroup(id);
        match self.ast[id].expr {
            Expr::Integer(_) | Expr::Float(_) | Expr::Uri | Expr::Lambda { .. } => true,
            Expr::String { parts, .. } => self.ast[parts]
                .iter()
                .all(|part| !matches!(part, Part::Interpolation { .. })),
            Expr::Ident => {
                let span = self.ast[id].span;
                let text = &self.ast[span];
                if text == "__curPos" && self.lookup_local_text(text).is_none() {
                    return true;
                }
                let Some(local) = self.lookup_local_text(text) else {
                    return false;
                };
                self.local_is_immediate(local)
            }
            _ => false,
        }
    }

    pub(super) fn lookup_local_text(&self, text: &str) -> Option<Local> {
        let symbol = *self.symbols.get(text)?;
        self.names.get(symbol.0 as usize).copied().flatten()
    }

    pub(super) fn symbol(&mut self, text: &str) -> Symbol {
        if let Some(&symbol) = self.symbols.get(text) {
            return symbol;
        }
        let symbol = Symbol(crate::limits::index32(self.program.strings.len()));
        let text: Arc<str> = text.into();
        self.symbols.insert(text.clone(), symbol);
        self.program.strings.push(text);
        self.names.push(None);
        symbol
    }

    fn current_frame(&mut self) -> &mut Frame {
        let Some(frame) = self.frames.last_mut() else {
            unreachable!("no active compiler frame")
        };
        frame
    }

    fn enter(&mut self, kind: ChunkKind) {
        let chunk = self.program.chunks.len();
        self.program.chunks.push(Chunk {
            kind,
            locals: 0,
            code_start: 0,
            code_len: 0,
            captures_start: 0,
            captures_len: 0,
            spans_start: 0,
            spans_len: 0,
        });
        // Reuse temporary buffers across sibling thunks and lambdas.
        let mut frame = self.spare.pop().unwrap_or_default();
        frame.chunk = chunk;
        frame.scope = self.declarations.len();
        self.frames.push(frame);
    }

    fn end(&mut self, span: Span) {
        // The final instruction of every chunk is a Return. A preceding Call
        // is a tail call; the unreachable Return remains for static shape checks.
        if let Some(last) = self.current_frame().code.last_mut() {
            if last.opcode() == OpCode::Call {
                *last = Instr::TailCall();
            }
        }
        self.emit(Instr::Return(), span);
        let Some(mut frame) = self.frames.pop() else {
            unreachable!("unmatched chunk end")
        };
        self.leave_scope(frame.scope);
        let start = crate::limits::index32(self.program.code.len());
        let code_len = crate::limits::index32(frame.code.len());
        for instr in &mut frame.code {
            match instr.opcode() {
                OpCode::Jump
                | OpCode::JumpIfFalse
                | OpCode::TrySelect
                | OpCode::AndJump
                | OpCode::OrJump
                | OpCode::ImplyJump
                | OpCode::CheckSetJump => {
                    let label = frame.labels[instr.arg() as usize];
                    debug_assert_ne!(label, u32::MAX, "unresolved bytecode label");
                    *instr = Instr::new(instr.opcode(), start + label);
                }
                _ => {}
            }
        }
        for &(index, label) in &frame.try_labels {
            let target = frame.labels[label as usize];
            debug_assert_ne!(target, u32::MAX, "unresolved TrySelectConst label");
            self.program.try_consts[index as usize].1 = start + target;
        }
        let code_start = crate::limits::index32(self.program.code.len());
        self.program.code.append(&mut frame.code);
        let captures_start = crate::limits::index32(self.program.captures.len());
        let captures_len = crate::limits::index32(frame.captures.len());
        self.program.captures.append(&mut frame.captures);
        let spans_start = crate::limits::index32(self.program.spans.len());
        let spans_len = crate::limits::index32(frame.spans.len());
        for (pc, offset) in frame.spans.drain(..) {
            self.program.spans.push((start + pc, offset));
        }
        let chunk = &mut self.program.chunks[frame.chunk];
        chunk.locals = frame.locals;
        chunk.code_start = code_start;
        chunk.code_len = code_len;
        chunk.captures_start = captures_start;
        chunk.captures_len = captures_len;
        chunk.spans_start = spans_start;
        chunk.spans_len = spans_len;
        frame.locals = 0;
        frame.labels.clear();
        frame.initialized.clear();
        frame.volatile.clear();
        frame.try_labels.clear();
        self.spare.push(frame);
    }

    pub(super) fn emit(&mut self, op: Instr, span: Span) {
        let frame = self.current_frame();
        let pc = crate::limits::index32(frame.code.len());
        frame.code.push(op);
        if frame.spans.last().is_none_or(|&(_, offset)| offset != span.start) {
            frame.spans.push((pc, span.start));
        }
    }

    pub(super) fn later(&mut self, op: Instr, span: Span) {
        self.work.push(Task::Emit(op, span));
    }

    pub(super) fn lazy(&mut self, id: NodeId) {
        self.work
            .push(Task::Lazy(Body::Expr(id), self.ast[id].span));
    }

    pub(super) fn label(&mut self) -> u32 {
        let labels = &mut self.current_frame().labels;
        let id = crate::limits::index32(labels.len());
        labels.push(u32::MAX);
        id
    }

    pub(super) fn reserve_slot(&mut self, initialized: bool, volatile: bool) -> Local {
        let frame_idx = self.frames.len() - 1;
        let frame = &mut self.frames[frame_idx];
        let slot = frame.locals;
        frame.locals += 1;
        frame.initialized.push(initialized);
        frame.volatile.push(volatile);
        Local {
            depth: frame_idx,
            slot,
        }
    }

    pub(super) fn mark_initialized(&mut self, slot: u32) {
        if let Some(frame) = self.frames.last_mut() {
            if let Some(state) = frame.initialized.get_mut(slot as usize) {
                *state = true;
            }
        }
    }

    pub(super) fn bind(&mut self, name: Symbol, local: Local) {
        let index = name.0 as usize;
        if self.names.len() <= index {
            self.names.resize(index + 1, None);
        }
        let previous = self.names[index].replace(local);
        self.declarations.push((name, previous));
    }

    fn leave_scope(&mut self, mark: usize) {
        while self.declarations.len() > mark {
            let Some((name, previous)) = self.declarations.pop() else {
                unreachable!("invalid scope mark")
            };
            self.names[name.0 as usize] = previous;
        }
    }

    pub(super) fn reference(&mut self, name: Symbol, local: Option<Local>, span: Span) {
        if local.is_none()
            && self.program.string(name) == "__curPos"
        {
            self.emit(Instr::CurrentPosition(), span);
        } else if let Some(local) = local {
            self.load(local, span);
        } else if let Some(chain) = self.with {
            self.load(chain, span);
            self.emit(Instr::ResolveWith(name), span);
        } else {
            self.emit(Instr::Global(name), span);
        }
    }

    // Thread the cell through every intervening closure, including ones
    // that only need the reference to construct a nested closure.
    pub(super) fn load(&mut self, local: Local, span: Span) {
        let mut source = Capture::Local(local.slot);
        for frame in &mut self.frames[local.depth + 1..] {
            let index = if let Some(pos) = frame.captures.iter().position(|&c| c == source) {
                crate::limits::index32(pos)
            } else {
                let index = crate::limits::index32(frame.captures.len());
                frame.captures.push(source);
                frame
                    .captures
                    .last()
                    .map(|_| index)
                    .unwrap_or(index)
            };
            source = Capture::Upvalue(index);
        }
        self.emit(
            match source {
                c if c.is_upvalue() => Instr::Upvalue(c.index()),
                c => Instr::Local(c.index()),
            },
            span,
        );
    }

    pub(super) fn lambda(&mut self, param: Param, body: NodeId, span: Span) {
        let chunk = crate::limits::index32(self.program.chunks.len());
        self.emit(Instr::Closure(chunk), span);
        let ast = self.ast;
        if let Some(name_span) = param.as_name() {
            let name = self.symbol(&ast[name_span]);
            self.enter(ChunkKind::Lambda(name));
            let arg = self.reserve_slot(true, false);
            self.bind(name, arg);
        } else if let Some(id) = param.as_pattern() {
            let pattern: Pattern = ast[id];
            let alias = pattern.alias.map(|s| self.symbol(&ast[s]));
            let formals = &ast[pattern.formals];
            let mut bytecode_formals = Vec::with_capacity(formals.len());
            for formal in formals {
                let name = self.symbol(&ast[formal.name]);
                bytecode_formals.push(Formal::new(name, formal.default.is_some()));
            }
            let formals_start = crate::limits::index32(self.program.formals.len());
            let formals_len = crate::limits::index32(bytecode_formals.len());
            self.program.formals.extend(bytecode_formals);
            self.enter(ChunkKind::Pattern {
                alias,
                formals_start,
                formals_len,
                ellipsis: pattern.ellipsis,
            });
            // Slot zero holds the original argument set and is initialized
            // by the VM before the chunk runs.
            let arg = self.reserve_slot(true, false);
            if let Some(alias) = alias {
                self.bind(alias, arg);
            }
            // All names are visible by the time the queued defaults run.
            for formal in formals {
                let name = self.symbol(&ast[formal.name]);
                let optional = formal.default.is_some();
                let local = self.reserve_slot(!optional, false);
                self.bind(name, local);
                if let Some(default) = formal.default {
                    self.lazy(default);
                    self.later(Instr::InitDefault(local.slot), formal.name);
                }
            }
        }
        self.work.push(Task::Expr(body));
        self.work.push(Task::End(span));
    }

    pub(super) fn number(&mut self, n: Number, span: Span) {
        let (tag, bits) = match n {
            Number::Integer(i) => {
                if (-(1 << 23)..=(1 << 23) - 1).contains(&i) {
                    self.emit(Instr::small_int(i as i32), span);
                    return;
                }
                (0u8, i as u64)
            }
            Number::Float(f) => (1u8, f.to_bits()),
        };
        let index = if let Some(&index) = self.numbers.get(&(tag, bits)) {
            index
        } else {
            let index = crate::limits::index32(self.program.numbers.len());
            self.program.numbers.push(n);
            self.numbers.insert((tag, bits), index);
            index
        };
        self.emit(Instr::Number(index), span);
    }

    pub(super) fn try_const(&mut self, name: Symbol, label: u32) -> u32 {
        let index = crate::limits::index32(self.program.try_consts.len());
        self.program.try_consts.push((name, 0));
        self.current_frame().try_labels.push((index, label));
        index
    }

    pub(super) fn local_select(&mut self, slot: u32, name: Symbol) -> u32 {
        let index = crate::limits::index32(self.program.local_selects.len());
        self.program.local_selects.push((slot, name));
        index
    }

    pub(super) fn path_constant(&mut self, symbol: Symbol) -> u32 {
        if let Some(&index) = self.path_symbols.get(&symbol) {
            return index;
        }
        let index = crate::limits::index32(self.program.path_constants.len());
        self.program.path_constants.push(symbol);
        self.path_symbols.insert(symbol, index);
        index
    }
}
