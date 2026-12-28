//! Iterative lowering. Enqueue instructions and subexpressions in execution
//! order, then reverse just that suffix to resume the depth-first walk.

mod bindings;
mod expr;

use crate::{
    ast::{Ast, NodeId, Param},
    bytecode::{Capture, Chunk, ChunkKind, Formal, Op, Program, Symbol},
    Span,
};
use bindings::Group;
use std::{collections::HashMap, sync::Arc};

/// Compile a validated arena AST. Free names are linked against the VM's
/// global environment, which can vary with the enabled builtins.
///
/// ```
/// use nix_rs_eval::{compile, parse, bytecode::Op};
/// let program = compile(&parse("x: x").unwrap());
/// assert_eq!(program.chunks[1].code, [Op::Local(0), Op::Return]);
/// ```
pub fn compile(ast: &Ast<'_>) -> Program {
    let mut compiler = Compiler {
        ast,
        program: Program::default(),
        symbols: HashMap::new(),
        frames: Vec::new(),
        names: HashMap::new(),
        declarations: Vec::new(),
        with: None,
        work: Vec::new(),
    };
    compiler.program.line_starts.push(0);
    compiler
        .program
        .line_starts
        .extend(ast.source.match_indices('\n').map(|(i, _)| i as u32 + 1));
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
struct Local {
    depth: usize,
    slot: u32,
}

struct Frame {
    chunk: usize,
    scope: usize,
    captures: HashMap<Capture, u32>,
    labels: Vec<u32>,
}

struct Compiler<'a> {
    ast: &'a Ast<'a>,
    program: Program,
    symbols: HashMap<Arc<str>, Symbol>,
    frames: Vec<Frame>,
    names: HashMap<Symbol, Local>,
    declarations: Vec<(Symbol, Option<Local>)>,
    with: Option<Local>,
    work: Vec<Task<'a>>,
}

enum Task<'a> {
    Expr(NodeId),
    Emit(Op, Span),
    Label(u32),
    Lazy(Body<'a>, Span),
    End(Span),
    LeaveScope(usize),
    WithBody(NodeId),
    RestoreWith(Option<Local>),
}

/// Some lazy values (dotted sets and inherit projections) are implicit
/// in the syntax and therefore have no expression node of their own.
enum Body<'a> {
    Expr(NodeId),
    Set(Group<'a>),
    Inherit(Symbol, Option<Local>),
    Project(Local, Symbol),
}

impl<'a> Compiler<'a> {
    fn step(&mut self, task: Task<'a>) {
        match task {
            Task::Expr(id) => self.expr(id),
            Task::Emit(op, span) => self.emit(op, span),
            Task::Label(label) => {
                let pc = self.chunk().code.len() as u32;
                self.frames.last_mut().unwrap().labels[label as usize] = pc;
            }
            Task::End(span) => self.end(span),
            Task::LeaveScope(mark) => self.leave_scope(mark),
            Task::WithBody(body) => {
                let chain = self.reserve();
                self.emit(Op::Init(chain.slot), self.ast[body].span);
                let outer = self.with.replace(chain);
                self.work.push(Task::Expr(body));
                self.work.push(Task::RestoreWith(outer));
            }
            Task::RestoreWith(outer) => self.with = outer,
            Task::Lazy(body, span) => {
                self.emit(Op::Thunk(self.program.chunks.len() as u32), span);
                self.enter(ChunkKind::Thunk);
                match body {
                    Body::Expr(id) => self.work.push(Task::Expr(id)),
                    Body::Set(group) => self.group(group, None, span),
                    Body::Inherit(name, outer) => self.reference(name, outer, span),
                    Body::Project(source, name) => {
                        self.load(source, span);
                        self.emit(Op::Text(name), span);
                        self.emit(Op::Select, span);
                    }
                }
                self.work.push(Task::End(span));
            }
        }
    }

    fn symbol(&mut self, text: &str) -> Symbol {
        if let Some(&symbol) = self.symbols.get(text) {
            return symbol;
        }
        let symbol = Symbol(self.program.strings.len() as u32);
        let text: Arc<str> = text.into();
        self.symbols.insert(text.clone(), symbol);
        self.program.strings.push(text);
        symbol
    }

    fn enter(&mut self, kind: ChunkKind) {
        self.frames.push(Frame {
            chunk: self.program.chunks.len(),
            scope: self.declarations.len(),
            captures: HashMap::new(),
            labels: Vec::new(),
        });
        self.program.chunks.push(Chunk {
            kind,
            locals: 0,
            captures: Vec::new(),
            code: Vec::new(),
            spans: Vec::new(),
        });
    }

    fn end(&mut self, span: Span) {
        self.emit(Op::Return, span);
        let frame = self.frames.pop().unwrap();
        self.leave_scope(frame.scope);
        for op in &mut self.program.chunks[frame.chunk].code {
            match op {
                Op::Jump(target)
                | Op::JumpIfFalse(target)
                | Op::TrySelect(target)
                | Op::AndJump(target)
                | Op::OrJump(target)
                | Op::ImplyJump(target) => {
                    *target = frame.labels[*target as usize];
                }
                _ => {}
            }
        }
    }

    fn chunk(&mut self) -> &mut Chunk {
        &mut self.program.chunks[self.frames.last().unwrap().chunk]
    }

    fn emit(&mut self, op: Op, span: Span) {
        let chunk = self.chunk();
        chunk.code.push(op);
        chunk.spans.push(span);
    }

    fn later(&mut self, op: Op, span: Span) {
        self.work.push(Task::Emit(op, span));
    }

    fn lazy(&mut self, id: NodeId) {
        self.work
            .push(Task::Lazy(Body::Expr(id), self.ast[id].span));
    }

    fn label(&mut self) -> u32 {
        let labels = &mut self.frames.last_mut().unwrap().labels;
        let id = labels.len() as u32;
        labels.push(u32::MAX);
        id
    }

    fn reserve(&mut self) -> Local {
        let slot = self.chunk().locals;
        self.chunk().locals += 1;
        Local {
            depth: self.frames.len() - 1,
            slot,
        }
    }

    fn bind(&mut self, name: Symbol, local: Local) {
        self.declarations
            .push((name, self.names.insert(name, local)));
    }

    fn leave_scope(&mut self, mark: usize) {
        while self.declarations.len() > mark {
            let (name, previous) = self.declarations.pop().unwrap();
            if let Some(previous) = previous {
                self.names.insert(name, previous);
            } else {
                self.names.remove(&name);
            }
        }
    }

    fn reference(&mut self, name: Symbol, local: Option<Local>, span: Span) {
        if let Some(local) = local {
            self.load(local, span);
        } else if let Some(chain) = self.with {
            self.load(chain, span);
            self.emit(Op::ResolveWith(name), span);
        } else {
            self.emit(Op::Global(name), span);
        }
    }

    // Thread the cell through every intervening closure, including ones
    // that only need the reference to construct a nested closure.
    fn load(&mut self, local: Local, span: Span) {
        let mut source = Capture::Local(local.slot);
        for frame in &mut self.frames[local.depth + 1..] {
            let captures = &mut self.program.chunks[frame.chunk].captures;
            let index = frame.captures.entry(source).or_insert_with(|| {
                captures.push(source);
                (captures.len() - 1) as u32
            });
            source = Capture::Upvalue(*index);
        }
        self.emit(
            match source {
                Capture::Local(slot) => Op::Local(slot),
                Capture::Upvalue(index) => Op::Upvalue(index),
            },
            span,
        );
    }

    fn lambda(&mut self, param: Param, body: NodeId, span: Span) {
        self.emit(Op::Closure(self.program.chunks.len() as u32), span);
        let ast = self.ast;
        match param {
            Param::Name(name) => {
                let name = self.symbol(&ast[name]);
                self.enter(ChunkKind::Lambda(name));
                let arg = self.reserve();
                self.bind(name, arg);
            }
            Param::Pattern {
                alias,
                formals,
                ellipsis,
            } => {
                let alias = alias.map(|s| self.symbol(&ast[s]));
                let params = ast[formals]
                    .iter()
                    .map(|f| Formal {
                        name: self.symbol(&ast[f.name]),
                        optional: f.default.is_some(),
                    })
                    .collect();
                self.enter(ChunkKind::Pattern {
                    alias,
                    formals: params,
                    ellipsis,
                });
                let arg = self.reserve();
                if let Some(alias) = alias {
                    self.bind(alias, arg);
                }
                // All names are visible by the time the queued defaults run.
                for formal in &ast[formals] {
                    let name = self.symbol(&ast[formal.name]);
                    let local = self.reserve();
                    self.bind(name, local);
                    if let Some(default) = formal.default {
                        self.lazy(default);
                        self.later(Op::InitDefault(local.slot), formal.name);
                    }
                }
            }
        }
        self.work.push(Task::Expr(body));
        self.work.push(Task::End(span));
    }
}
