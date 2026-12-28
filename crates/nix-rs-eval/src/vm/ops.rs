use super::{context::clean_path, CoerceMode, Result, Task, Value, Vm};
use crate::ast::{BinaryOp, UnaryOp};
use std::path::PathBuf;
use BinaryOp::*;
use Value::*;

// Each equality test owns its traversal. Forcing a child may start another
// test, and shared subtrees may reappear after leaving the current path.
#[derive(Default)]
pub(super) struct Comparison {
    negate: bool,
    active: std::collections::HashSet<(bool, usize, usize)>,
    pending: Vec<Pair>,
}

enum Pair {
    Visit(Value, Value),
    Leave(bool, usize, usize),
}

impl Comparison {
    fn enter(&mut self, set: bool, i: usize, j: usize) -> Result<()> {
        if !self.active.insert((set, i, j)) {
            return Err("infinite recursion comparing values".into());
        }
        self.pending.push(Pair::Leave(set, i, j));
        Ok(())
    }
}

impl Vm<'_> {
    pub(super) fn unary(&mut self, op: UnaryOp) -> Result<()> {
        let value = self.pop();
        self.stack.push(match (op, value) {
            (UnaryOp::Not, v) => Bool(!v.boolean()?),
            (UnaryOp::Negate, Int(i)) => Int(i.checked_neg().ok_or("integer overflow")?),
            (UnaryOp::Negate, Float(f)) => Float(-f),
            _ => return Err("expected a number".into()),
        });
        Ok(())
    }

    pub(super) fn binary(&mut self, op: BinaryOp) -> Result<()> {
        if matches!(op, Equal | NotEqual) {
            self.comparisons.push(Comparison {
                negate: op == NotEqual,
                ..Default::default()
            });
            self.work.push(Task::Compare);
            return Ok(());
        }
        let right = self.pop();
        let left = self.pop();
        match (op, left, right) {
            (Concat, List(a), List(b)) => {
                let mut items = self.lists[a].clone();
                items.extend_from_slice(&self.lists[b]);
                self.push_list(items);
            }
            (Update, Set(a), Set(b)) => {
                let mut attrs = self.sets[a].clone();
                attrs.extend(self.sets[b].clone());
                self.push_set(attrs);
            }
            (Add, String(_), _) => {
                self.stack.extend([left, right]);
                self.work.push(Task::Join(2, ""));
                self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
            }
            (Add, Path(a), Path(b)) => {
                let joined = format!(
                    "{}/{}",
                    self.paths[a].to_string_lossy(),
                    self.paths[b].to_string_lossy()
                );
                self.push_path(clean_path(&PathBuf::from(joined)));
            }
            (Add, Path(a), String(b)) => {
                if !self.strings[b].context.is_empty() {
                    return Err("a string that refers to a store path cannot be appended to a path".into());
                }
                let joined = format!("{}{}", self.paths[a].to_string_lossy(), self.strings[b].text);
                self.push_path(clean_path(&PathBuf::from(joined)));
            }
            (Less | LessEqual | Greater | GreaterEqual, _, _) => {
                let order = match (left, right) {
                    (String(a), String(b)) => self.strings[a].text.cmp(&self.strings[b].text),
                    (Path(a), Path(b)) => self.paths[a].cmp(&self.paths[b]),
                    (Int(a), Int(b)) => a.cmp(&b),
                    _ => left
                        .float()?
                        .partial_cmp(&right.float()?)
                        .ok_or("unordered numbers")?,
                };
                self.stack.push(Bool(match op {
                    Less => order.is_lt(),
                    LessEqual => order.is_le(),
                    Greater => order.is_gt(),
                    GreaterEqual => order.is_ge(),
                    _ => unreachable!(),
                }));
            }
            (Divide, _, Int(0) | Float(0.0)) => return Err("division by zero".into()),
            (_, Int(a), Int(b)) => {
                let value = match op {
                    Add => a.checked_add(b),
                    Subtract => a.checked_sub(b),
                    Multiply => a.checked_mul(b),
                    Divide => a.checked_div(b),
                    _ => return Err("invalid operands".into()),
                };
                self.stack.push(Int(value.ok_or("integer overflow")?));
            }
            _ => {
                let (a, b) = (left.float()?, right.float()?);
                self.stack.push(Float(match op {
                    Add => a + b,
                    Subtract => a - b,
                    Multiply => a * b,
                    Divide => a / b,
                    _ => return Err("invalid operands".into()),
                }));
            }
        }
        Ok(())
    }

    pub(super) fn compare(&mut self) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 2, Task::Compare)? || !self.ready(n - 1, Task::Compare)? {
            return Ok(());
        }
        let b = self.pop();
        let a = self.pop();
        let test = self.comparisons.last_mut().unwrap();
        let equal = match (a, b) {
            // Nested values are forced before taking the identity shortcut.
            // At the root Nix always inspects the fields, even for s == s.
            _ if !test.active.is_empty() && a == b => true,
            (String(i), String(j)) => self.strings[i].text == self.strings[j].text,
            (Path(i), Path(j)) => self.paths[i] == self.paths[j],
            (Int(_), Float(_)) | (Float(_), Int(_)) => a.float()? == b.float()?,
            (List(i), List(j)) if self.lists[i].len() == self.lists[j].len() => {
                test.enter(false, i, j)?;
                for (&x, &y) in self.lists[i].iter().zip(&self.lists[j]).rev() {
                    test.pending.push(Pair::Visit(x, y));
                }
                true
            }
            (Set(i), Set(j)) if self.sets[i].keys().eq(self.sets[j].keys()) => {
                test.enter(true, i, j)?;
                for (&x, &y) in self.sets[i].values().zip(self.sets[j].values()).rev() {
                    test.pending.push(Pair::Visit(x, y));
                }
                true
            }
            (Closure(_) | Builtin(_) | Partial(..), _) => false,
            _ => a == b,
        };
        if equal {
            while let Some(step) = test.pending.pop() {
                match step {
                    Pair::Leave(set, i, j) => {
                        test.active.remove(&(set, i, j));
                    }
                    Pair::Visit(x, y) => {
                        self.stack.extend([x, y]);
                        self.work.push(Task::Compare);
                        return Ok(());
                    }
                }
            }
        }
        self.stack.push(Bool(equal != test.negate));
        self.comparisons.pop();
        Ok(())
    }
}

impl Value {
    fn float(self) -> Result<f64> {
        match self {
            Int(i) => Ok(i as f64),
            Float(f) => Ok(f),
            _ => Err("expected a number".into()),
        }
    }
}
