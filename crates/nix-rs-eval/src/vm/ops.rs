use super::Kind::{self, *};
use super::{context::clean_path, heap::ArenaId, CoerceMode, Result, Task, Value, WorkerVm};
use crate::ast::{BinaryOp, UnaryOp};
use std::cmp::Ordering;
use std::path::PathBuf;
use BinaryOp::*;

pub(super) struct OrderCompare {
    op: BinaryOp,
    pending: Vec<OrderStep>,
}

enum OrderStep {
    Pair(Value, Value),
    LenCmp(Ordering),
}

// Each equality test owns its traversal. Forcing a child may start another
// test, and shared subtrees may reappear after leaving the current path.
#[derive(Default)]
pub(super) struct Comparison {
    negate: bool,
    active: rustc_hash::FxHashSet<(bool, ArenaId, ArenaId)>,
    pending: Vec<Pair>,
}

enum Pair {
    Visit(Value, Value),
    Leave(bool, ArenaId, ArenaId),
}

impl Comparison {
    fn enter(&mut self, set: bool, i: ArenaId, j: ArenaId) -> Result<()> {
        if !self.active.insert((set, i, j)) {
            return Err("infinite recursion comparing values".into());
        }
        self.pending.push(Pair::Leave(set, i, j));
        Ok(())
    }
}

impl WorkerVm<'_, '_> {
    pub(super) fn unary(&mut self, op: UnaryOp) -> Result<()> {
        let value = self.pop();
        self.stack.push(match (op, value.kind(&self.shared.heap)) {
            (UnaryOp::Not, _) => Value::Bool(!value.boolean()?),
            (UnaryOp::Negate, Int(i)) => self.int(i.checked_neg().ok_or("integer overflow")?),
            (UnaryOp::Negate, Float(f)) => Value::Float(-f),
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
        let l = left.kind(&self.shared.heap);
        let r = right.kind(&self.shared.heap);
        match (op, l, r) {
            (Concat, List(a), List(b)) => {
                let mut items = self.list_items(a).to_vec();
                items.extend_from_slice(self.list_items(b));
                self.push_list(items);
            }
            (Update, Set(a), Set(b)) => {
                let (a, b) = (self.set_attrs(a), self.set_attrs(b));
                if a.len() == 0 {
                    self.stack.push(right);
                } else if b.len() == 0 {
                    self.stack.push(left);
                } else {
                    self.push_frozen(a.merge(b));
                }
            }
            (Add, String(_), _) => {
                self.stack.extend([left, right]);
                self.work.push(Task::Join(2, ""));
                self.work.push(Task::Coerce(CoerceMode::INTERPOLATE));
            }
            (Add, Set(_), _) => {
                self.work.push(Task::Join(2, ""));
                self.work
                    .push(Task::Stringify(right, CoerceMode::INTERPOLATE));
                self.work
                    .push(Task::Stringify(left, CoerceMode::INTERPOLATE));
            }
            (Add, Path(a), Path(b)) => {
                let joined = format!(
                    "{}/{}",
                    self.path_entry(a).to_string_lossy(),
                    self.path_entry(b).to_string_lossy()
                );
                self.push_path(clean_path(&PathBuf::from(joined)));
            }
            (Add, Path(a), String(b)) => {
                if !self.string_entry(b).context.is_empty() {
                    return Err(
                        "a string that refers to a store path cannot be appended to a path".into(),
                    );
                }
                let joined = format!(
                    "{}{}",
                    self.path_entry(a).to_string_lossy(),
                    self.string_entry(b).text
                );
                self.push_path(clean_path(&PathBuf::from(joined)));
            }
            (Less | LessEqual | Greater | GreaterEqual, List(a), List(b)) => {
                let la = self.list_items(a);
                let lb = self.list_items(b);
                let mut pending = Vec::with_capacity(la.len().min(lb.len()) + 1);
                pending.push(OrderStep::LenCmp(la.len().cmp(&lb.len())));
                for (&x, &y) in la.iter().zip(lb.iter()).rev() {
                    pending.push(OrderStep::Pair(x, y));
                }
                self.order_comparisons.push(OrderCompare { op, pending });
                self.advance_order_compare()?;
            }
            (Less | LessEqual | Greater | GreaterEqual, _, _) => {
                let order = match (l, r) {
                    (String(a), String(b)) => {
                        self.string_entry(a).text.cmp(&self.string_entry(b).text)
                    }
                    (Path(a), Path(b)) => self.path_entry(a).cmp(self.path_entry(b)),
                    (Int(a), Int(b)) => a.cmp(&b),
                    _ => l
                        .float()?
                        .partial_cmp(&r.float()?)
                        .ok_or("unordered numbers")?,
                };
                self.stack.push(Value::Bool(apply_ordering(op, order)));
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
                self.stack.push(self.int(value.ok_or("integer overflow")?));
            }
            _ => {
                let (a, b) = (l.float()?, r.float()?);
                self.stack.push(Value::Float(match op {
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
        let test = self
            .comparisons
            .last_mut()
            .ok_or("missing comparison frame")?;
        let ka = a.kind(&self.shared.heap);
        let kb = b.kind(&self.shared.heap);
        let equal = match (ka, kb) {
            // Nested values are forced before taking the identity shortcut.
            // At the root Nix always inspects the fields, even for s == s.
            _ if !test.active.is_empty() && ka == kb => true,
            (String(i), String(j)) => {
                self.shared.heap.strings.get(i).text == self.shared.heap.strings.get(j).text
            }
            (Path(i), Path(j)) => self.shared.heap.paths.get(i) == self.shared.heap.paths.get(j),
            (Int(_), Float(_)) | (Float(_), Int(_)) => ka.float()? == kb.float()?,
            (List(i), List(j))
                if self.shared.heap.lists.get(i).len() == self.shared.heap.lists.get(j).len() =>
            {
                test.enter(false, i, j)?;
                let li = self.shared.heap.lists.get(i);
                let lj = self.shared.heap.lists.get(j);
                for (&x, &y) in li.iter().zip(lj.iter()).rev() {
                    test.pending.push(Pair::Visit(x, y));
                }
                true
            }
            (Set(i), Set(j)) => {
                if let Some(&ty) = self.shared.heap.attrs(i).get("type") {
                    self.stack.push(ty);
                    self.work.push(Task::CompareSetType(i, j, false));
                    return Ok(());
                }
                return self.compare_sets(i, j, false);
            }
            (Closure(_) | Builtin(_) | Partial(..), _) => false,
            _ => ka == kb,
        };
        self.finish_comparison(equal)
    }

    // Derivations compare by output path. Force the type fields in order,
    // leaving unrelated metadata (including recursive passthru fields) lazy.
    pub(super) fn compare_set_type(&mut self, a: ArenaId, b: ArenaId, right: bool) -> Result<()> {
        let ty = self.pop();
        let drv = matches!(ty.kind(&self.shared.heap), String(id) if &*self.string_entry(id).text == "derivation");
        if drv && !right {
            if let Some(&ty) = self.set_attrs(b).get("type") {
                self.stack.push(ty);
                self.work.push(Task::CompareSetType(a, b, true));
                return Ok(());
            }
        }
        self.compare_sets(a, b, drv && right)
    }

    fn compare_sets(&mut self, i: ArenaId, j: ArenaId, derivations: bool) -> Result<()> {
        let si = self.set_attrs(i);
        let sj = self.set_attrs(j);
        let test = self
            .comparisons
            .last_mut()
            .ok_or("missing comparison frame")?;
        if let (true, Some(&x), Some(&y)) = (derivations, si.get("outPath"), sj.get("outPath")) {
            test.enter(true, i, j)?;
            test.pending.push(Pair::Visit(x, y));
        } else {
            if !si
                .entries
                .iter()
                .map(|x| x.0)
                .eq(sj.entries.iter().map(|x| x.0))
            {
                return self.finish_comparison(false);
            }
            test.enter(true, i, j)?;
            for (&x, &y) in si.values().zip(sj.values()).rev() {
                test.pending.push(Pair::Visit(x, y));
            }
        }
        self.finish_comparison(true)
    }

    fn finish_comparison(&mut self, equal: bool) -> Result<()> {
        let test = self
            .comparisons
            .last_mut()
            .ok_or("missing comparison frame")?;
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
        self.stack.push(Value::Bool(equal != test.negate));
        self.comparisons.pop();
        Ok(())
    }

    pub(super) fn compare_order(&mut self) -> Result<()> {
        let n = self.stack.len();
        if !self.ready(n - 2, Task::CompareOrder)? || !self.ready(n - 1, Task::CompareOrder)? {
            return Ok(());
        }
        let right = self.pop();
        let left = self.pop();
        let l = left.kind(&self.shared.heap);
        let r = right.kind(&self.shared.heap);
        let ord = match (l, r) {
            (List(a), List(b)) => {
                let la = self.shared.heap.lists.get(a);
                let lb = self.shared.heap.lists.get(b);
                let cmp = self
                    .order_comparisons
                    .last_mut()
                    .ok_or("missing comparison frame")?;
                cmp.pending.push(OrderStep::LenCmp(la.len().cmp(&lb.len())));
                for (&x, &y) in la.iter().zip(lb.iter()).rev() {
                    cmp.pending.push(OrderStep::Pair(x, y));
                }
                return self.advance_order_compare();
            }
            (String(a), String(b)) => self.string_entry(a).text.cmp(&self.string_entry(b).text),
            (Path(a), Path(b)) => self.path_entry(a).cmp(self.path_entry(b)),
            (Int(a), Int(b)) => a.cmp(&b),
            _ => l
                .float()?
                .partial_cmp(&r.float()?)
                .ok_or("unordered numbers")?,
        };
        if ord != Ordering::Equal {
            let cmp = self
                .order_comparisons
                .pop()
                .ok_or("missing comparison frame")?;
            self.stack.push(Value::Bool(apply_ordering(cmp.op, ord)));
            return Ok(());
        }
        self.advance_order_compare()
    }

    fn advance_order_compare(&mut self) -> Result<()> {
        loop {
            let next = self
                .order_comparisons
                .last_mut()
                .ok_or("missing comparison frame")?
                .pending
                .pop();
            match next {
                None => {
                    let cmp = self
                        .order_comparisons
                        .pop()
                        .ok_or("missing comparison frame")?;
                    self.stack
                        .push(Value::Bool(apply_ordering(cmp.op, Ordering::Equal)));
                    return Ok(());
                }
                Some(OrderStep::LenCmp(Ordering::Equal)) => continue,
                Some(OrderStep::LenCmp(ord)) => {
                    let cmp = self
                        .order_comparisons
                        .pop()
                        .ok_or("missing comparison frame")?;
                    self.stack.push(Value::Bool(apply_ordering(cmp.op, ord)));
                    return Ok(());
                }
                Some(OrderStep::Pair(a, b)) => {
                    self.stack.extend([a, b]);
                    self.work.push(Task::CompareOrder);
                    return Ok(());
                }
            }
        }
    }
}

#[inline]
fn apply_ordering(op: BinaryOp, order: Ordering) -> bool {
    match op {
        Less => order.is_lt(),
        LessEqual => order.is_le(),
        Greater => order.is_gt(),
        GreaterEqual => order.is_ge(),
        _ => unreachable!(),
    }
}

impl Kind {
    fn float(self) -> Result<f64> {
        match self {
            Int(i) => Ok(i as f64),
            Float(f) => Ok(f),
            _ => Err("expected a number".into()),
        }
    }
}
