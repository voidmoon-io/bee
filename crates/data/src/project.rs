//! Fuel- and recursion-bounded `jaq` (`jq`-compatible) filter evaluation over `serde_json::Value`.
//!
//! Enforces strict zero-ambient-authority confinement (excluding `env`, `now`, `halt`, `debug`,
//! `stderr`, `localtime`, `strflocaltime`) and guards both intermediate allocations (`*`, `+`,
//! `fromjson`, `tojson`, array/object builders) and cumulative emitted output against [`DataLimits`].

use std::cell::Cell;
use std::fmt;
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::rc::Rc;

use jaq_core::box_iter::{box_once, BoxIter};
use jaq_core::data::{DataT, HasLut};
use jaq_core::load::{Arena, File, Loader};
use jaq_core::native::{bome, run, unary, v, Fun};
use jaq_core::path::Opt;
use jaq_core::val::{Range, ValT as CoreValT};
use jaq_core::{Bind, Compiler, Ctx, Error as JaqError, Exn, Lut, RunPtr, ValR, ValX, Vars};
use jaq_json::{Num, Val};
use jaq_std::ValT as StdValT;
use serde_json::{Map, Value};

use crate::limits::{check_value_bounds, DataError, DataLimits};

/// Native `jaq-std` functions excluded to preserve zero-ambient-authority determinism and prevent
/// host environment exfiltration (`env`), host process termination (`halt`), host log/stderr
/// side-effects (`debug_empty`/`stderr_empty`), and host clock/timezone leaks (`now`, `localtime`,
/// `strflocaltime`).
const BLOCKED_STD_FUNS: &[&str] = &[
    "env",
    "now",
    "halt",
    "debug",
    "stderr",
    "debug_empty",
    "stderr_empty",
    "localtime",
    "strflocaltime",
];

/// `jaq-std` `defs.jq` wrapper definitions whose underlying native functions are excluded above.
const BLOCKED_STD_DEFS: &[&str] = &["stderr", "debug", "halt", "halt_error"];

/// Marker payload used to unwind synchronously out of deep/infinite or oversized `jaq` evaluation
/// when step, live-context, depth, node, or byte budgets are exhausted.
struct BudgetAbort {
    limit: &'static str,
    detail: String,
}

fn budget_abort(limit: &'static str, detail: impl Into<String>) -> ! {
    resume_unwind(Box::new(BudgetAbort {
        limit,
        detail: detail.into(),
    }))
}

#[derive(Clone, Copy)]
struct EvalBudget {
    max_depth: usize,
    max_nodes: usize,
    max_bytes: usize,
}

thread_local! {
    static EVAL_BUDGET: Cell<Option<EvalBudget>> = const { Cell::new(None) };
}

struct EvalBudgetGuard {
    prev: Option<EvalBudget>,
}

impl EvalBudgetGuard {
    fn enter(limits: &DataLimits) -> Self {
        let budget = EvalBudget {
            max_depth: limits.max_depth,
            max_nodes: limits.max_nodes,
            max_bytes: limits.max_output_bytes.max(limits.max_input_bytes),
        };
        let prev = EVAL_BUDGET.with(|slot| slot.replace(Some(budget)));
        Self { prev }
    }
}

impl Drop for EvalBudgetGuard {
    fn drop(&mut self) {
        EVAL_BUDGET.with(|slot| slot.set(self.prev));
    }
}

fn current_budget() -> EvalBudget {
    EVAL_BUDGET.with(|slot| slot.get()).unwrap_or(EvalBudget {
        max_depth: 64,
        max_nodes: 200_000,
        max_bytes: 4 * 1024 * 1024,
    })
}

/// Newtype over [`jaq_json::Val`] enforcing allocation and recursion ceilings inside `jaq`
/// operators (`*`, `+`, `/`, `[...]`, `{...}`, `"\(...)"`, `map_*`, `==`, `Ord`, `Display`)
/// before unbounded allocations or DAG traversals can occur.
#[derive(Clone, Debug, Default)]
struct BoundedVal(Val);

const MAX_DISPLAY_BYTES: usize = 2048;

fn write_val_bounded(
    val: &Val,
    f: &mut fmt::Formatter<'_>,
    depth: usize,
    remaining: &mut usize,
) -> fmt::Result {
    fn write_chunk(s: &str, f: &mut fmt::Formatter<'_>, remaining: &mut usize) -> fmt::Result {
        if *remaining == 0 {
            return Ok(());
        }
        if s.len() <= *remaining {
            *remaining -= s.len();
            f.write_str(s)
        } else {
            let mut end = *remaining;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            *remaining = 0;
            f.write_str(&s[..end])?;
            f.write_str("...")
        }
    }

    if *remaining == 0 {
        return Ok(());
    }
    if depth > 16 {
        return write_chunk("...", f, remaining);
    }
    match val {
        Val::Null => write_chunk("null", f, remaining),
        Val::Bool(b) => write_chunk(if *b { "true" } else { "false" }, f, remaining),
        Val::Num(n) => write_chunk(&n.to_string(), f, remaining),
        Val::TStr(b) | Val::BStr(b) => {
            let s = String::from_utf8_lossy(b);
            write_chunk(&s, f, remaining)
        }
        Val::Arr(items) => {
            write_chunk("[", f, remaining)?;
            for (i, item) in items.iter().enumerate() {
                if *remaining == 0 {
                    break;
                }
                if i > 0 {
                    write_chunk(",", f, remaining)?;
                }
                write_val_bounded(item, f, depth + 1, remaining)?;
            }
            if *remaining > 0 {
                write_chunk("]", f, remaining)?;
            }
            Ok(())
        }
        Val::Obj(entries) => {
            write_chunk("{", f, remaining)?;
            for (i, (k, v)) in entries.iter().enumerate() {
                if *remaining == 0 {
                    break;
                }
                if i > 0 {
                    write_chunk(",", f, remaining)?;
                }
                write_val_bounded(k, f, depth + 1, remaining)?;
                write_chunk(":", f, remaining)?;
                write_val_bounded(v, f, depth + 1, remaining)?;
            }
            if *remaining > 0 {
                write_chunk("}", f, remaining)?;
            }
            Ok(())
        }
    }
}

impl fmt::Display for BoundedVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut remaining = MAX_DISPLAY_BYTES;
        write_val_bounded(&self.0, f, 0, &mut remaining)
    }
}

fn val_type_rank(v: &Val) -> u8 {
    match v {
        Val::Null => 0,
        Val::Bool(_) => 1,
        Val::Num(_) => 2,
        Val::BStr(_) | Val::TStr(_) => 3,
        Val::Arr(_) => 4,
        Val::Obj(_) => 5,
    }
}

fn bounded_val_eq(
    lhs: &Val,
    rhs: &Val,
    depth: usize,
    budget: EvalBudget,
    steps: &mut usize,
) -> bool {
    if depth > budget.max_depth {
        budget_abort(
            "max_depth",
            format!("jq comparison nesting depth exceeds {}", budget.max_depth),
        );
    }
    *steps = steps.saturating_add(1);
    if *steps > budget.max_nodes {
        budget_abort(
            "max_nodes",
            format!("jq comparison exceeded {} steps", budget.max_nodes),
        );
    }
    match (lhs, rhs) {
        (Val::Null, Val::Null) => true,
        (Val::Bool(x), Val::Bool(y)) => x == y,
        (Val::Num(x), Val::Num(y)) => x == y,
        (Val::BStr(x) | Val::TStr(x), Val::BStr(y) | Val::TStr(y)) => x == y,
        (Val::Arr(x), Val::Arr(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(a, b)| bounded_val_eq(a, b, depth + 1, budget, steps))
        }
        (Val::Obj(x), Val::Obj(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, vx)| {
                    y.get(k)
                        .is_some_and(|vy| bounded_val_eq(vx, vy, depth + 1, budget, steps))
                })
        }
        _ => false,
    }
}

fn bounded_val_cmp(
    lhs: &Val,
    rhs: &Val,
    depth: usize,
    budget: EvalBudget,
    steps: &mut usize,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if depth > budget.max_depth {
        budget_abort(
            "max_depth",
            format!("jq comparison nesting depth exceeds {}", budget.max_depth),
        );
    }
    *steps = steps.saturating_add(1);
    if *steps > budget.max_nodes {
        budget_abort(
            "max_nodes",
            format!("jq comparison exceeded {} steps", budget.max_nodes),
        );
    }
    match (lhs, rhs) {
        (Val::Null, Val::Null) => Ordering::Equal,
        (Val::Bool(x), Val::Bool(y)) => x.cmp(y),
        (Val::Num(x), Val::Num(y)) => x.cmp(y),
        (Val::BStr(x) | Val::TStr(x), Val::BStr(y) | Val::TStr(y)) => x.cmp(y),
        (Val::Arr(x), Val::Arr(y)) => {
            for (a, b) in x.iter().zip(y.iter()) {
                let ord = bounded_val_cmp(a, b, depth + 1, budget, steps);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            x.len().cmp(&y.len())
        }
        (Val::Obj(x), Val::Obj(y)) => match (x.len(), y.len()) {
            (0, 0) => Ordering::Equal,
            (0, _) => Ordering::Less,
            (_, 0) => Ordering::Greater,
            _ => {
                let mut l: Vec<_> = x.iter().collect();
                let mut r: Vec<_> = y.iter().collect();
                l.sort_by(|(ka, _), (kb, _)| bounded_val_cmp(ka, kb, depth + 1, budget, steps));
                r.sort_by(|(ka, _), (kb, _)| bounded_val_cmp(ka, kb, depth + 1, budget, steps));
                for ((ka, _), (kb, _)) in l.iter().zip(r.iter()) {
                    let ord = bounded_val_cmp(ka, kb, depth + 1, budget, steps);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                if l.len() != r.len() {
                    return l.len().cmp(&r.len());
                }
                for ((_, va), (_, vb)) in l.iter().zip(r.iter()) {
                    let ord = bounded_val_cmp(va, vb, depth + 1, budget, steps);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            }
        },
        _ => val_type_rank(lhs).cmp(&val_type_rank(rhs)),
    }
}

impl PartialEq for BoundedVal {
    fn eq(&self, other: &Self) -> bool {
        let budget = current_budget();
        let mut steps = 0usize;
        bounded_val_eq(&self.0, &other.0, 0, budget, &mut steps)
    }
}

impl Eq for BoundedVal {}

impl PartialOrd for BoundedVal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BoundedVal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let budget = current_budget();
        let mut steps = 0usize;
        bounded_val_cmp(&self.0, &other.0, 0, budget, &mut steps)
    }
}

fn map_jaq_err(err: JaqError<Val>) -> JaqError<BoundedVal> {
    JaqError::str(err.to_string())
}

fn check_val_tree_bounds(val: &Val, budget: EvalBudget) {
    let mut stack: Vec<(&Val, usize)> = vec![(val, 0)];
    let mut nodes: usize = 0;
    let mut bytes: usize = 0;

    while let Some((cur, depth)) = stack.pop() {
        if depth > budget.max_depth {
            budget_abort(
                "max_depth",
                format!("jq value nesting depth exceeds {}", budget.max_depth),
            );
        }
        nodes = nodes.saturating_add(1);
        if nodes > budget.max_nodes {
            budget_abort(
                "max_nodes",
                format!("jq value exceeds {} nodes", budget.max_nodes),
            );
        }
        match cur {
            Val::TStr(b) | Val::BStr(b) => {
                bytes = bytes.saturating_add(b.len());
                if bytes > budget.max_bytes {
                    budget_abort(
                        "max_output_bytes",
                        format!("jq value exceeds {} bytes", budget.max_bytes),
                    );
                }
            }
            Val::Arr(items) => {
                for item in items.iter() {
                    stack.push((item, depth + 1));
                }
            }
            Val::Obj(entries) => {
                for (k, v) in entries.iter() {
                    stack.push((k, depth + 1));
                    stack.push((v, depth + 1));
                }
            }
            Val::Null | Val::Bool(_) | Val::Num(_) => {}
        }
    }
}

/// Abort unless `item` can become a member of a new array or object without the result nesting
/// deeper than `budget.max_depth`.
///
/// Called wherever a value is placed inside a container, so no value deeper than the limit ever
/// exists during evaluation: `jaq_json::Val` is cloned, compared, hashed, merged, and dropped by
/// native recursion, and nesting bounded only by the step budget would overflow the stack.
fn check_member_depth(item: &Val, budget: EvalBudget) {
    if !matches!(item, Val::Arr(_) | Val::Obj(_)) {
        return;
    }
    let mut stack: Vec<(&Val, usize)> = vec![(item, 1)];
    while let Some((cur, depth)) = stack.pop() {
        let mut members = 0usize;
        let mut visit = |child: &'_ Val| {
            members += 1;
            matches!(child, Val::Arr(_) | Val::Obj(_))
        };
        match cur {
            Val::Arr(items) => {
                for child in items.iter() {
                    if visit(child) {
                        stack.push((child, depth + 1));
                    }
                }
            }
            Val::Obj(entries) => {
                for (k, v) in entries.iter() {
                    if visit(k) {
                        stack.push((k, depth + 1));
                    }
                    if visit(v) {
                        stack.push((v, depth + 1));
                    }
                }
            }
            _ => {}
        }
        if depth > budget.max_depth || (members > 0 && depth >= budget.max_depth) {
            budget_abort(
                "max_depth",
                format!("jq value nesting depth exceeds {}", budget.max_depth),
            );
        }
    }
}

/// Widest integer, in bits, that jq arithmetic may produce. `jaq` promotes an overflowing integer
/// to arbitrary precision, so repeated squaring would otherwise double its size on every step.
const MAX_INT_BITS: u64 = 4096;

fn int_bits(val: &Val) -> Option<u64> {
    match val {
        Val::Num(Num::Int(i)) => Some(u64::from(usize::BITS - i.unsigned_abs().leading_zeros())),
        Val::Num(Num::BigInt(big)) => Some(big.bits()),
        _ => None,
    }
}

/// Abort when integer `lhs op rhs` could be wider than [`MAX_INT_BITS`]: operand widths add under
/// multiplication (`product`), and grow by at most one carry bit under addition or subtraction.
fn check_int_width(lhs: &Val, rhs: &Val, product: bool) {
    let (Some(l), Some(r)) = (int_bits(lhs), int_bits(rhs)) else {
        return;
    };
    let bits = if product {
        l.saturating_add(r)
    } else {
        l.max(r).saturating_add(1)
    };
    if bits > MAX_INT_BITS {
        budget_abort(
            "max_output_bytes",
            format!("jq integer arithmetic exceeds {MAX_INT_BITS} bits"),
        );
    }
}

impl From<bool> for BoundedVal {
    fn from(v: bool) -> Self {
        Self(Val::from(v))
    }
}

impl From<isize> for BoundedVal {
    fn from(v: isize) -> Self {
        Self(Val::from(v))
    }
}

impl From<usize> for BoundedVal {
    fn from(v: usize) -> Self {
        Self(Val::from(v))
    }
}

impl From<f64> for BoundedVal {
    fn from(v: f64) -> Self {
        Self(Val::from(v))
    }
}

impl From<String> for BoundedVal {
    fn from(v: String) -> Self {
        let budget = current_budget();
        if v.len() > budget.max_bytes {
            budget_abort(
                "max_output_bytes",
                format!(
                    "jq string of {} bytes exceeds {} byte limit",
                    v.len(),
                    budget.max_bytes
                ),
            );
        }
        Self(Val::from(v))
    }
}

impl From<Range<Self>> for BoundedVal {
    fn from(r: Range<Self>) -> Self {
        Self(Val::from(r.start.map(|v| v.0)..r.end.map(|v| v.0)))
    }
}

impl FromIterator<Self> for BoundedVal {
    fn from_iter<T: IntoIterator<Item = Self>>(iter: T) -> Self {
        let budget = current_budget();
        let mut items = Vec::new();
        for item in iter {
            if items.len() >= budget.max_nodes {
                budget_abort(
                    "max_nodes",
                    format!("jq array construction exceeds {} items", budget.max_nodes),
                );
            }
            check_member_depth(&item.0, budget);
            items.push(item.0);
        }
        Self(Val::Arr(Rc::new(items)))
    }
}

impl Add for BoundedVal {
    type Output = ValR<Self>;

    fn add(self, rhs: Self) -> Self::Output {
        let budget = current_budget();
        match (&self.0, &rhs.0) {
            (Val::TStr(l), Val::TStr(r)) | (Val::BStr(l), Val::BStr(r))
                if l.len().saturating_add(r.len()) > budget.max_bytes =>
            {
                budget_abort(
                    "max_output_bytes",
                    format!(
                        "jq string concatenation exceeds {} byte limit",
                        budget.max_bytes
                    ),
                );
            }
            (Val::Arr(l), Val::Arr(r)) if l.len().saturating_add(r.len()) > budget.max_nodes => {
                budget_abort(
                    "max_nodes",
                    format!("jq array concatenation exceeds {} items", budget.max_nodes),
                );
            }
            (Val::Obj(l), Val::Obj(r)) if l.len().saturating_add(r.len()) > budget.max_nodes => {
                budget_abort(
                    "max_nodes",
                    format!("jq object merge exceeds {} entries", budget.max_nodes),
                );
            }
            _ => check_int_width(&self.0, &rhs.0, false),
        }
        (self.0 + rhs.0).map(Self).map_err(map_jaq_err)
    }
}

impl Sub for BoundedVal {
    type Output = ValR<Self>;

    fn sub(self, rhs: Self) -> Self::Output {
        check_int_width(&self.0, &rhs.0, false);
        (self.0 - rhs.0).map(Self).map_err(map_jaq_err)
    }
}

enum RepeatPlan {
    Allow,
    EmptyStr,
    Null,
}

fn plan_string_repeat(byte_len: usize, num: &Num, budget: EvalBudget) -> RepeatPlan {
    match num {
        Num::Int(i) => {
            if *i <= 0 {
                return RepeatPlan::Null;
            }
            if byte_len == 0 {
                return RepeatPlan::EmptyStr;
            }
            let count = *i as usize;
            if byte_len
                .checked_mul(count)
                .is_none_or(|n| n > budget.max_bytes)
            {
                budget_abort(
                    "max_output_bytes",
                    format!(
                        "jq string repetition ({byte_len} * {count}) exceeds {} byte limit",
                        budget.max_bytes
                    ),
                );
            }
            RepeatPlan::Allow
        }
        Num::BigInt(bi) => {
            let s = bi.to_string();
            if s.starts_with('-') || s == "0" {
                return RepeatPlan::Null;
            }
            if byte_len == 0 {
                return RepeatPlan::EmptyStr;
            }
            let ok = s
                .parse::<usize>()
                .ok()
                .and_then(|count| byte_len.checked_mul(count))
                .is_some_and(|n| n <= budget.max_bytes);
            if !ok {
                budget_abort(
                    "max_output_bytes",
                    format!(
                        "jq string repetition ({byte_len} * {s}) exceeds {} byte limit",
                        budget.max_bytes
                    ),
                );
            }
            RepeatPlan::Allow
        }
        Num::Float(_) | Num::Dec(_) => RepeatPlan::Allow,
    }
}

impl Mul for BoundedVal {
    type Output = ValR<Self>;

    fn mul(self, rhs: Self) -> Self::Output {
        let budget = current_budget();
        match (&self.0, &rhs.0) {
            (Val::TStr(s), Val::Num(n)) | (Val::Num(n), Val::TStr(s)) => {
                match plan_string_repeat(s.len(), n, budget) {
                    RepeatPlan::Allow => {}
                    RepeatPlan::EmptyStr => return Ok(Self(Val::utf8_str(""))),
                    RepeatPlan::Null => return Ok(Self(Val::Null)),
                }
            }
            (Val::BStr(s), Val::Num(n)) | (Val::Num(n), Val::BStr(s)) => {
                match plan_string_repeat(s.len(), n, budget) {
                    RepeatPlan::Allow => {}
                    RepeatPlan::EmptyStr => return Ok(Self(Val::byte_str(Vec::<u8>::new()))),
                    RepeatPlan::Null => return Ok(Self(Val::Null)),
                }
            }
            (Val::Obj(_), Val::Obj(_)) => {
                check_val_tree_bounds(&self.0, budget);
                check_val_tree_bounds(&rhs.0, budget);
            }
            _ => check_int_width(&self.0, &rhs.0, true),
        }
        let out = (self.0 * rhs.0).map(Self).map_err(map_jaq_err)?;
        if matches!(out.0, Val::Obj(_)) {
            check_val_tree_bounds(&out.0, budget);
        }
        Ok(out)
    }
}

impl Div for BoundedVal {
    type Output = ValR<Self>;

    fn div(self, rhs: Self) -> Self::Output {
        let budget = current_budget();
        if let (Val::TStr(l), Val::TStr(r)) | (Val::BStr(l), Val::BStr(r)) = (&self.0, &rhs.0) {
            if r.is_empty() && l.len() > budget.max_nodes {
                budget_abort(
                    "max_nodes",
                    format!("jq string split exceeds {} items", budget.max_nodes),
                );
            }
        }
        let out = (self.0 / rhs.0).map(Self).map_err(map_jaq_err)?;
        if let Val::Arr(ref items) = out.0 {
            if items.len() > budget.max_nodes {
                budget_abort(
                    "max_nodes",
                    format!(
                        "jq string split produced more than {} items",
                        budget.max_nodes
                    ),
                );
            }
        }
        Ok(out)
    }
}

impl Rem for BoundedVal {
    type Output = ValR<Self>;

    fn rem(self, rhs: Self) -> Self::Output {
        (self.0 % rhs.0).map(Self).map_err(map_jaq_err)
    }
}

impl Neg for BoundedVal {
    type Output = ValR<Self>;

    fn neg(self) -> Self::Output {
        (-self.0).map(Self).map_err(map_jaq_err)
    }
}

fn resolve_abs_index(index: &Val, len: usize) -> Result<Option<usize>, JaqError<BoundedVal>> {
    let Some(i) = index.as_isize() else {
        return Err(JaqError::typ(BoundedVal(index.clone()), "integer"));
    };
    if i >= 0 {
        let idx = i as usize;
        Ok((idx < len).then_some(idx))
    } else {
        let back = i.unsigned_abs();
        Ok(len.checked_sub(back))
    }
}

fn resolve_slice_bounds(
    range: Range<&BoundedVal>,
    len: usize,
) -> Result<(usize, usize), JaqError<BoundedVal>> {
    let resolve_bound =
        |v: Option<&BoundedVal>, default: usize| -> Result<usize, JaqError<BoundedVal>> {
            match v {
                None => Ok(default),
                Some(BoundedVal(Val::Null)) => Ok(default),
                Some(other) => {
                    let Some(i) = other.0.as_isize() else {
                        return Err(JaqError::typ(other.clone(), "integer"));
                    };
                    if i >= 0 {
                        Ok((i as usize).min(len))
                    } else {
                        Ok(len.saturating_sub(i.unsigned_abs()))
                    }
                }
            }
        };
    let start = resolve_bound(range.start, 0)?;
    let end = resolve_bound(range.end, len)?;
    Ok((start, end.saturating_sub(start)))
}

/// Byte offset at which each character of `s` starts, where a maximal run of invalid UTF-8
/// counts as one character (the way `from_utf8_lossy` renders it). Offsets index `s` itself.
fn char_starts(s: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut base = 0usize;
    s.utf8_chunks().flat_map(move |chunk| {
        let valid_at = base;
        let invalid_at = valid_at + chunk.valid().len();
        base = invalid_at + chunk.invalid().len();
        let valid = chunk
            .valid()
            .char_indices()
            .map(move |(idx, _)| valid_at + idx);
        valid.chain((!chunk.invalid().is_empty()).then_some(invalid_at))
    })
}

fn char_slice_byte_bounds(s: &[u8], skip_chars: usize, take_chars: usize) -> (usize, usize) {
    let mut starts = char_starts(s);
    let start_b = starts.by_ref().nth(skip_chars).unwrap_or(s.len());
    let end_b = match take_chars.checked_sub(1) {
        None => start_b,
        Some(more) => starts.nth(more).unwrap_or(s.len()),
    };
    (start_b, end_b)
}

impl CoreValT for BoundedVal {
    fn from_num(n: &str) -> ValR<Self> {
        Val::from_num(n).map(Self).map_err(map_jaq_err)
    }

    fn from_map<I: IntoIterator<Item = (Self, Self)>>(iter: I) -> ValR<Self> {
        let budget = current_budget();
        let mut pairs = Vec::new();
        for (k, v) in iter {
            if pairs.len() >= budget.max_nodes {
                budget_abort(
                    "max_nodes",
                    format!(
                        "jq object construction exceeds {} entries",
                        budget.max_nodes
                    ),
                );
            }
            check_member_depth(&k.0, budget);
            check_member_depth(&v.0, budget);
            pairs.push((k.0, v.0));
        }
        Val::from_map(pairs).map(Self).map_err(map_jaq_err)
    }

    fn key_values(self) -> BoxIter<'static, ValR<(Self, Self), Self>> {
        Box::new(self.0.key_values().map(|res| match res {
            Ok((k, v)) => Ok((Self(k), Self(v))),
            Err(e) => Err(map_jaq_err(e)),
        }))
    }

    fn values(self) -> Box<dyn Iterator<Item = ValR<Self>>> {
        Box::new(
            self.0
                .values()
                .map(|res| res.map(Self).map_err(map_jaq_err)),
        )
    }

    fn index(self, index: &Self) -> ValR<Self> {
        self.0.index(&index.0).map(Self).map_err(map_jaq_err)
    }

    fn range(self, range: Range<&Self>) -> ValR<Self> {
        let inner_range = range.start.map(|v| &v.0)..range.end.map(|v| &v.0);
        self.0.range(inner_range).map(Self).map_err(map_jaq_err)
    }

    fn map_values<'a, I: Iterator<Item = ValX<'a, Self>>>(
        self,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        let budget = current_budget();
        match self.0 {
            Val::Arr(a) => {
                let mut out = Vec::new();
                for item in a.iter().cloned() {
                    for res in f(Self(item)) {
                        if out.len() >= budget.max_nodes {
                            budget_abort(
                                "max_nodes",
                                format!("jq array update exceeds {} items", budget.max_nodes),
                            );
                        }
                        let member = res?.0;
                        check_member_depth(&member, budget);
                        out.push(member);
                    }
                }
                Ok(Self(Val::Arr(Rc::new(out))))
            }
            Val::Obj(o) => {
                let mut pairs = Vec::with_capacity(o.len());
                for (k, v) in o.iter() {
                    if let Some(res) = f(Self(v.clone())).next() {
                        if pairs.len() >= budget.max_nodes {
                            budget_abort(
                                "max_nodes",
                                format!("jq object update exceeds {} entries", budget.max_nodes),
                            );
                        }
                        let member = res?.0;
                        check_member_depth(&member, budget);
                        pairs.push((k.clone(), member));
                    }
                }
                Val::from_map(pairs)
                    .map(Self)
                    .map_err(|e| Exn::from(map_jaq_err(e)))
            }
            v => opt.fail(Self(v), |v| {
                Exn::from(JaqError::typ(v, "iterable (array or object)"))
            }),
        }
    }

    fn map_index<'a, I: Iterator<Item = ValX<'a, Self>>>(
        mut self,
        index: &Self,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        if let (Val::BStr(_) | Val::TStr(_) | Val::Arr(_), Val::Obj(o)) = (&self.0, &index.0) {
            let start = o.get(&Val::utf8_str("start")).cloned().map(Self);
            let end = o.get(&Val::utf8_str("end")).cloned().map(Self);
            return self.map_range(start.as_ref()..end.as_ref(), opt, f);
        }
        let budget = current_budget();
        match self.0 {
            Val::Obj(ref mut o) => {
                let map = Rc::make_mut(o);
                if let Some(existing) = map.get_mut(&index.0) {
                    let prev = std::mem::take(existing);
                    match f(Self(prev)).next().transpose()? {
                        Some(y) => {
                            check_member_depth(&y.0, budget);
                            map.insert(index.0.clone(), y.0);
                        }
                        None => {
                            map.swap_remove(&index.0);
                        }
                    }
                } else if let Some(y) = f(Self(Val::Null)).next().transpose()? {
                    if map.len() >= budget.max_nodes {
                        budget_abort(
                            "max_nodes",
                            format!("jq object update exceeds {} entries", budget.max_nodes),
                        );
                    }
                    check_member_depth(&y.0, budget);
                    map.insert(index.0.clone(), y.0);
                }
                Ok(self)
            }
            Val::Arr(ref mut a) => {
                let idx = match resolve_abs_index(&index.0, a.len()) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        return opt.fail(self, |_| {
                            Exn::from(JaqError::str(format!("index {} out of bounds", index.0)))
                        });
                    }
                    Err(e) => return opt.fail(self, |_| Exn::from(e)),
                };
                let arr = Rc::make_mut(a);
                let prev = std::mem::take(&mut arr[idx]);
                if let Some(y) = f(Self(prev)).next().transpose()? {
                    check_member_depth(&y.0, budget);
                    arr[idx] = y.0;
                } else {
                    arr.remove(idx);
                }
                Ok(self)
            }
            _ => opt.fail(self, |v| {
                Exn::from(JaqError::typ(v, "iterable (array or object)"))
            }),
        }
    }

    fn map_range<'a, I: Iterator<Item = ValX<'a, Self>>>(
        mut self,
        range: Range<&Self>,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        let budget = current_budget();
        match self.0 {
            Val::Arr(ref mut a) => {
                let (skip, take) = match resolve_slice_bounds(range, a.len()) {
                    Ok(bounds) => bounds,
                    Err(e) => return opt.fail(self, |_| Exn::from(e)),
                };
                let slice_val = Self(Val::Arr(Rc::new(a[skip..skip + take].to_vec())));
                let repl = match f(slice_val).next().transpose()? {
                    Some(BoundedVal(Val::Arr(y))) => y,
                    Some(other) => return Err(Exn::from(JaqError::typ(other, "array"))),
                    None => Rc::new(Vec::new()),
                };
                let new_len = a.len().saturating_sub(take).saturating_add(repl.len());
                if new_len > budget.max_nodes {
                    budget_abort(
                        "max_nodes",
                        format!("jq array splice exceeds {} items", budget.max_nodes),
                    );
                }
                Rc::make_mut(a).splice(skip..skip + take, repl.iter().cloned());
                Ok(self)
            }
            Val::TStr(ref b) => {
                let char_len = char_starts(b).count();
                let (skip, take) = match resolve_slice_bounds(range, char_len) {
                    Ok(bounds) => bounds,
                    Err(e) => return opt.fail(self, |_| Exn::from(e)),
                };
                let (start_b, end_b) = char_slice_byte_bounds(b, skip, take);
                let slice_val = Self(Val::utf8_str(b[start_b..end_b].to_vec()));
                let repl = match f(slice_val).next().transpose()? {
                    Some(BoundedVal(Val::TStr(y))) => y.to_vec(),
                    Some(other) => return Err(Exn::from(JaqError::typ(other, "string"))),
                    None => Vec::new(),
                };
                let new_len = start_b
                    .saturating_add(repl.len())
                    .saturating_add(b.len().saturating_sub(end_b));
                if new_len > budget.max_bytes {
                    budget_abort(
                        "max_output_bytes",
                        format!("jq string splice exceeds {} byte limit", budget.max_bytes),
                    );
                }
                let mut out = Vec::with_capacity(new_len);
                out.extend_from_slice(&b[..start_b]);
                out.extend_from_slice(&repl);
                out.extend_from_slice(&b[end_b..]);
                Ok(Self(Val::utf8_str(out)))
            }
            Val::BStr(ref b) => {
                let (skip, take) = match resolve_slice_bounds(range, b.len()) {
                    Ok(bounds) => bounds,
                    Err(e) => return opt.fail(self, |_| Exn::from(e)),
                };
                let slice_val = Self(Val::byte_str(b[skip..skip + take].to_vec()));
                let repl = match f(slice_val).next().transpose()? {
                    Some(BoundedVal(Val::BStr(y))) => y.to_vec(),
                    Some(other) => return Err(Exn::from(JaqError::typ(other, "string"))),
                    None => Vec::new(),
                };
                let new_len = skip
                    .saturating_add(repl.len())
                    .saturating_add(b.len().saturating_sub(skip + take));
                if new_len > budget.max_bytes {
                    budget_abort(
                        "max_output_bytes",
                        format!("jq byte splice exceeds {} byte limit", budget.max_bytes),
                    );
                }
                let mut out = Vec::with_capacity(new_len);
                out.extend_from_slice(&b[..skip]);
                out.extend_from_slice(&repl);
                out.extend_from_slice(&b[skip + take..]);
                Ok(Self(Val::byte_str(out)))
            }
            _ => opt.fail(self, |v| Exn::from(JaqError::typ(v, "array"))),
        }
    }

    fn as_bool(&self) -> bool {
        self.0.as_bool()
    }

    fn into_string(self) -> Self {
        let budget = current_budget();
        match self.0 {
            Val::BStr(b) | Val::TStr(b) => Self(Val::TStr(b)),
            other => {
                let rendered = bounded_val_to_json_string(&other, budget);
                Self(Val::utf8_str(rendered))
            }
        }
    }
}

impl StdValT for BoundedVal {
    fn into_seq<S: FromIterator<Self>>(self) -> Result<S, Self> {
        match self.0 {
            Val::Arr(a) => Ok(a.iter().cloned().map(Self).collect()),
            other => Err(Self(other)),
        }
    }

    fn is_int(&self) -> bool {
        self.0.is_int()
    }

    fn as_isize(&self) -> Option<isize> {
        self.0.as_isize()
    }

    fn as_f64(&self) -> Option<f64> {
        self.0.as_f64()
    }

    fn is_utf8_str(&self) -> bool {
        self.0.is_utf8_str()
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        self.0.as_bytes()
    }

    fn as_sub_str(&self, sub: &[u8]) -> Self {
        Self(self.0.as_sub_str(sub))
    }

    fn from_utf8_bytes(b: impl AsRef<[u8]> + Send + 'static) -> Self {
        let budget = current_budget();
        let len = b.as_ref().len();
        if len > budget.max_bytes {
            budget_abort(
                "max_output_bytes",
                format!(
                    "jq string of {} bytes exceeds {} byte limit",
                    len, budget.max_bytes
                ),
            );
        }
        Self(Val::from_utf8_bytes(b))
    }
}

fn bounded_val_to_json_string(val: &Val, budget: EvalBudget) -> String {
    let limits = DataLimits {
        max_depth: budget.max_depth,
        max_nodes: budget.max_nodes,
        max_output_bytes: budget.max_bytes,
        ..DataLimits::default()
    };
    let mut out_budget = OutputBudget::new(&limits);
    match jaq_val_to_json_budgeted(val, 0, &mut out_budget) {
        Ok(json_val) => {
            let rendered = serde_json::to_string(&json_val).unwrap_or_default();
            if rendered.len() > budget.max_bytes {
                budget_abort(
                    "max_output_bytes",
                    format!(
                        "jq tojson output ({} bytes) exceeds {} byte limit",
                        rendered.len(),
                        budget.max_bytes
                    ),
                );
            }
            rendered
        }
        Err(DataError::LimitExceeded { limit, detail }) => budget_abort(limit, detail),
        Err(err) => budget_abort("max_output_bytes", err.to_string()),
    }
}

fn bounded_contains(
    lhs: &Val,
    rhs: &Val,
    depth: usize,
    budget: EvalBudget,
    steps: &mut usize,
) -> bool {
    if depth > budget.max_depth {
        budget_abort(
            "max_depth",
            format!("jq contains nesting depth exceeds {}", budget.max_depth),
        );
    }
    *steps = steps.saturating_add(1);
    if *steps > budget.max_nodes {
        budget_abort(
            "max_nodes",
            format!("jq contains exceeded {} comparisons", budget.max_nodes),
        );
    }
    match (lhs, rhs) {
        (Val::BStr(l), Val::BStr(r)) | (Val::TStr(l), Val::TStr(r)) => {
            if r.is_empty() {
                true
            } else {
                l.windows(r.len()).any(|w| w == &r[..])
            }
        }
        (Val::Arr(l), Val::Arr(r)) => r.iter().all(|ri| {
            l.iter()
                .any(|li| bounded_contains(li, ri, depth + 1, budget, steps))
        }),
        (Val::Obj(l), Val::Obj(r)) => r.iter().all(|(k, rv)| {
            l.get(k)
                .is_some_and(|lv| bounded_contains(lv, rv, depth + 1, budget, steps))
        }),
        _ => lhs == rhs,
    }
}

fn bounded_to_bytes(
    val: &Val,
    out: &mut Vec<u8>,
    depth: usize,
    budget: EvalBudget,
) -> Result<(), ()> {
    if depth > budget.max_depth {
        budget_abort(
            "max_depth",
            format!("jq tobytes nesting depth exceeds {}", budget.max_depth),
        );
    }
    match val {
        Val::Num(n) => {
            let byte = n.as_isize().and_then(|i| u8::try_from(i).ok()).ok_or(())?;
            if out.len() >= budget.max_bytes {
                budget_abort(
                    "max_output_bytes",
                    format!("jq tobytes exceeds {} byte limit", budget.max_bytes),
                );
            }
            out.push(byte);
            Ok(())
        }
        Val::BStr(b) | Val::TStr(b) => {
            if out.len().saturating_add(b.len()) > budget.max_bytes {
                budget_abort(
                    "max_output_bytes",
                    format!("jq tobytes exceeds {} byte limit", budget.max_bytes),
                );
            }
            out.extend_from_slice(b);
            Ok(())
        }
        Val::Arr(items) => {
            for item in items.iter() {
                bounded_to_bytes(item, out, depth + 1, budget)?;
            }
            Ok(())
        }
        _ => Err(()),
    }
}

fn bounded_indices(
    haystack: &Val,
    needle: &Val,
    budget: EvalBudget,
) -> Result<Vec<usize>, JaqError<BoundedVal>> {
    let mut found = Vec::new();
    let mut push_idx = |i: usize| {
        if found.len() >= budget.max_nodes {
            budget_abort(
                "max_nodes",
                format!("jq indices exceeds {} items", budget.max_nodes),
            );
        }
        found.push(i);
    };
    match (haystack, needle) {
        (Val::BStr(_), Val::BStr(y)) | (Val::TStr(_), Val::TStr(y)) if y.is_empty() => {}
        (Val::TStr(x), Val::TStr(y)) => {
            let text = String::from_utf8_lossy(x);
            let pat = String::from_utf8_lossy(y);
            for (char_idx, (byte_idx, _)) in text.char_indices().enumerate() {
                if text[byte_idx..].starts_with(pat.as_ref()) {
                    push_idx(char_idx);
                }
            }
        }
        (Val::BStr(x), Val::BStr(y)) => {
            for (i, w) in x.windows(y.len()).enumerate() {
                if w == &y[..] {
                    push_idx(i);
                }
            }
        }
        (Val::Arr(_), Val::Arr(y)) if y.is_empty() => {}
        (Val::Arr(x), Val::Arr(y)) => {
            for (i, w) in x.windows(y.len()).enumerate() {
                if w == &y[..] {
                    push_idx(i);
                }
            }
        }
        (Val::Arr(x), y) => {
            for (i, elem) in x.iter().enumerate() {
                if elem == y {
                    push_idx(i);
                }
            }
        }
        (x, y) => {
            return Err(JaqError::index(
                BoundedVal(x.clone()),
                BoundedVal(y.clone()),
            ))
        }
    }
    Ok(found)
}

fn count_json_nodes_bounded(
    value: &Value,
    limits: &DataLimits,
    starting_nodes: usize,
) -> Result<usize, DataError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    let mut nodes = starting_nodes;
    while let Some((current, depth)) = stack.pop() {
        if depth > limits.max_depth {
            return Err(DataError::LimitExceeded {
                limit: "max_depth",
                detail: format!(
                    "value nesting depth exceeds maximum of {}",
                    limits.max_depth
                ),
            });
        }
        nodes = nodes.saturating_add(1);
        if nodes > limits.max_nodes {
            return Err(DataError::LimitExceeded {
                limit: "max_nodes",
                detail: format!("value contains more than {} nodes", limits.max_nodes),
            });
        }
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(nodes)
}

type MeteredFilter = (&'static str, Box<[Bind]>, RunPtr<MeteredData>);

fn bounded_json_funs() -> impl Iterator<Item = Fun<MeteredData>> {
    fn base() -> Box<[MeteredFilter]> {
        Box::new([
            ("fromjson", v(0), |cv| {
                let budget = current_budget();
                let raw_bytes = match cv.1 .0 {
                    Val::TStr(ref b) => b,
                    _ => {
                        return box_once(Err(Exn::from(JaqError::typ(cv.1, "string"))));
                    }
                };
                if raw_bytes.len() > budget.max_bytes {
                    budget_abort(
                        "max_output_bytes",
                        format!(
                            "jq fromjson input ({} bytes) exceeds {} byte limit",
                            raw_bytes.len(),
                            budget.max_bytes
                        ),
                    );
                }
                let text = match std::str::from_utf8(raw_bytes) {
                    Ok(s) => s,
                    Err(e) => {
                        return box_once(Err(Exn::from(JaqError::str(format!(
                            "cannot parse input as JSON: {e}"
                        )))));
                    }
                };
                let limits = DataLimits {
                    max_depth: budget.max_depth,
                    max_nodes: budget.max_nodes,
                    max_output_bytes: budget.max_bytes,
                    ..DataLimits::default()
                };
                let mut parsed = Vec::new();
                let mut total_nodes = 0usize;
                let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Value>();
                for item in &mut stream {
                    match item {
                        Ok(v) => {
                            let nodes = match count_json_nodes_bounded(&v, &limits, total_nodes) {
                                Ok(n) => n,
                                Err(DataError::LimitExceeded { limit, detail }) => {
                                    budget_abort(limit, detail);
                                }
                                Err(e) => {
                                    parsed.push(Err(Exn::from(JaqError::str(e.to_string()))));
                                    break;
                                }
                            };
                            total_nodes = nodes;
                            match serde_json::from_value::<Val>(v) {
                                Ok(val) => parsed.push(Ok(BoundedVal(val))),
                                Err(e) => {
                                    parsed.push(Err(Exn::from(JaqError::str(format!(
                                        "cannot convert JSON value: {e}"
                                    )))));
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            parsed.push(Err(Exn::from(JaqError::str(format!(
                                "cannot parse as JSON: {e}"
                            )))));
                            break;
                        }
                    }
                }
                Box::new(parsed.into_iter())
            }),
            ("tojson", v(0), |cv| {
                let budget = current_budget();
                let s = bounded_val_to_json_string(&cv.1 .0, budget);
                bome(Ok(BoundedVal(Val::utf8_str(s))))
            }),
            ("tobytes", v(0), |cv| {
                let budget = current_budget();
                let mut out = Vec::new();
                match bounded_to_bytes(&cv.1 .0, &mut out, 0, budget) {
                    Ok(()) => bome(Ok(BoundedVal(Val::byte_str(out)))),
                    Err(()) => bome(Err(JaqError::str(format!(
                        "cannot convert {} to bytes",
                        cv.1
                    )))),
                }
            }),
            ("length", v(0), |cv| {
                let res = match &cv.1 .0 {
                    Val::Null => Ok(BoundedVal(Val::from(0usize))),
                    Val::Num(_) => {
                        let zero = Val::from(0isize);
                        if cv.1 .0 < zero {
                            (-cv.1 .0).map(BoundedVal).map_err(map_jaq_err)
                        } else {
                            Ok(cv.1)
                        }
                    }
                    Val::TStr(s) => Ok(BoundedVal(Val::from(
                        String::from_utf8_lossy(s).chars().count(),
                    ))),
                    Val::BStr(b) => Ok(BoundedVal(Val::from(b.len()))),
                    Val::Arr(a) => Ok(BoundedVal(Val::from(a.len()))),
                    Val::Obj(o) => Ok(BoundedVal(Val::from(o.len()))),
                    Val::Bool(_) => Err(JaqError::str(format!("{} has no length", cv.1))),
                };
                bome(res)
            }),
            ("contains", v(1), |cv| {
                let budget = current_budget();
                unary(cv, move |x, y| {
                    let mut steps = 0usize;
                    Ok(BoundedVal::from(bounded_contains(
                        &x.0, &y.0, 0, budget, &mut steps,
                    )))
                })
            }),
            ("has", v(1), |cv| {
                unary(cv, |v, k| match &v.0 {
                    Val::Obj(o) => Ok(BoundedVal::from(o.contains_key(&k.0))),
                    Val::Arr(a) => {
                        let Some(idx) = k.0.as_isize() else {
                            return Err(JaqError::typ(k, "integer"));
                        };
                        Ok(BoundedVal::from(idx >= 0 && (idx as usize) < a.len()))
                    }
                    Val::Null => Ok(BoundedVal::from(false)),
                    _ => Err(JaqError::index(v, k)),
                })
            }),
            ("indices", v(1), |cv| {
                let budget = current_budget();
                unary(cv, move |x, y| {
                    let idxs = bounded_indices(&x.0, &y.0, budget)?;
                    Ok(BoundedVal(Val::Arr(Rc::new(
                        idxs.into_iter().map(|i| Val::from(i as isize)).collect(),
                    ))))
                })
            }),
            ("bsearch", v(1), |cv| {
                unary(cv, |a, x| match &a.0 {
                    Val::Arr(arr) => {
                        let pos = match arr.binary_search(&x.0) {
                            Ok(i) => i as isize,
                            Err(i) => -1 - (i as isize),
                        };
                        Ok(BoundedVal::from(pos))
                    }
                    _ => Err(JaqError::typ(a, "array")),
                })
            }),
        ])
    }
    base()
        .into_vec()
        .into_iter()
        .map(|item| run::<MeteredData>(item))
}

struct StepMeter {
    steps: Cell<usize>,
    max_steps: usize,
    live_contexts: Cell<usize>,
    max_live_contexts: usize,
}

impl StepMeter {
    fn new(limits: &DataLimits) -> Rc<Self> {
        Rc::new(Self {
            steps: Cell::new(0),
            max_steps: limits.max_jq_steps,
            live_contexts: Cell::new(1),
            max_live_contexts: limits.max_jq_live_contexts,
        })
    }

    fn tick_clone(&self) {
        let next_steps = self.steps.get().saturating_add(1);
        self.steps.set(next_steps);
        if next_steps > self.max_steps {
            budget_abort(
                "max_jq_steps",
                format!("jq execution exceeded max_jq_steps ({})", self.max_steps),
            );
        }
        let next_live = self.live_contexts.get().saturating_add(1);
        self.live_contexts.set(next_live);
        if next_live > self.max_live_contexts {
            budget_abort(
                "max_jq_live_contexts",
                format!(
                    "jq execution exceeded max_jq_live_contexts ({})",
                    self.max_live_contexts
                ),
            );
        }
    }

    fn release_context(&self) {
        self.live_contexts
            .set(self.live_contexts.get().saturating_sub(1));
    }
}

struct MeteredData;

struct MeteredCtx<'a> {
    lut: &'a Lut<MeteredData>,
    meter: Rc<StepMeter>,
}

impl Clone for MeteredCtx<'_> {
    fn clone(&self) -> Self {
        self.meter.tick_clone();
        Self {
            lut: self.lut,
            meter: Rc::clone(&self.meter),
        }
    }
}

impl Drop for MeteredCtx<'_> {
    fn drop(&mut self) {
        self.meter.release_context();
    }
}

impl<'a> HasLut<'a, MeteredData> for MeteredCtx<'a> {
    fn lut(&self) -> &'a Lut<MeteredData> {
        self.lut
    }
}

impl DataT for MeteredData {
    type V<'a> = BoundedVal;
    type Data<'a> = MeteredCtx<'a>;
}

/// Largest [`filter_nesting`] cost accepted by [`compile_filter`].
///
/// `jaq` lexes, parses, compiles, and evaluates a filter by native recursion, one or more frames
/// per syntax-tree level, so a filter well inside `max_query_bytes` can exhaust the stack: a few
/// hundred levels are enough on a 2 MiB thread in an unoptimised build. This cap keeps the
/// worst case measured there to about half the stack (under a tenth in a release build).
const MAX_FILTER_NESTING: usize = 100;

/// Cost of a bracket pair, or of a keyword that opens a nested term.
const NESTING_SCOPE_COST: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Root,
    Paren,
    Bracket,
    Brace,
    /// Body of a `def`, from the keyword to its terminating `;`.
    Def,
}

impl ScopeKind {
    fn open(c: char) -> Option<Self> {
        match c {
            '(' => Some(Self::Paren),
            '[' => Some(Self::Bracket),
            '{' => Some(Self::Brace),
            _ => None,
        }
    }

    fn closer(self) -> Option<char> {
        match self {
            Self::Paren => Some(')'),
            Self::Bracket => Some(']'),
            Self::Brace => Some('}'),
            Self::Root | Self::Def => None,
        }
    }
}

/// Running nesting cost of one open scope in [`filter_nesting`].
struct ScopeCost {
    kind: ScopeKind,
    /// Opened by `\(` inside a string literal, which resumes when the scope closes.
    interpolated: bool,
    /// Operators and keywords seen directly in this scope since the last sibling separator. Any
    /// of them may be an ancestor of any other, so they add up.
    own: usize,
    /// Costliest scope nested in this one since the last sibling separator.
    inner: usize,
    /// Costliest earlier sibling.
    peak: usize,
    /// A keyword appeared directly in this scope, so a later `,` may be an operator.
    keyword: bool,
}

impl ScopeCost {
    fn new(kind: ScopeKind, interpolated: bool) -> Self {
        Self {
            kind,
            interpolated,
            own: 0,
            inner: 0,
            peak: 0,
            keyword: false,
        }
    }

    fn total(&self) -> usize {
        self.peak.max(self.own.saturating_add(self.inner))
    }

    /// A separator between sibling terms: nothing before it is an ancestor of what follows.
    fn next_sibling(&mut self) {
        self.peak = self.total();
        self.own = 0;
        self.inner = 0;
    }
}

/// Close the innermost scope, charging its cost to the scope around it.
fn close_scope(scopes: &mut Vec<ScopeCost>) -> Option<ScopeCost> {
    if scopes.len() < 2 {
        return None;
    }
    let done = scopes.pop()?;
    let cost = match done.kind {
        ScopeKind::Def => done.total(),
        _ => done.total().saturating_add(NESTING_SCOPE_COST),
    };
    if let Some(parent) = scopes.last_mut() {
        parent.inner = parent.inner.max(cost);
    }
    Some(done)
}

/// Length of the leading `[a-zA-Z0-9_]*` run of `s`.
fn ident_len(s: &str) -> usize {
    s.bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count()
}

/// Skip a `[a-zA-Z_][a-zA-Z0-9_]*` identifier at the start of `s`, if there is one.
fn skip_ident(s: &str) -> &str {
    if s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        &s[ident_len(s)..]
    } else {
        s
    }
}

fn skip_digits(s: &str) -> &str {
    s.trim_start_matches(|c: char| c.is_ascii_digit())
}

/// Skip the rest of a `#` comment: to the end of the line, or further while a line ends in an odd
/// number of backslashes.
fn skip_comment(mut s: &str) -> &str {
    loop {
        let (line, after) = s.split_once('\n').unwrap_or((s, ""));
        let line = line.strip_suffix('\r').unwrap_or(line);
        s = after;
        let continued = line.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1;
        if !continued || s.is_empty() {
            return s;
        }
    }
}

/// Skip the rest of a string literal, opening a scope if it reaches an interpolation `\(`.
fn skip_string<'a>(s: &'a str, scopes: &mut Vec<ScopeCost>) -> &'a str {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => {
                // An escape consumes the next character, whatever it is.
                let escaped = chars.next();
                if escaped == Some('(') {
                    scopes.push(ScopeCost::new(ScopeKind::Paren, true));
                    break;
                }
            }
            _ => {}
        }
    }
    chars.as_str()
}

/// Upper bound, up to a small constant factor, on how deeply `code` makes `jaq` recurse.
///
/// Tracks the lexer's own notion of strings, comments, and bracket scopes, so the estimate cannot
/// be thrown off by brackets inside a string or by malformed input: the lexer recurses on every
/// opening bracket before it reports any error. Within a scope every operator and nesting keyword
/// may wrap every other, so their costs add; separate scopes, `def` bodies, call arguments, and
/// plain object entries are siblings, so only the costliest counts.
fn filter_nesting(code: &str) -> usize {
    let mut scopes = vec![ScopeCost::new(ScopeKind::Root, false)];
    let mut rest = code;
    loop {
        rest = rest.trim_start();
        let Some(c) = rest.chars().next() else {
            break;
        };
        let after = &rest[c.len_utf8()..];
        let Some(top) = scopes.last_mut() else {
            break;
        };
        match c {
            '#' => rest = skip_comment(after),
            '"' => rest = skip_string(after, &mut scopes),
            '(' | '[' | '{' => {
                if let Some(kind) = ScopeKind::open(c) {
                    scopes.push(ScopeCost::new(kind, false));
                }
                rest = after;
            }
            'a'..='z' | 'A'..='Z' | '_' => {
                let (word, tail) = rest.split_at(ident_len(rest));
                rest = tail;
                if let Some(qualified) = tail.strip_prefix("::") {
                    // `module::name` is one token and never a keyword.
                    rest = skip_ident(qualified.strip_prefix(['@', '$']).unwrap_or(qualified));
                    continue;
                }
                match word {
                    "and" | "or" | "as" => top.own = top.own.saturating_add(1),
                    "def" | "if" | "try" | "reduce" | "foreach" | "label" => {
                        top.own = top.own.saturating_add(NESTING_SCOPE_COST);
                        top.keyword = true;
                        if word == "def" {
                            scopes.push(ScopeCost::new(ScopeKind::Def, false));
                        }
                    }
                    _ => {}
                }
            }
            '$' | '@' => rest = skip_ident(after),
            '0'..='9' => {
                rest = skip_digits(rest);
                if let Some(fraction) = rest.strip_prefix('.') {
                    rest = skip_digits(fraction);
                }
                if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
                    rest = skip_digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent));
                }
            }
            '|' | '=' | '!' | '<' | '>' | '+' | '-' | '*' | '/' | '%' => {
                top.own = top.own.saturating_add(1);
                rest = after.trim_start_matches(['|', '=', '!', '<', '>', '+', '*', '/', '%']);
            }
            '.' => {
                rest = match after.chars().next() {
                    Some('.') => &after[1..],
                    _ => skip_ident(after),
                };
            }
            ',' => {
                if top.kind == ScopeKind::Brace && !top.keyword {
                    top.next_sibling();
                } else {
                    top.own = top.own.saturating_add(1);
                }
                rest = after;
            }
            ';' => {
                match top.kind {
                    ScopeKind::Def => {
                        close_scope(&mut scopes);
                    }
                    ScopeKind::Paren => top.next_sibling(),
                    _ => {}
                }
                rest = after;
            }
            ':' | '?' => rest = after,
            // A closing bracket, or a character that starts no token: either way the lexer leaves
            // the innermost scope, and keeps leaving scopes until one accepts the character.
            _ => loop {
                let Some(done) = close_scope(&mut scopes) else {
                    // Nothing left to close: the lexer stops here.
                    return scopes.first().map_or(0, ScopeCost::total);
                };
                if done.kind == ScopeKind::Def {
                    continue;
                }
                let matched = done.kind.closer() == Some(c);
                if matched {
                    rest = after;
                }
                if done.interpolated {
                    rest = skip_string(rest, &mut scopes);
                }
                if matched || done.interpolated {
                    break;
                }
            },
        }
    }
    while close_scope(&mut scopes).is_some() {}
    scopes.first().map_or(0, ScopeCost::total)
}

fn compile_filter(
    filter_expr: &str,
    limits: &DataLimits,
) -> Result<jaq_core::Filter<MeteredData>, DataError> {
    let expr = filter_expr.trim();
    if expr.is_empty() {
        return Err(DataError::Compile {
            detail: "jq filter expression must not be empty".into(),
        });
    }
    if expr.len() > limits.max_query_bytes {
        return Err(DataError::LimitExceeded {
            limit: "max_query_bytes",
            detail: format!(
                "jq filter is {} bytes, limit is {} bytes",
                expr.len(),
                limits.max_query_bytes
            ),
        });
    }
    let nesting = filter_nesting(expr);
    if nesting > MAX_FILTER_NESTING {
        return Err(DataError::LimitExceeded {
            limit: "max_depth",
            detail: format!(
                "jq filter nests or chains too deeply (cost {nesting}, limit {MAX_FILTER_NESTING})"
            ),
        });
    }
    let program = File {
        code: expr,
        path: (),
    };
    let safe_std_defs = jaq_std::defs().filter(|def| !BLOCKED_STD_DEFS.contains(&def.name));
    let loader = Loader::new(
        jaq_core::defs()
            .chain(safe_std_defs)
            .chain(jaq_json::defs()),
    );
    let arena = Arena::default();
    let modules = loader
        .load(&arena, program)
        .map_err(|errs| DataError::Compile {
            detail: format_load_errors(&errs),
        })?;

    // Exclude every ambient-authority, side-effecting, host-timezone, or process-exit function
    // so evaluation remains strictly pure and deterministic.
    let std_funs =
        jaq_std::funs::<MeteredData>().filter(|(name, _, _)| !BLOCKED_STD_FUNS.contains(name));

    Compiler::<_, MeteredData>::default()
        .with_funs(
            jaq_core::funs::<MeteredData>()
                .chain(std_funs)
                .chain(bounded_json_funs()),
        )
        .compile(modules)
        .map_err(|errs| DataError::Compile {
            detail: format_compile_errors(&errs),
        })
}

/// Parse and compile `filter_expr` without evaluating it, catching syntax or undefined-filter
/// errors before running an upstream command or pipeline stage.
pub fn validate_query(filter_expr: &str, limits: &DataLimits) -> Result<(), DataError> {
    compile_filter(filter_expr, limits).map(|_| ())
}

struct OutputBudget<'a> {
    limits: &'a DataLimits,
    nodes: usize,
    bytes: usize,
}

impl<'a> OutputBudget<'a> {
    fn new(limits: &'a DataLimits) -> Self {
        Self {
            limits,
            nodes: 0,
            bytes: 0,
        }
    }

    fn charge_node(&mut self) -> Result<(), DataError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes {
            return Err(DataError::LimitExceeded {
                limit: "max_nodes",
                detail: format!(
                    "jq output contains more than {} nodes",
                    self.limits.max_nodes
                ),
            });
        }
        Ok(())
    }

    fn charge_bytes(&mut self, n: usize) -> Result<(), DataError> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > self.limits.max_output_bytes {
            return Err(DataError::LimitExceeded {
                limit: "max_output_bytes",
                detail: format!(
                    "jq output exceeds {} byte limit",
                    self.limits.max_output_bytes
                ),
            });
        }
        Ok(())
    }
}

/// Evaluate `filter_expr` against `input`, returning every emitted JSON value in order.
pub fn query_all(
    filter_expr: &str,
    input: &Value,
    limits: &DataLimits,
) -> Result<Vec<Value>, DataError> {
    let filter = compile_filter(filter_expr, limits)?;
    check_value_bounds(input, limits)?;

    let input_val: Val = serde_json::from_value(input.clone()).map_err(|e| DataError::Eval {
        detail: format!("cannot convert input value into jq runtime representation: {e}"),
    })?;

    let run = catch_unwind(AssertUnwindSafe(|| {
        let _budget_guard = EvalBudgetGuard::enter(limits);
        let meter = StepMeter::new(limits);
        let data = MeteredCtx {
            lut: &filter.lut,
            meter,
        };
        let ctx = Ctx::<MeteredData>::new(data, Vars::new([]));
        let mut results = Vec::new();
        let mut out_budget = OutputBudget::new(limits);
        for item in filter.id.run((ctx, BoundedVal(input_val))) {
            if results.len() >= limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "jq filter emitted more than {} values",
                        limits.max_output_items
                    ),
                });
            }
            let val = match item {
                Ok(v) => v,
                Err(exn) => match exn.get_err() {
                    Ok(err) => {
                        return Err(DataError::Eval {
                            detail: err.to_string(),
                        });
                    }
                    Err(exn) => {
                        let detail = match exn.get_halt() {
                            Ok(code) => format!("jq filter halted with code {code}"),
                            Err(_) => "jq filter terminated with internal exception".into(),
                        };
                        return Err(DataError::Eval { detail });
                    }
                },
            };
            let json_val = jaq_val_to_json_budgeted(&val.0, 0, &mut out_budget)?;
            results.push(json_val);
        }
        Ok(results)
    }));

    match run {
        Ok(res) => res,
        Err(payload) => {
            if let Some(abort) = payload.downcast_ref::<BudgetAbort>() {
                Err(DataError::LimitExceeded {
                    limit: abort.limit,
                    detail: abort.detail.clone(),
                })
            } else {
                // Any other panic is a defect in the evaluator reached through an untrusted
                // filter or value; report it as a failed query rather than unwinding the caller.
                let reason = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                Err(DataError::Eval {
                    detail: format!("jq evaluation aborted on an internal error: {reason}"),
                })
            }
        }
    }
}

/// Evaluate `filter_expr` against `input`, returning a single `Value` when the filter emits
/// exactly one item, `Value::Null` when it emits zero items, or `Value::Array` when it emits
/// multiple items.
pub fn query(filter_expr: &str, input: &Value, limits: &DataLimits) -> Result<Value, DataError> {
    let mut items = query_all(filter_expr, input, limits)?;
    match items.len() {
        0 => Ok(Value::Null),
        1 => Ok(items.pop().unwrap_or(Value::Null)),
        _ => Ok(Value::Array(items)),
    }
}

fn jaq_val_to_json_budgeted(
    val: &Val,
    depth: usize,
    budget: &mut OutputBudget<'_>,
) -> Result<Value, DataError> {
    if depth > budget.limits.max_depth {
        return Err(DataError::LimitExceeded {
            limit: "max_depth",
            detail: format!(
                "jq output nesting depth exceeds {}",
                budget.limits.max_depth
            ),
        });
    }
    budget.charge_node()?;
    match val {
        Val::Null => {
            budget.charge_bytes(4)?;
            Ok(Value::Null)
        }
        Val::Bool(b) => {
            budget.charge_bytes(if *b { 4 } else { 5 })?;
            Ok(Value::Bool(*b))
        }
        Val::Num(num) => {
            let v = jaq_num_to_json(num)?;
            budget.charge_bytes(v.to_string().len())?;
            Ok(v)
        }
        Val::TStr(bytes) | Val::BStr(bytes) => {
            budget.charge_bytes(bytes.len().saturating_add(2))?;
            Ok(Value::String(String::from_utf8_lossy(bytes).into_owned()))
        }
        Val::Arr(items) => {
            budget.charge_bytes(2)?;
            let mut arr = Vec::with_capacity(items.len().min(budget.limits.max_nodes));
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    budget.charge_bytes(1)?;
                }
                arr.push(jaq_val_to_json_budgeted(item, depth + 1, budget)?);
            }
            Ok(Value::Array(arr))
        }
        Val::Obj(entries) => {
            budget.charge_bytes(2)?;
            let mut map = Map::with_capacity(entries.len().min(budget.limits.max_nodes));
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    budget.charge_bytes(1)?;
                }
                let key = match k {
                    Val::TStr(bytes) | Val::BStr(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    other => other.to_string(),
                };
                budget.charge_bytes(key.len().saturating_add(3))?;
                map.insert(key, jaq_val_to_json_budgeted(v, depth + 1, budget)?);
            }
            Ok(Value::Object(map))
        }
    }
}

fn jaq_num_to_json(num: &Num) -> Result<Value, DataError> {
    match num {
        Num::Int(n) => {
            let i = i64::try_from(*n).map_err(|_| DataError::Eval {
                detail: format!("integer {n} out of 64-bit JSON range"),
            })?;
            Ok(Value::Number(i.into()))
        }
        Num::BigInt(bi) => {
            let s = bi.to_string();
            if let Ok(i) = s.parse::<i64>() {
                return Ok(Value::Number(i.into()));
            }
            if let Ok(u) = s.parse::<u64>() {
                return Ok(Value::Number(u.into()));
            }
            let f = s.parse::<f64>().map_err(|_| DataError::Eval {
                detail: format!("big integer {s} cannot be represented as JSON number"),
            })?;
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(|| DataError::Eval {
                    detail: format!("big integer {s} overflowed JSON float"),
                })
        }
        Num::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .ok_or_else(|| DataError::Eval {
                detail: format!("non-finite float {f} cannot be represented as JSON"),
            }),
        Num::Dec(dec) => {
            if let Ok(i) = dec.parse::<i64>() {
                return Ok(Value::Number(i.into()));
            }
            if let Ok(u) = dec.parse::<u64>() {
                return Ok(Value::Number(u.into()));
            }
            let f = dec.parse::<f64>().map_err(|_| DataError::Eval {
                detail: format!("decimal {dec} cannot be represented as JSON number"),
            })?;
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(|| DataError::Eval {
                    detail: format!("non-finite decimal {dec} cannot be represented as JSON"),
                })
        }
    }
}

fn format_load_errors(errs: &jaq_core::load::Errors<&str, ()>) -> String {
    let mut parts = Vec::new();
    for (file, err) in errs {
        match err {
            jaq_core::load::Error::Io(items) => {
                for (path, msg) in items {
                    parts.push(format!("{path}: {msg}"));
                }
            }
            jaq_core::load::Error::Lex(items) => {
                for (expected, found) in items {
                    parts.push(format!(
                        "unexpected token {found:?} in `{}` (expected {})",
                        file.code,
                        expected.as_str()
                    ));
                }
            }
            jaq_core::load::Error::Parse(items) => {
                for (expected, found) in items {
                    parts.push(format!(
                        "syntax error near {found:?} in `{}` (expected {})",
                        file.code,
                        expected.as_str()
                    ));
                }
            }
        }
    }
    if parts.is_empty() {
        "invalid jq filter syntax".into()
    } else {
        parts.join("; ")
    }
}

fn format_compile_errors(errs: &jaq_core::compile::Errors<&str, ()>) -> String {
    let mut parts = Vec::new();
    for (_file, undefs) in errs {
        for (ident, err) in undefs {
            parts.push(format!("`{ident}`: {}", err.as_str()));
        }
    }
    if parts.is_empty() {
        "failed to compile jq filter".into()
    } else {
        parts.join("; ")
    }
}
