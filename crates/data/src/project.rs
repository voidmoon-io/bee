//! Fuel- and recursion-bounded `jaq` (`jq`-compatible) filter evaluation over `serde_json::Value`.

use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::rc::Rc;

use jaq_core::data::{DataT, HasLut};
use jaq_core::load::{Arena, File, Loader};
use jaq_core::{unwrap_valr, Compiler, Ctx, Lut, Vars};
use jaq_json::{Num, Val};
use serde_json::{Map, Value};

use crate::limits::{check_value_bounds, DataError, DataLimits};

/// Marker payload used to unwind synchronously out of deep/infinite `jaq` evaluation when step or
/// live-context fuel is exhausted, without invoking any panic hook or message formatting.
struct BudgetAbort(&'static str);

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
            resume_unwind(Box::new(BudgetAbort("max_jq_steps")));
        }
        let next_live = self.live_contexts.get().saturating_add(1);
        self.live_contexts.set(next_live);
        if next_live > self.max_live_contexts {
            resume_unwind(Box::new(BudgetAbort("max_jq_live_contexts")));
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
    type V<'a> = Val;
    type Data<'a> = MeteredCtx<'a>;
}

/// Parse and compile `filter_expr` without evaluating it, catching syntax or undefined-filter
/// errors before running an upstream command or pipeline stage.
pub fn validate_query(filter_expr: &str, limits: &DataLimits) -> Result<(), DataError> {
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
    let program = File {
        code: expr,
        path: (),
    };
    let loader = Loader::new(jaq_core::defs().chain(jaq_std::defs()));
    let arena = Arena::default();
    let modules = loader
        .load(&arena, program)
        .map_err(|errs| DataError::Compile {
            detail: format_load_errors(&errs),
        })?;
    let std_funs = jaq_std::funs::<MeteredData>()
        .filter(|(name, _, _)| !matches!(*name, "now" | "debug" | "stderr"));
    Compiler::<_, MeteredData>::default()
        .with_funs(
            jaq_core::funs::<MeteredData>()
                .chain(std_funs)
                .chain(jaq_json::funs::<MeteredData>()),
        )
        .compile(modules)
        .map(|_| ())
        .map_err(|errs| DataError::Compile {
            detail: format_compile_errors(&errs),
        })
}

/// Evaluate `filter_expr` against `input`, returning every emitted JSON value in order.
pub fn query_all(
    filter_expr: &str,
    input: &Value,
    limits: &DataLimits,
) -> Result<Vec<Value>, DataError> {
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
    check_value_bounds(input, limits)?;

    let program = File {
        code: expr,
        path: (),
    };
    let loader = Loader::new(jaq_core::defs().chain(jaq_std::defs()));
    let arena = Arena::default();
    let modules = loader
        .load(&arena, program)
        .map_err(|errs| DataError::Compile {
            detail: format_load_errors(&errs),
        })?;

    // Exclude ambient clock/stderr functions (`now`, `debug`, `stderr`) so evaluation remains
    // purely deterministic and side-effect-free while preserving regex, math, and `@format` filters.
    let std_funs = jaq_std::funs::<MeteredData>()
        .filter(|(name, _, _)| !matches!(*name, "now" | "debug" | "stderr"));

    let filter = Compiler::<_, MeteredData>::default()
        .with_funs(
            jaq_core::funs::<MeteredData>()
                .chain(std_funs)
                .chain(jaq_json::funs::<MeteredData>()),
        )
        .compile(modules)
        .map_err(|errs| DataError::Compile {
            detail: format_compile_errors(&errs),
        })?;

    let input_val: Val = serde_json::from_value(input.clone()).map_err(|e| DataError::Eval {
        detail: format!("cannot convert input value into jq runtime representation: {e}"),
    })?;

    let run = catch_unwind(AssertUnwindSafe(|| {
        let meter = StepMeter::new(limits);
        let data = MeteredCtx {
            lut: &filter.lut,
            meter,
        };
        let ctx = Ctx::<MeteredData>::new(data, Vars::new([]));
        let mut results = Vec::new();
        for item in filter.id.run((ctx, input_val)).map(unwrap_valr) {
            if results.len() >= limits.max_output_items {
                return Err(DataError::LimitExceeded {
                    limit: "max_output_items",
                    detail: format!(
                        "jq filter emitted more than {} values",
                        limits.max_output_items
                    ),
                });
            }
            let val = item.map_err(|e| DataError::Eval {
                detail: e.to_string(),
            })?;
            let json_val = jaq_val_to_json(&val, 0, limits)?;
            check_value_bounds(&json_val, limits)?;
            results.push(json_val);
        }
        Ok(results)
    }));

    match run {
        Ok(res) => res,
        Err(payload) => {
            if let Some(BudgetAbort(which)) = payload.downcast_ref::<BudgetAbort>() {
                let max = if *which == "max_jq_steps" {
                    limits.max_jq_steps
                } else {
                    limits.max_jq_live_contexts
                };
                Err(DataError::LimitExceeded {
                    limit: which,
                    detail: format!("jq execution exceeded {which} ({max})"),
                })
            } else {
                resume_unwind(payload)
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

fn jaq_val_to_json(val: &Val, depth: usize, limits: &DataLimits) -> Result<Value, DataError> {
    if depth > limits.max_depth {
        return Err(DataError::LimitExceeded {
            limit: "max_depth",
            detail: format!("jq output nesting depth exceeds {}", limits.max_depth),
        });
    }
    match val {
        Val::Null => Ok(Value::Null),
        Val::Bool(b) => Ok(Value::Bool(*b)),
        Val::Num(num) => jaq_num_to_json(num),
        Val::TStr(bytes) | Val::BStr(bytes) => {
            Ok(Value::String(String::from_utf8_lossy(bytes).into_owned()))
        }
        Val::Arr(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items.iter() {
                arr.push(jaq_val_to_json(item, depth + 1, limits)?);
            }
            Ok(Value::Array(arr))
        }
        Val::Obj(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k, v) in entries.iter() {
                let key = match k {
                    Val::TStr(bytes) | Val::BStr(bytes) => {
                        String::from_utf8_lossy(bytes).into_owned()
                    }
                    other => other.to_string(),
                };
                map.insert(key, jaq_val_to_json(v, depth + 1, limits)?);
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
