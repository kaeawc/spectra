//! The CEL environment YAML rules match in (Go's `NewCELEnv`): the declared variables, the
//! helper functions `percent`, `bytesGB` and `semverCompare`, and evaluation of a compiled match
//! against the projected snapshot.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

use cel::extractors::This;
use cel::objects::Opaque;
use cel::{Context, ExecutionError, Program, Value};

use super::cel_check;
use super::data::Data;

/// The variables a match expression can name. `network`, `storage` and `power` are raw Go
/// structs that cel-go cannot convert, so any use of them is an error; they are left out of the
/// context, where resolving them is an error too.
const DECLARED: [&str; 11] =
    ["snapshot", "host", "apps", "processes", "jvms", "toolchains", "network", "storage", "power", "sysctls", "item"];

/// cel-go functions the Rust runtime (built without `chrono`) cannot evaluate. A match that
/// calls one is refused at load time, naming it, instead of never firing.
const UNSUPPORTED: [&str; 12] = [
    "duration",
    "timestamp",
    "getDate",
    "getDayOfMonth",
    "getDayOfWeek",
    "getDayOfYear",
    "getFullYear",
    "getHours",
    "getMilliseconds",
    "getMinutes",
    "getMonth",
    "getSeconds",
];

/// A raw struct value (decision 4): never equal to anything, and no fields.
#[derive(Debug)]
struct RawStruct(&'static str);

impl PartialEq for RawStruct {
    fn eq(&self, _: &Self) -> bool {
        false
    }
}

impl Eq for RawStruct {}

impl Opaque for RawStruct {
    fn runtime_type_name(&self) -> &str {
        self.0
    }
}

/// A compiled match expression.
pub(crate) struct Match {
    program: Program,
}

impl std::fmt::Debug for Match {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Match")
    }
}

/// Compiles and type-checks `source` (Go's `env.Compile`): the error is cel-go's text.
pub(crate) fn compile(source: &str) -> Result<Match, String> {
    let checked = cel_check::compile(source)?;
    if let Some(name) = unsupported_call(checked.program.expression()) {
        return Err(format!("CEL function '{name}' is not supported by this build (timestamps and durations are not implemented)"));
    }
    Ok(Match { program: checked.program })
}

fn unsupported_call(e: &cel::IdedExpr) -> Option<String> {
    use cel::common::ast::{EntryExpr, Expr};
    match &e.expr {
        Expr::Call(c) => {
            if UNSUPPORTED.contains(&c.func_name.as_str()) {
                return Some(c.func_name.clone());
            }
            c.target.as_deref().and_then(unsupported_call).or_else(|| c.args.iter().find_map(unsupported_call))
        }
        Expr::Select(s) => unsupported_call(&s.operand),
        Expr::List(l) => l.elements.iter().find_map(unsupported_call),
        Expr::Map(m) => m.entries.iter().find_map(|en| match &en.expr {
            EntryExpr::MapEntry(me) => unsupported_call(&me.key).or_else(|| unsupported_call(&me.value)),
            EntryExpr::StructField(f) => unsupported_call(&f.value),
        }),
        Expr::Struct(s) => s.entries.iter().find_map(|en| match &en.expr {
            EntryExpr::MapEntry(me) => unsupported_call(&me.key).or_else(|| unsupported_call(&me.value)),
            EntryExpr::StructField(f) => unsupported_call(&f.value),
        }),
        Expr::Comprehension(c) => {
            [&c.iter_range, &c.accu_init, &c.loop_cond, &c.loop_step, &c.result].into_iter().find_map(unsupported_call)
        }
        _ => None,
    }
}

/// Converts projected data to a CEL value.
pub(crate) fn to_value(d: &Data) -> Value {
    match d {
        Data::Null => Value::Null,
        Data::Bool(b) => Value::Bool(*b),
        Data::Int(n) | Data::Int64(n) => Value::Int(*n),
        Data::Uint(n) => Value::UInt(*n),
        Data::Double(f) => Value::Float(*f),
        Data::String(s) => Value::String(Arc::new(s.clone())),
        Data::List(items, _) => Value::List(Arc::new(items.iter().map(to_value).collect())),
        Data::Map(m, _) => Value::from(m.iter().map(|(k, v)| (k.clone(), to_value(v))).collect::<HashMap<String, Value>>()),
        Data::Opaque(name) => Value::Opaque(Arc::new(RawStruct(name))),
    }
}

/// Go's `celNumber`.
fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::UInt(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

fn percent(lhs: Value, rhs: Value) -> Value {
    match (number(&lhs), number(&rhs)) {
        (Some(n), Some(d)) if d != 0.0 => Value::Float(n / d * 100.0),
        _ => Value::Float(0.0),
    }
}

#[allow(non_snake_case)]
fn bytes_gb(value: Value) -> Value {
    Value::Float(number(&value).map_or(0.0, |n| n / 1024.0 / 1024.0 / 1024.0))
}

fn semver_compare(lhs: Value, rhs: Value) -> Result<Value, ExecutionError> {
    match (&lhs, &rhs) {
        (Value::String(a), Value::String(b)) => Ok(Value::Int(compare_version_strings(a, b))),
        _ => Err(ExecutionError::no_such_overload("semverCompare", vec![type_name(&lhs), type_name(&rhs)])),
    }
}

fn type_name(v: &Value) -> String {
    v.type_of().to_string()
}

fn regex_cache() -> &'static std::sync::Mutex<HashMap<String, Option<regex::Regex>>> {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<String, Option<regex::Regex>>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// cel-go's `matches` (RE2 `regexp.Compile`, unanchored), on the workspace `regex` crate.
fn matches(This(subject): This<Arc<String>>, pattern: Arc<String>) -> Result<bool, ExecutionError> {
    let re = {
        let mut cache = regex_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.entry(pattern.to_string()).or_insert_with(|| regex::Regex::new(&pattern).ok()).clone()
    };
    match re {
        Some(re) => Ok(re.is_match(&subject)),
        None => Err(ExecutionError::function_error("matches", format!("error parsing regexp: {pattern}"))),
    }
}

/// Go's `compareVersionStrings`: the runs of digits compared numerically, missing parts as 0.
pub fn compare_version_strings(a: &str, b: &str) -> i64 {
    let (left, right) = (version_parts(a), version_parts(b));
    for i in 0..left.len().max(right.len()) {
        let lv = left.get(i).copied().unwrap_or(0);
        let rv = right.get(i).copied().unwrap_or(0);
        match lv.cmp(&rv) {
            std::cmp::Ordering::Less => return -1,
            std::cmp::Ordering::Greater => return 1,
            std::cmp::Ordering::Equal => {}
        }
    }
    0
}

/// Go's `versionParts`: `strings.FieldsFunc` on non-digits, each run through `strconv.Atoi`
/// (a run that overflows is skipped).
fn version_parts(raw: &str) -> Vec<i64> {
    raw.split(|c: char| !c.is_ascii_digit()).filter(|f| !f.is_empty()).filter_map(|f| f.parse::<i64>().ok()).collect()
}

/// The values a match reads: the projection, converted once per snapshot.
pub(crate) struct Activation {
    vars: BTreeMap<String, Value>,
}

impl Activation {
    pub(crate) fn new(data: &BTreeMap<String, Data>) -> Activation {
        let vars = data
            .iter()
            .filter(|(k, v)| DECLARED.contains(&k.as_str()) && !matches!(v, Data::Opaque(_)))
            .map(|(k, v)| (k.clone(), to_value(v)))
            .collect();
        Activation { vars }
    }
}

/// Go's `evalCELBool`: `Some(b)` for a bool result, `None` for an error or a non-bool result.
pub(crate) fn eval_bool(m: &Match, act: &Activation, item: Option<&Data>) -> Option<bool> {
    let mut ctx = Context::default();
    for (k, v) in &act.vars {
        ctx.add_variable_from_value(k.clone(), v.clone());
    }
    if let Some(item) = item {
        ctx.add_variable_from_value("item", to_value(item));
    }
    // The helpers are declared once per context; a name clash is a build defect, not a rule
    // error, and leaves the rule unable to fire.
    let ok = ctx.add_function("percent", percent).is_ok()
        && ctx.add_function("bytesGB", bytes_gb).is_ok()
        && ctx.add_function("semverCompare", semver_compare).is_ok()
        && (ctx.add_function("matches", matches).is_ok() || has_builtin_matches());
    if !ok {
        return None;
    }
    match m.program.execute(&ctx) {
        Ok(Value::Bool(b)) => Some(b),
        _ => None,
    }
}

/// Whether the cel crate already provides `matches` (its `regex` feature).
fn has_builtin_matches() -> bool {
    false
}
