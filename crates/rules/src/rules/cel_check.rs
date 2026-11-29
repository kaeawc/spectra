//! A type checker for YAML rule match expressions that reproduces cel-go's (`checker` package,
//! v0.33): its overload resolution with type-parameter unification, and its error texts
//! (`ERROR: <input>:L:C: undeclared reference to 'x' (did you mean 'y'?)`, `found no matching
//! overload for '_+_' applied to '(int, string)'`, `expected type 'bool' but found 'int'`).
//!
//! The declarations come from `cel_stdlib.json`, which the Go test `TestCrosscheckCELStdlib`
//! records from the Go build's `NewCELEnv`, so both builds check against the same functions.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use cel::common::ast::{EntryExpr, Expr, LiteralValue};
use cel::{IdedExpr, Program};
use serde::Deserialize;

/// A checked type (cel-go's `types.Type`, the kinds rules can meet).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Ty {
    Dyn,
    Any,
    Error,
    Null,
    Bool,
    Int,
    Uint,
    Double,
    String,
    Bytes,
    Timestamp,
    Duration,
    List(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    /// `type` or `type(T)`.
    Type(Option<Box<Ty>>),
    Param(String),
    Opaque(String, Vec<Ty>),
}

impl Ty {
    fn kind(&self) -> u8 {
        match self {
            Ty::Dyn => 1,
            Ty::Any => 2,
            Ty::Bool => 3,
            Ty::Bytes => 4,
            Ty::Double => 5,
            Ty::Duration => 6,
            Ty::Error => 7,
            Ty::Int => 8,
            Ty::List(_) => 9,
            Ty::Map(..) => 10,
            Ty::Null => 11,
            Ty::Opaque(..) => 12,
            Ty::String => 13,
            Ty::Timestamp => 15,
            Ty::Type(_) => 16,
            Ty::Param(_) => 17,
            Ty::Uint => 18,
        }
    }

    fn type_name(&self) -> String {
        match self {
            Ty::Dyn => "dyn".into(),
            Ty::Any => "google.protobuf.Any".into(),
            Ty::Error => "*error*".into(),
            Ty::Null => "null_type".into(),
            Ty::Bool => "bool".into(),
            Ty::Int => "int".into(),
            Ty::Uint => "uint".into(),
            Ty::Double => "double".into(),
            Ty::String => "string".into(),
            Ty::Bytes => "bytes".into(),
            Ty::Timestamp => "google.protobuf.Timestamp".into(),
            Ty::Duration => "google.protobuf.Duration".into(),
            Ty::List(_) => "list".into(),
            Ty::Map(..) => "map".into(),
            Ty::Type(_) => "type".into(),
            Ty::Param(n) | Ty::Opaque(n, _) => n.clone(),
        }
    }

    fn params(&self) -> Vec<&Ty> {
        match self {
            Ty::List(e) => vec![e],
            Ty::Map(k, v) => vec![k, v],
            Ty::Type(Some(t)) => vec![t],
            Ty::Opaque(_, ps) => ps.iter().collect(),
            _ => Vec::new(),
        }
    }

    fn with_params(&self, ps: Vec<Ty>) -> Ty {
        let mut it = ps.into_iter();
        match self {
            Ty::List(_) => Ty::List(Box::new(it.next().unwrap_or(Ty::Dyn))),
            Ty::Map(..) => {
                let k = it.next().unwrap_or(Ty::Dyn);
                Ty::Map(Box::new(k), Box::new(it.next().unwrap_or(Ty::Dyn)))
            }
            Ty::Type(Some(_)) => Ty::Type(it.next().map(Box::new)),
            Ty::Opaque(n, _) => Ty::Opaque(n.clone(), it.collect()),
            other => other.clone(),
        }
    }

    fn is_dyn(&self) -> bool {
        matches!(self, Ty::Dyn | Ty::Any)
    }

    fn is_dyn_or_error(&self) -> bool {
        self.is_dyn() || *self == Ty::Error
    }

    /// cel-go's `FormatCELType`, as error messages print a type.
    pub(crate) fn format(&self) -> String {
        match self {
            Ty::Any => "any".into(),
            Ty::Duration => "duration".into(),
            Ty::Error => "!error!".into(),
            Ty::Null => "null".into(),
            Ty::Timestamp => "timestamp".into(),
            Ty::Param(n) => n.clone(),
            _ => {
                let ps = self.params();
                if ps.is_empty() {
                    self.type_name()
                } else {
                    format!("{}({})", self.type_name(), ps.iter().map(|p| p.format()).collect::<Vec<_>>().join(", "))
                }
            }
        }
    }

    /// cel-go's `Type.String`, as `ast.OutputType()` prints.
    pub(crate) fn output_string(&self) -> String {
        let ps = self.params();
        if ps.is_empty() {
            self.type_name()
        } else {
            format!("{}({})", self.type_name(), ps.iter().map(|p| p.output_string()).collect::<Vec<_>>().join(", "))
        }
    }

    fn has_param(&self) -> bool {
        matches!(self, Ty::Param(_)) || self.params().iter().any(|p| p.has_param())
    }

    /// cel-go's `Type.IsExactType`.
    fn exact(&self, other: &Ty) -> bool {
        self == other
    }

    /// cel-go's `Type.defaultIsAssignableType`: whether `self` accepts `from`.
    fn accepts(&self, from: &Ty) -> bool {
        if self == from {
            return true;
        }
        let self_dyn = matches!(self, Ty::Dyn | Ty::Any | Ty::Param(_));
        if self_dyn && *from != Ty::Error {
            return true;
        }
        let (ps, fs) = (self.params(), from.params());
        if self.kind() != from.kind() || self.type_name() != from.type_name() || ps.len() != fs.len() {
            return false;
        }
        ps.iter().zip(fs).all(|(p, f)| p.accepts(f))
    }
}

/// The substitutions found so far (cel-go's `mapping`).
type Mapping = HashMap<String, Ty>;

fn find<'m>(m: &'m Mapping, t: &Ty) -> Option<&'m Ty> {
    match t {
        Ty::Param(n) => m.get(n),
        _ => None,
    }
}

fn substitute(m: &Mapping, t: &Ty, param_to_dyn: bool) -> Ty {
    if let Some(sub) = find(m, t) {
        return substitute(m, sub, param_to_dyn);
    }
    if param_to_dyn && matches!(t, Ty::Param(_)) {
        return Ty::Dyn;
    }
    match t {
        Ty::List(_) | Ty::Map(..) | Ty::Opaque(..) | Ty::Type(Some(_)) => {
            t.with_params(t.params().into_iter().map(|p| substitute(m, p, param_to_dyn)).collect())
        }
        _ => t.clone(),
    }
}

fn not_referenced_in(m: &Mapping, t: &Ty, within: &Ty) -> bool {
    if t.exact(within) {
        return false;
    }
    match within {
        Ty::Param(_) => match find(m, within) {
            None => true,
            Some(sub) => not_referenced_in(m, t, &sub.clone()),
        },
        Ty::Opaque(..) | Ty::List(_) | Ty::Map(..) | Ty::Type(_) => within.params().iter().all(|p| not_referenced_in(m, t, p)),
        _ => true,
    }
}

fn is_equal_or_less_specific(t1: &Ty, t2: &Ty) -> bool {
    if t1.is_dyn() || matches!(t1, Ty::Param(_)) {
        return true;
    }
    if t2.is_dyn() || matches!(t2, Ty::Param(_)) {
        return false;
    }
    if t1.kind() != t2.kind() {
        return false;
    }
    match (t1, t2) {
        (Ty::Opaque(n1, p1), Ty::Opaque(n2, p2)) => {
            n1 == n2 && p1.len() == p2.len() && p1.iter().zip(p2).all(|(a, b)| is_equal_or_less_specific(a, b))
        }
        (Ty::List(a), Ty::List(b)) => is_equal_or_less_specific(a, b),
        (Ty::Map(k1, v1), Ty::Map(k2, v2)) => is_equal_or_less_specific(k1, k2) && is_equal_or_less_specific(v1, v2),
        (Ty::Type(a), Ty::Type(b)) => match (a, b) {
            (Some(a), Some(b)) => is_equal_or_less_specific(a, b),
            _ => a.is_none(),
        },
        _ => t1.exact(t2),
    }
}

fn most_general(t1: &Ty, t2: &Ty) -> Ty {
    if is_equal_or_less_specific(t1, t2) { t1.clone() } else { t2.clone() }
}

fn is_valid_substitution(m: &mut Mapping, t1: &Ty, t2: &Ty) -> (bool, bool) {
    if t1.kind() == t2.kind() && t1.exact(t2) {
        return (true, true);
    }
    if let Some(sub) = find(m, t2).cloned() {
        if t1.kind() == sub.kind() && t1.exact(&sub) {
            return (true, true);
        }
        if internal_is_assignable(m, t1, &sub) {
            let new = most_general(t1, &sub);
            if not_referenced_in(m, t2, &new)
                && let Ty::Param(n) = t2
            {
                m.insert(n.clone(), new);
            }
            return (true, true);
        }
        return (false, true);
    }
    if not_referenced_in(m, t2, t1) {
        if let Ty::Param(n) = t2 {
            m.insert(n.clone(), t1.clone());
        }
        return (true, false);
    }
    (false, false)
}

fn is_legacy_nullable(t: &Ty) -> bool {
    matches!(t, Ty::Opaque(..) | Ty::Any | Ty::Duration | Ty::Timestamp)
}

fn internal_is_assignable(m: &mut Mapping, t1: &Ty, t2: &Ty) -> bool {
    if matches!(t2, Ty::Param(_)) {
        let (valid, has_sub) = is_valid_substitution(m, t1, t2);
        if valid {
            return true;
        }
        if has_sub {
            return false;
        }
    }
    if matches!(t1, Ty::Param(_)) {
        return is_valid_substitution(m, t2, t1).0;
    }
    if t1.is_dyn_or_error() || t2.is_dyn_or_error() {
        return true;
    }
    if *t1 == Ty::Null {
        return is_legacy_nullable(t2) || t2.accepts(&Ty::Null);
    }
    if *t2 == Ty::Null {
        return is_legacy_nullable(t1) || t1.accepts(&Ty::Null);
    }
    match t1 {
        Ty::Bool | Ty::Bytes | Ty::Double | Ty::Int | Ty::String | Ty::Uint | Ty::Any | Ty::Duration | Ty::Timestamp => t2.accepts(t1),
        Ty::Type(p1) => {
            let Ty::Type(p2) = t2 else { return false };
            match (p1, p2) {
                (Some(a), Some(b)) => {
                    if a.has_param() || b.has_param() {
                        internal_is_assignable(m, a, b)
                    } else {
                        true
                    }
                }
                (_, b) => b.is_none(),
            }
        }
        Ty::Opaque(..) | Ty::List(_) | Ty::Map(..) => {
            t1.kind() == t2.kind() && t1.type_name() == t2.type_name() && {
                let (a, b): (Vec<Ty>, Vec<Ty>) = (t1.params().into_iter().cloned().collect(), t2.params().into_iter().cloned().collect());
                internal_is_assignable_list(m, &a, &b)
            }
        }
        _ => false,
    }
}

fn internal_is_assignable_list(m: &mut Mapping, l1: &[Ty], l2: &[Ty]) -> bool {
    l1.len() == l2.len() && l1.iter().zip(l2).all(|(a, b)| internal_is_assignable(m, a, b))
}

/// Runs `f` against the mapping, keeping its substitutions only when it succeeds (cel-go's
/// `mapping.attempt`).
fn attempt(m: &mut Mapping, f: impl FnOnce(&mut Mapping) -> bool) -> bool {
    let saved = m.clone();
    let ok = f(m);
    if !ok {
        *m = saved;
    }
    ok
}

#[derive(Deserialize)]
struct JsonType {
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    params: Vec<JsonType>,
}

impl JsonType {
    fn to_ty(&self) -> Ty {
        let p = |i: usize| Box::new(self.params.get(i).map_or(Ty::Dyn, JsonType::to_ty));
        match self.kind.as_str() {
            "dyn" => Ty::Dyn,
            "any" => Ty::Any,
            "bool" => Ty::Bool,
            "bytes" => Ty::Bytes,
            "double" => Ty::Double,
            "duration" => Ty::Duration,
            "error" => Ty::Error,
            "int" => Ty::Int,
            "list" => Ty::List(p(0)),
            "map" => Ty::Map(p(0), p(1)),
            "null" => Ty::Null,
            "string" => Ty::String,
            "timestamp" => Ty::Timestamp,
            "type" => Ty::Type(self.params.first().map(|t| Box::new(t.to_ty()))),
            "param" => Ty::Param(self.name.clone()),
            "uint" => Ty::Uint,
            _ => Ty::Opaque(self.name.clone(), self.params.iter().map(JsonType::to_ty).collect()),
        }
    }
}

#[derive(Deserialize)]
struct JsonOverload {
    id: String,
    member: bool,
    args: Vec<JsonType>,
    result: JsonType,
    #[serde(default)]
    type_params: Vec<String>,
}

#[derive(Deserialize)]
struct JsonFunction {
    name: String,
    overloads: Vec<JsonOverload>,
}

#[derive(Deserialize)]
struct JsonIdent {
    name: String,
    #[serde(rename = "type")]
    ty: JsonType,
}

#[derive(Deserialize)]
struct JsonStdlib {
    functions: Vec<JsonFunction>,
    idents: Vec<JsonIdent>,
    variables: Vec<JsonIdent>,
    macros: Vec<String>,
}

struct Overload {
    member: bool,
    args: Vec<Ty>,
    result: Ty,
    type_params: Vec<String>,
}

struct Decls {
    functions: BTreeMap<String, Vec<Overload>>,
    idents: BTreeMap<String, Ty>,
    /// The "did you mean" catalog, in cel-go's order: variables, functions, types, macros, and
    /// the optional-types library's symbols with the option that enables them.
    catalog: Vec<(String, &'static str)>,
}

const STDLIB_JSON: &str = include_str!("cel_stdlib.json");

const OPTIONAL_SYMBOLS: [&str; 8] =
    ["optional", "optional_type", "optional.none", "optional.of", "optional.ofNonZeroValue", "optMap", "optFlatMap", "optSelect"];

fn decls() -> &'static Decls {
    static DECLS: OnceLock<Decls> = OnceLock::new();
    DECLS.get_or_init(|| {
        let raw: JsonStdlib = serde_json::from_str(STDLIB_JSON).unwrap_or(JsonStdlib {
            functions: Vec::new(),
            idents: Vec::new(),
            variables: Vec::new(),
            macros: Vec::new(),
        });
        let mut catalog: Vec<(String, &'static str)> = Vec::new();
        catalog.extend(raw.variables.iter().map(|v| (v.name.clone(), "")));
        catalog.extend(raw.functions.iter().map(|f| (f.name.clone(), "")));
        catalog.extend(raw.idents.iter().map(|v| (v.name.clone(), "")));
        catalog.extend(raw.macros.iter().map(|m| (m.clone(), "")));
        catalog.extend(OPTIONAL_SYMBOLS.iter().map(|s| (s.to_string(), "cel.OptionalTypes()")));
        let mut idents: BTreeMap<String, Ty> = raw.idents.iter().map(|i| (i.name.clone(), i.ty.to_ty())).collect();
        idents.extend(raw.variables.iter().map(|v| (v.name.clone(), v.ty.to_ty())));
        let functions = raw
            .functions
            .into_iter()
            .map(|f| {
                let overloads = f
                    .overloads
                    .into_iter()
                    .filter(|o| !cross_type_comparison(&o.id))
                    .map(|o| Overload {
                        member: o.member,
                        args: o.args.iter().map(JsonType::to_ty).collect(),
                        result: o.result.to_ty(),
                        type_params: o.type_params,
                    })
                    .collect();
                (f.name, overloads)
            })
            .collect();
        Decls { functions, idents, catalog }
    })
}

/// cel-go's checker filters the cross-type numeric comparison overloads (`less_int64_uint64`,
/// `greater_equals_double_int64`, ...) unless `CrossTypeNumericComparisons` is on, which
/// `NewCELEnv` does not enable: `1 < 2u` is a type error, though the runtime compares mixed
/// numbers.
fn cross_type_comparison(id: &str) -> bool {
    let Some(rest) = ["less_equals_", "greater_equals_", "less_", "greater_"].iter().find_map(|p| id.strip_prefix(p)) else {
        return false;
    };
    let kinds = ["int64", "uint64", "double"];
    let Some((a, b)) = kinds.iter().find_map(|k| rest.strip_prefix(k).and_then(|r| r.strip_prefix('_')).map(|r| (*k, r))) else {
        return false;
    };
    kinds.contains(&b) && a != b
}

/// cel-go's `EditDistance` (Damerau-Levenshtein over runes, with its early exits).
fn edit_distance(a: &str, b: &str) -> usize {
    let (ra, rb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (la, lb) = (ra.len(), rb.len());
    if la == 0 {
        return lb;
    }
    if lb == 0 {
        return la;
    }
    if la >= 16 && la * 2 >= lb * 3 {
        return la.saturating_sub(lb);
    }
    if lb >= 16 && lb * 2 >= la * 3 {
        return lb.saturating_sub(la);
    }
    if la * lb > 64 * 64 {
        return usize::MAX;
    }
    let threshold = la.max(lb) / 3;
    let mut d = vec![vec![0usize; lb + 1]; la + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=la {
        let mut row_min = d[i][0];
        for j in 1..=lb {
            let cost = usize::from(ra[i - 1] != rb[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ra[i - 1] == rb[j - 2] && ra[i - 2] == rb[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
            row_min = row_min.min(d[i][j]);
        }
        if row_min > threshold {
            return usize::MAX;
        }
    }
    d[la][lb]
}

type Symbol = (String, &'static str);

/// cel-go's `Catalog.Find`: the exact symbol, else the (at most two) closest by edit distance,
/// else the (at most two) shortest with `name` as a prefix.
fn find_symbols(name: &str) -> Vec<&'static Symbol> {
    let catalog = &decls().catalog;
    if name.is_empty() {
        return Vec::new();
    }
    if let Some(sym) = catalog.iter().rev().find(|(n, _)| n == name) {
        return vec![sym];
    }
    let has_dot = name.contains('.');
    let max_dist = if name.len() <= 3 {
        1
    } else if name.len() > 8 {
        name.len() / 3
    } else {
        2
    };
    let mut seen = std::collections::HashSet::new();
    let mut matches: Vec<(&Symbol, usize)> = Vec::new();
    for sym in catalog {
        if seen.contains(&sym.0) || sym.0.contains('.') != has_dot {
            continue;
        }
        seen.insert(sym.0.clone());
        let dist = edit_distance(name, &sym.0);
        if dist <= max_dist {
            matches.push((sym, dist));
        }
    }
    let mut best: Vec<&Symbol> = match matches.iter().map(|m| m.1).min() {
        Some(min) => matches.iter().filter(|m| m.1 == min).map(|m| m.0).collect(),
        None => Vec::new(),
    };
    if best.is_empty() && name.len() >= 2 {
        let mut seen = std::collections::HashSet::new();
        best = catalog.iter().filter(|s| s.0.contains('.') == has_dot && s.0.starts_with(name) && seen.insert(s.0.clone())).collect();
    }
    best.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    best.truncate(2);
    best
}

/// cel-go's `formatSuggestionSuffix`.
fn suggestion_suffix(name: &str, syms: &[&Symbol]) -> String {
    match syms {
        [] => String::new(),
        [one] if one.0 == name => {
            if one.1.is_empty() {
                String::new()
            } else {
                format!(" (enable with `{}`)", one.1)
            }
        }
        [one] if one.1.is_empty() => format!(" (did you mean '{}'?)", one.0),
        [one] => format!(" (did you mean '{}'?, enable with `{}`)", one.0, one.1),
        [a, b, ..] => format!(" (did you mean '{}' or '{}'?)", a.0, b.0),
    }
}

/// One error at a byte offset of the source.
struct Issue {
    offset: usize,
    message: String,
}

struct Checker<'p> {
    program: &'p Program,
    mapping: Mapping,
    types: HashMap<u64, Ty>,
    scopes: Vec<HashMap<String, Ty>>,
    var_counter: usize,
    issues: Vec<Issue>,
}

impl Checker<'_> {
    fn offset(&self, id: u64) -> usize {
        self.program.source_info().offset_for(id).map_or(0, |(start, _)| start as usize)
    }

    fn report(&mut self, id: u64, message: String) {
        let offset = self.offset(id);
        self.issues.push(Issue { offset, message });
    }

    fn undeclared(&mut self, id: u64, name: &str) {
        let syms = find_symbols(name);
        self.report(id, format!("undeclared reference to '{name}'{}", suggestion_suffix(name, &syms)));
    }

    /// cel-go's `hasDeclaredPrefix`.
    fn has_declared_prefix(&self, parts: &[String]) -> bool {
        (1..=parts.len()).any(|i| self.lookup_ident(&parts[..i].join(".")).is_some())
    }

    /// cel-go's `checkUndeclaredReference`: reports `name` only when the catalog knows something
    /// like it.
    fn check_undeclared_reference(&mut self, id: u64, name: &str) -> bool {
        let syms = find_symbols(name);
        if syms.is_empty() {
            return false;
        }
        self.report(id, format!("undeclared reference to '{name}'{}", suggestion_suffix(name, &syms)));
        true
    }

    fn set(&mut self, id: u64, t: Ty) {
        self.types.insert(id, t);
    }

    fn get(&self, id: u64) -> Ty {
        self.types.get(&id).cloned().unwrap_or(Ty::Error)
    }

    fn new_var(&mut self) -> Ty {
        let t = Ty::Param(format!("_var{}", self.var_counter));
        self.var_counter += 1;
        t
    }

    fn is_assignable(&mut self, t1: &Ty, t2: &Ty) -> bool {
        attempt(&mut self.mapping, |m| internal_is_assignable(m, t1, t2))
    }

    fn is_assignable_list(&mut self, l1: &[Ty], l2: &[Ty]) -> bool {
        attempt(&mut self.mapping, |m| internal_is_assignable_list(m, l1, l2))
    }

    fn lookup_ident(&self, name: &str) -> Option<Ty> {
        for scope in self.scopes.iter().rev() {
            if let Some(t) = scope.get(name) {
                return Some(t.clone());
            }
        }
        decls().idents.get(name).cloned()
    }

    fn check(&mut self, e: &IdedExpr) {
        match &e.expr {
            Expr::Literal(lit) => {
                let t = match lit {
                    LiteralValue::Boolean(_) => Ty::Bool,
                    LiteralValue::Bytes(_) => Ty::Bytes,
                    LiteralValue::Double(_) => Ty::Double,
                    LiteralValue::Int(_) => Ty::Int,
                    LiteralValue::Null => Ty::Null,
                    LiteralValue::String(_) => Ty::String,
                    LiteralValue::UInt(_) => Ty::Uint,
                };
                self.set(e.id, t);
            }
            Expr::Ident(name) => match self.lookup_ident(name) {
                Some(t) => self.set(e.id, t),
                None => {
                    self.set(e.id, Ty::Error);
                    self.undeclared(e.id, name);
                }
            },
            Expr::Select(sel) => self.check_select(e.id, e, sel),
            Expr::Call(_) => self.check_call(e),
            Expr::List(list) => {
                let mut elems: Option<Ty> = None;
                for el in &list.elements {
                    self.check(el);
                    let t = self.get(el.id);
                    elems = Some(self.join_types(elems, t));
                }
                let elems = elems.unwrap_or_else(|| self.new_var());
                self.set(e.id, Ty::List(Box::new(elems)));
            }
            Expr::Map(map) => {
                let (mut kt, mut vt): (Option<Ty>, Option<Ty>) = (None, None);
                for entry in &map.entries {
                    match &entry.expr {
                        EntryExpr::MapEntry(me) => {
                            self.check(&me.key);
                            let k = self.get(me.key.id);
                            kt = Some(self.join_types(kt, k));
                            self.check(&me.value);
                            let v = self.get(me.value.id);
                            vt = Some(self.join_types(vt, v));
                        }
                        EntryExpr::StructField(f) => self.check(&f.value),
                    }
                }
                let (k, v) = match (kt, vt) {
                    (Some(k), Some(v)) => (k, v),
                    _ => (self.new_var(), self.new_var()),
                };
                self.set(e.id, Ty::Map(Box::new(k), Box::new(v)));
            }
            Expr::Struct(s) => {
                self.set(e.id, Ty::Error);
                self.undeclared(e.id, &s.type_name);
            }
            Expr::Comprehension(_) => self.check_comprehension(e),
            Expr::Unspecified => self.set(e.id, Ty::Error),
        }
    }

    /// cel-go's `joinTypes` with heterogeneous aggregate literals allowed: mismatches widen to
    /// dyn.
    fn join_types(&mut self, previous: Option<Ty>, current: Ty) -> Ty {
        let Some(previous) = previous else { return current };
        if self.is_assignable(&previous, &current) { most_general(&previous, &current) } else { Ty::Dyn }
    }

    fn check_select(&mut self, id: u64, e: &IdedExpr, sel: &cel::common::ast::SelectExpr) {
        // A qualified name (`a.b.c`) may itself be a declared identifier.
        if !sel.test
            && let Some(segments) = qualified_name(e)
        {
            if let Some(t) = self.lookup_ident(&segments.join(".")) {
                self.set(id, t);
                return;
            }
            if segments.len() > 1
                && !self.has_declared_prefix(&segments[..segments.len() - 1])
                && self.check_undeclared_reference(id, &segments.join("."))
            {
                self.set(id, Ty::Error);
                return;
            }
        }
        self.check(&sel.operand);
        let operand = substitute(&self.mapping, &self.get(sel.operand.id), false);
        let operand = match operand {
            Ty::Opaque(ref n, ref ps) if n == "optional_type" && !ps.is_empty() => ps[0].clone(),
            other => other,
        };
        let mut result = match &operand {
            Ty::Map(_, v) => (**v).clone(),
            Ty::Param(_) => {
                self.is_assignable(&Ty::Dyn, &operand);
                Ty::Dyn
            }
            other => {
                if !other.is_dyn_or_error() {
                    self.report(id, format!("type '{}' does not support field selection", other.format()));
                }
                Ty::Dyn
            }
        };
        if sel.test {
            result = Ty::Bool;
        }
        let t = substitute(&self.mapping, &result, false);
        self.set(id, t);
    }

    fn check_call(&mut self, e: &IdedExpr) {
        let Expr::Call(call) = &e.expr else { return };
        for arg in &call.args {
            self.check(arg);
        }
        let Some(target) = &call.target else {
            if !decls().functions.contains_key(&call.func_name) {
                self.undeclared(e.id, &call.func_name);
                self.set(e.id, Ty::Error);
                return;
            }
            self.resolve(e, &call.func_name, None, &call.args);
            return;
        };
        if let Some(prefix) = qualified_name(target) {
            let qualified = format!("{}.{}", prefix.join("."), call.func_name);
            if decls().functions.contains_key(&qualified) {
                self.resolve(e, &qualified, None, &call.args);
                return;
            }
            if !self.has_declared_prefix(&prefix) && self.check_undeclared_reference(e.id, &qualified) {
                self.set(e.id, Ty::Error);
                return;
            }
        }
        self.check(target);
        if decls().functions.contains_key(&call.func_name) {
            self.resolve(e, &call.func_name, Some(target), &call.args);
            return;
        }
        self.set(e.id, Ty::Error);
        self.undeclared(e.id, &call.func_name);
    }

    fn resolve(&mut self, e: &IdedExpr, name: &str, target: Option<&IdedExpr>, args: &[IdedExpr]) {
        let mut arg_types: Vec<Ty> = Vec::new();
        if let Some(t) = target {
            arg_types.push(self.get(t.id));
        }
        arg_types.extend(args.iter().map(|a| self.get(a.id)));
        let overloads = decls().functions.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let mut result: Option<Ty> = None;
        for o in overloads {
            if target.is_none() == o.member {
                continue;
            }
            if name == "_&&_" || name == "_||_" {
                let mut failed = false;
                for (i, t) in arg_types.iter().enumerate() {
                    if !self.is_assignable(t, &Ty::Bool) {
                        let arg_id = args.get(i).map_or(e.id, |a| a.id);
                        self.report(arg_id, format!("expected type 'bool' but found '{}'", t.format()));
                        failed = true;
                    }
                }
                self.set(e.id, if failed { Ty::Error } else { Ty::Bool });
                return;
            }
            let mut params = o.args.clone();
            let mut res = o.result.clone();
            if !o.type_params.is_empty() {
                let mut subs = Mapping::new();
                for tp in &o.type_params {
                    let v = self.new_var();
                    subs.insert(tp.clone(), v);
                }
                params = params.iter().map(|p| substitute(&subs, p, false)).collect();
                res = substitute(&subs, &res, false);
            }
            if self.is_assignable_list(&arg_types, &params) {
                let fn_result = substitute(&self.mapping, &res, false);
                result = Some(match result {
                    None => fn_result,
                    Some(r) if !r.is_dyn() && !fn_result.exact(&r) => Ty::Dyn,
                    Some(r) => r,
                });
            }
        }
        match result {
            Some(r) => self.set(e.id, r),
            None => {
                let shown: Vec<String> = arg_types.iter().map(|t| substitute(&self.mapping, t, true).format()).collect();
                let signature = if target.is_some() {
                    format!("{}.({})", shown.first().cloned().unwrap_or_default(), shown.get(1..).unwrap_or(&[]).join(", "))
                } else {
                    format!("({})", shown.join(", "))
                };
                self.report(e.id, format!("found no matching overload for '{name}' applied to '{signature}'"));
                self.set(e.id, Ty::Error);
            }
        }
    }

    fn check_comprehension(&mut self, e: &IdedExpr) {
        let Expr::Comprehension(comp) = &e.expr else { return };
        self.check(&comp.iter_range);
        self.check(&comp.accu_init);
        let range = substitute(&self.mapping, &self.get(comp.iter_range.id), false);
        let accu = self.get(comp.accu_init.id);
        self.scopes.push(HashMap::from([(comp.accu_var.clone(), accu.clone())]));
        let (var, var2) = match &range {
            Ty::List(elem) => match comp.iter_var2 {
                Some(_) => (Ty::Int, Some((**elem).clone())),
                None => ((**elem).clone(), None),
            },
            Ty::Map(k, v) => ((**k).clone(), comp.iter_var2.as_ref().map(|_| (**v).clone())),
            Ty::Dyn | Ty::Error | Ty::Param(_) => {
                self.is_assignable(&Ty::Dyn, &range);
                (Ty::Dyn, comp.iter_var2.as_ref().map(|_| Ty::Dyn))
            }
            other => {
                self.report(
                    comp.iter_range.id,
                    format!("expression of type '{}' cannot be range of a comprehension (must be list, map, or dynamic)", other.format()),
                );
                (Ty::Error, comp.iter_var2.as_ref().map(|_| Ty::Error))
            }
        };
        let mut scope = HashMap::from([(comp.iter_var.clone(), var)]);
        if let (Some(name), Some(t)) = (&comp.iter_var2, var2) {
            scope.insert(name.clone(), t);
        }
        self.scopes.push(scope);
        self.check(&comp.loop_cond);
        self.assert_type(&comp.loop_cond, &Ty::Bool);
        self.check(&comp.loop_step);
        self.assert_type(&comp.loop_step, &accu);
        self.scopes.pop();
        self.check(&comp.result);
        self.scopes.pop();
        let t = substitute(&self.mapping, &self.get(comp.result.id), false);
        self.set(e.id, t);
    }

    fn assert_type(&mut self, e: &IdedExpr, t: &Ty) {
        let got = self.get(e.id);
        if !self.is_assignable(t, &got) {
            self.report(e.id, format!("expected type '{}' but found '{}'", t.format(), got.format()));
        }
    }
}

/// The dotted name an identifier or a chain of field selections on one spells.
fn qualified_name(e: &IdedExpr) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    let mut cur = e;
    loop {
        match &cur.expr {
            Expr::Ident(name) => {
                segments.push(name.clone());
                segments.reverse();
                return Some(segments);
            }
            Expr::Select(s) if !s.test => {
                segments.push(s.field.clone());
                cur = &s.operand;
            }
            _ => return None,
        }
    }
}

/// One line of cel-go's error display: `ERROR: <input>:L:C: msg`, then the source line and a
/// caret under the column (`．` and `＾` for multi-byte runes).
fn display(source: &str, line: usize, col: usize, message: &str) -> String {
    let mut out = format!("ERROR: <input>:{line}:{}: {message}", col + 1);
    if let Some(snippet) = source.split('\n').nth(line.saturating_sub(1))
        && line > 0
        && snippet.chars().count() <= 16384
    {
        let snippet = snippet.replace('\t', " ");
        out.push_str("\n | ");
        out.push_str(&snippet);
        out.push_str("\n | ");
        let mut chars = snippet.chars();
        for _ in 0..col {
            match chars.next() {
                Some(c) if c.len_utf8() > 1 => out.push('\u{ff0e}'),
                Some(_) => out.push('.'),
                None => break,
            }
        }
        match chars.next() {
            Some(c) if c.len_utf8() > 1 => out.push('\u{ff3e}'),
            _ => out.push('^'),
        }
    }
    out
}

/// The 1-based line and 0-based rune column of a byte offset.
fn line_col(source: &str, offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut line_start = 0;
    for (i, c) in source.char_indices() {
        if i >= offset {
            break;
        }
        if c == '\n' {
            line += 1;
            line_start = i + 1;
        }
    }
    let end = offset.min(source.len());
    let col = source.get(line_start..end).map_or(0, |s| s.chars().count());
    (line, col)
}

/// cel-go's `Errors.ToDisplayString`: sorted by position, at most 100.
fn render(source: &str, mut errs: Vec<(usize, usize, String)>) -> String {
    errs.sort_by_key(|e| (e.0, e.1));
    let total = errs.len();
    let mut lines: Vec<String> = errs.iter().take(100).map(|(l, c, m)| display(source, *l, *c, m)).collect();
    if total > 100 {
        lines.push(format!("{} more errors were truncated", total - 100));
    }
    lines.join("\n")
}

/// The outcome of compiling a match expression.
pub(crate) struct Checked {
    pub(crate) program: Program,
    #[cfg_attr(not(test), allow(dead_code))]
    /// The result type, as cel-go's `ast.OutputType().String()` prints it.
    pub(crate) output_type: String,
}

/// Parses and type-checks `source` as cel-go's `env.Compile` does; the error is its
/// `issues.Err()` text.
pub(crate) fn compile(source: &str) -> Result<Checked, String> {
    let program = match Program::compile(source) {
        Ok(p) => p,
        // cel-go reports an empty expression at column 0, without a snippet.
        Err(errs) if source.is_empty() => {
            let msg = errs.errors.first().map(|e| e.msg.clone()).unwrap_or_default();
            return Err(format!("ERROR: <input>:1:0: {msg}"));
        }
        Err(errs) => {
            let list = errs
                .errors
                .iter()
                .map(|e| {
                    let line = usize::try_from(e.pos.0).unwrap_or(1);
                    let col = usize::try_from(e.pos.1).unwrap_or(1).saturating_sub(1);
                    (line, col, e.msg.clone())
                })
                .collect();
            return Err(render(source, list));
        }
    };
    let mut checker = Checker {
        program: &program,
        mapping: Mapping::new(),
        types: HashMap::new(),
        scopes: Vec::new(),
        var_counter: 0,
        issues: Vec::new(),
    };
    checker.check(program.expression());
    if !checker.issues.is_empty() {
        let list = checker
            .issues
            .iter()
            .map(|i| {
                let (l, c) = line_col(source, i.offset);
                (l, c, i.message.clone())
            })
            .collect();
        return Err(render(source, list));
    }
    let root = checker.get(program.expression().id);
    let output_type = substitute(&checker.mapping, &root, true).output_string();
    Ok(Checked { program, output_type })
}
