//! The `{{ }}` language, ported from strut's `src/expr.ts` rule for rule: it
//! evaluates while it parses, so the first error found is the same one.
//! `tests/conformance.json` holds what strut itself answers.
//!
//! Two things strut can do and this refuses: read a JavaScript built-in as a
//! value (`x.toString`), and take half of a character (`"😀"[0]`).

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use crate::val::{self, Map, Val, is_space, join};

type Res<T> = Result<T, ExprError>;

/// Never holds a value from the run, only names the workflow wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExprError(pub String);

impl ExprError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What one config may cost to resolve. Nested `map`s multiply, so counting
/// work is what bounds both time and memory.
pub(crate) struct Budget {
    left: Cell<usize>,
    depth: Cell<usize>,
}

const MAX_WORK: usize = 2_000_000;
const MAX_DEPTH: usize = 64;

impl Budget {
    pub(crate) fn new() -> Self {
        Self {
            left: Cell::new(MAX_WORK),
            depth: Cell::new(0),
        }
    }

    pub(crate) fn spend(&self, n: usize) -> Res<()> {
        let left = self.left.get().checked_sub(n);
        self.left
            .set(left.ok_or_else(|| ExprError::new("Expression does too much work"))?);
        Ok(())
    }

    /// Copying 16 bytes costs about what one token does.
    pub(crate) fn spend_bytes(&self, n: usize) -> Res<()> {
        self.spend(n / 16 + 1)
    }

    fn nested<T>(&self, f: impl FnOnce() -> Res<T>) -> Res<T> {
        let depth = self.depth.get();
        if depth >= MAX_DEPTH {
            return Err(ExprError::new("Expression is nested too deeply"));
        }
        self.depth.set(depth + 1);
        let out = f();
        self.depth.set(depth);
        out
    }
}

/// The names an expression can read.
pub(crate) enum Scope<'a> {
    Root(&'a HashMap<String, Val>),
    Bind(&'a str, Val, &'a Scope<'a>),
}

impl Scope<'_> {
    fn get(&self, name: &str) -> Option<&Val> {
        match self {
            Scope::Root(vars) => vars.get(name),
            Scope::Bind(n, v, _) if *n == name => Some(v),
            Scope::Bind(_, _, up) => up.get(name),
        }
    }
}

// ── Tokens ─────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum T {
    Number,
    String,
    Ident,
    Op,
    Dot,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Question,
    OptionalDot,
    Colon,
    Not,
    Comma,
    Arrow,
    Eof,
}

impl T {
    fn name(self) -> &'static str {
        match self {
            T::Number => "number",
            T::String => "string",
            T::Ident => "ident",
            T::Op => "op",
            T::Dot => "dot",
            T::LBracket => "lbracket",
            T::RBracket => "rbracket",
            T::LParen => "lparen",
            T::RParen => "rparen",
            T::Question => "question",
            T::OptionalDot => "optionalDot",
            T::Colon => "colon",
            T::Not => "not",
            T::Comma => "comma",
            T::Arrow => "arrow",
            T::Eof => "eof",
        }
    }
}

struct Token {
    ty: T,
    text: Arc<str>,
}

/// In the order they are tried: a longer one before its own beginning.
const SYMBOLS: &[(&str, T)] = &[
    ("=>", T::Arrow),
    ("===", T::Op),
    ("!==", T::Op),
    ("==", T::Op),
    ("!=", T::Op),
    ("<=", T::Op),
    (">=", T::Op),
    ("&&", T::Op),
    ("||", T::Op),
    ("??", T::Op),
    ("<", T::Op),
    (">", T::Op),
    ("+", T::Op),
    ("-", T::Op),
    ("*", T::Op),
    ("/", T::Op),
    ("%", T::Op),
    (".", T::Dot),
    ("[", T::LBracket),
    ("]", T::RBracket),
    ("(", T::LParen),
    (")", T::RParen),
    ("?.", T::OptionalDot),
    ("?", T::Question),
    (":", T::Colon),
    ("!", T::Not),
    (",", T::Comma),
];

fn tokenize(input: &str) -> Res<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut rest = input;
    while let Some(c) = rest.chars().next() {
        if is_space(c) {
            rest = &rest[c.len_utf8()..];
        } else if c == '\'' || c == '"' {
            // As in strut: a missing end quote is allowed, and `\n` is an n.
            let mut text = String::new();
            let mut chars = rest[1..].chars();
            while let Some(ch) = chars.next().filter(|ch| *ch != c) {
                if ch == '\\' {
                    text.extend(chars.next());
                } else {
                    text.push(ch);
                }
            }
            rest = chars.as_str();
            tokens.push(Token {
                ty: T::String,
                text: text.into(),
            });
        } else if let Some((s, ty)) = SYMBOLS.iter().find(|(s, _)| rest.starts_with(s)) {
            rest = &rest[s.len()..];
            tokens.push(Token {
                ty: *ty,
                text: (*s).into(),
            });
        } else {
            let (ty, part): (T, fn(char) -> bool) = match c {
                '0'..='9' => (T::Number, |c| c.is_ascii_digit() || c == '.'),
                'a'..='z' | 'A'..='Z' | '_' | '$' => (T::Ident, is_ident),
                _ => {
                    return Err(ExprError::new(format!(
                        "Unexpected character '{c}' in expression"
                    )));
                }
            };
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            tokens.push(Token {
                ty,
                text: rest[..end].into(),
            });
            rest = &rest[end..];
        }
    }
    Ok(tokens)
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// JavaScript's `parseFloat` over digits and dots: `1.2.3` is 1.2.
fn parse_float(s: &str) -> f64 {
    let mut dots = 0;
    let end = s.find(|c| {
        dots += usize::from(c == '.');
        dots == 2
    });
    s[..end.unwrap_or(s.len())].parse().unwrap_or(f64::NAN)
}

// ── Array methods ──────────────────────────────────────────────────────────

const METHODS: &[&str] = &["map", "filter", "find", "join", "includes", "slice"];

const METHODS_HINT: &str = "supported on arrays: map, filter, find, join, includes, slice \
(single-param arrow lambdas only, e.g. items.map(x => x.ref_id))";

const MISSING_HINT: &str = "read what may be missing with ?. (a?.b), default it with ?? \
(a?.b ?? 0), or guard it (a ? a.b : 0 — the branch not taken is never evaluated)";

enum Arg<'a> {
    Val(Val),
    Lambda(&'a str, &'a [Token]),
}

/// `null` or `undefined`, for an error about a value that is missing.
fn missing(v: &Val) -> &'static str {
    if matches!(v, Val::Null) {
        "null"
    } else {
        "undefined"
    }
}

// ── Parser and evaluator in one ────────────────────────────────────────────

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    /// Above 0: parse without evaluating, as in the branch not taken.
    skip: usize,
    /// Set at load: also parse lambda bodies and check method names, which a
    /// run would only reach with something in the list.
    checking: bool,
    scope: &'a Scope<'a>,
    budget: &'a Budget,
}

fn parse(
    tokens: &[Token],
    scope: &Scope<'_>,
    budget: &Budget,
    skip: usize,
    checking: bool,
) -> Res<Val> {
    let mut p = Parser {
        tokens,
        pos: 0,
        skip,
        checking,
        scope,
        budget,
    };
    let out = p.ternary()?;
    match p.peek() {
        (T::Eof, _) => Ok(out),
        (_, text) => Err(ExprError::new(format!(
            "Unexpected token '{text}' after expression"
        ))),
    }
}

impl<'a> Parser<'a> {
    fn at(&self, pos: usize) -> (T, &'a str) {
        self.tokens
            .get(pos)
            .map_or((T::Eof, ""), |t| (t.ty, &t.text))
    }

    fn peek(&self) -> (T, &'a str) {
        self.at(self.pos)
    }

    fn eat(&mut self, ty: T) -> bool {
        let yes = self.peek().0 == ty;
        self.pos += usize::from(yes);
        yes
    }

    /// Takes the next operator if it is one of these.
    fn eat_op(&mut self, ops: &[&str]) -> Option<&'a str> {
        let (ty, text) = self.peek();
        let yes = ty == T::Op && ops.contains(&text);
        self.pos += usize::from(yes);
        yes.then_some(text)
    }

    fn expect(&mut self, want: T) -> Res<&'a str> {
        let (ty, text) = self.peek();
        if ty != want {
            return Err(ExprError::new(format!(
                "Expected {} but got {} ('{text}')",
                want.name(),
                ty.name()
            )));
        }
        self.pos += 1;
        Ok(text)
    }

    fn skipping(&mut self, part: fn(&mut Self) -> Res<Val>) -> Res<()> {
        self.skip += 1;
        let out = part(self);
        self.skip -= 1;
        out.map(drop)
    }

    fn ternary(&mut self) -> Res<Val> {
        let budget = self.budget;
        budget.nested(|| {
            let cond = self.nullish()?;
            if !self.eat(T::Question) {
                return Ok(cond);
            }
            if cond.truthy() {
                let then = self.ternary()?;
                self.expect(T::Colon)?;
                self.skipping(Self::ternary)?;
                return Ok(then);
            }
            self.skipping(Self::ternary)?;
            self.expect(T::Colon)?;
            self.ternary()
        })
    }

    /// A chain of one short-circuit operator. `settled`: the left side
    /// decides, so the right side is parsed and not evaluated.
    fn chain(
        &mut self,
        op: &str,
        part: fn(&mut Self) -> Res<Val>,
        settled: fn(&Val) -> bool,
    ) -> Res<Val> {
        let mut left = part(self)?;
        while self.eat_op(&[op]).is_some() {
            if settled(&left) {
                self.skipping(part)?;
            } else {
                left = part(self)?;
            }
        }
        Ok(left)
    }

    fn nullish(&mut self) -> Res<Val> {
        self.chain("??", Self::or, |v| !v.is_nullish())
    }

    fn or(&mut self) -> Res<Val> {
        self.chain("||", Self::and, Val::truthy)
    }

    fn and(&mut self) -> Res<Val> {
        self.chain("&&", Self::equality, |v| !v.truthy())
    }

    fn equality(&mut self) -> Res<Val> {
        let mut left = self.comparison()?;
        while let Some(op) = self.eat_op(&["===", "!==", "==", "!="]) {
            let right = self.comparison()?;
            let same = if op.len() == 3 {
                left.strict_eq(&right, self.budget)?
            } else {
                left.loose_eq(&right, self.budget)?
            };
            left = Val::Bool(same != op.starts_with('!'));
        }
        Ok(left)
    }

    fn comparison(&mut self) -> Res<Val> {
        let mut left = self.additive()?;
        while let Some(op) = self.eat_op(&["<", "<=", ">", ">="]) {
            let right = self.additive()?;
            let b = self.budget;
            let order = match (left.to_primitive(b)?, right.to_primitive(b)?) {
                (Val::Str(x), Val::Str(y)) => {
                    b.spend_bytes(x.len().min(y.len()))?;
                    Some(x.encode_utf16().cmp(y.encode_utf16()))
                }
                (x, y) => x.to_num(b)?.partial_cmp(&y.to_num(b)?),
            };
            // No order at all (NaN) makes every comparison false.
            left = Val::Bool(order.is_some_and(|o| match op {
                "<" => o.is_lt(),
                "<=" => o.is_le(),
                ">" => o.is_gt(),
                _ => o.is_ge(),
            }));
        }
        Ok(left)
    }

    fn additive(&mut self) -> Res<Val> {
        let mut left = self.multiplicative()?;
        while let Some(op) = self.eat_op(&["+", "-"]) {
            let right = self.multiplicative()?;
            let b = self.budget;
            left = if op == "-" {
                Val::Num(left.to_num(b)? - right.to_num(b)?)
            } else {
                let (x, y) = (left.to_primitive(b)?, right.to_primitive(b)?);
                if matches!(x, Val::Str(_)) || matches!(y, Val::Str(_)) {
                    let (x, y) = (x.to_text(b)?, y.to_text(b)?);
                    b.spend_bytes(x.len() + y.len())?;
                    Val::Str(format!("{x}{y}").into())
                } else {
                    Val::Num(x.to_num(b)? + y.to_num(b)?)
                }
            };
        }
        Ok(left)
    }

    fn multiplicative(&mut self) -> Res<Val> {
        let mut left = self.unary()?;
        while let Some(op) = self.eat_op(&["*", "/", "%"]) {
            let right = self.unary()?;
            let (x, y) = (left.to_num(self.budget)?, right.to_num(self.budget)?);
            left = Val::Num(match op {
                "*" => x * y,
                "/" => x / y,
                _ => x % y,
            });
        }
        Ok(left)
    }

    fn unary(&mut self) -> Res<Val> {
        let budget = self.budget;
        if self.eat(T::Not) {
            let v = budget.nested(|| self.unary())?;
            return Ok(Val::Bool(!v.truthy()));
        }
        if self.eat_op(&["-"]).is_some() {
            let v = budget.nested(|| self.unary())?;
            return Ok(Val::Num(-v.to_num(budget)?));
        }
        self.access()
    }

    /// Finds where a lambda's body ends, without evaluating it: its parameter
    /// has no value yet.
    fn lambda(&mut self) -> Res<Arg<'a>> {
        let param = self.expect(T::Ident)?;
        self.expect(T::Arrow)?;
        let start = self.pos;
        let mut depth = 0i32;
        loop {
            match self.peek().0 {
                T::Eof => {
                    return Err(ExprError::new(format!(
                        "Unterminated lambda body for parameter '{param}'"
                    )));
                }
                T::Comma | T::RParen if depth == 0 => break,
                T::LParen | T::LBracket => depth += 1,
                T::RParen | T::RBracket => depth -= 1,
                _ => {}
            }
            self.pos += 1;
            self.budget.spend(1)?;
        }
        let body = &self.tokens[start..self.pos];
        if body.is_empty() {
            return Err(ExprError::new(format!(
                "Empty lambda body for parameter '{param}'"
            )));
        }
        if self.checking {
            let (scope, budget) = (self.scope, self.budget);
            budget.nested(|| parse(body, scope, budget, 1, true))?;
        }
        Ok(Arg::Lambda(param, body))
    }

    fn call_args(&mut self) -> Res<Vec<Arg<'a>>> {
        self.expect(T::LParen)?;
        let mut args = Vec::new();
        while self.peek().0 != T::RParen {
            args.push(
                if self.peek().0 == T::Ident && self.at(self.pos + 1).0 == T::Arrow {
                    self.lambda()?
                } else {
                    Arg::Val(self.ternary()?)
                },
            );
            if !self.eat(T::Comma) {
                break;
            }
        }
        self.expect(T::RParen)?;
        Ok(args)
    }

    fn call(&self, obj: &Val, method: &str, args: &[Arg<'a>]) -> Res<Val> {
        if obj.is_nullish() {
            return Err(ExprError::new(format!(
                "Cannot call method '{method}' of {} — {MISSING_HINT}",
                missing(obj)
            )));
        }
        let Val::Arr(items) = obj else {
            return Err(ExprError::new(format!(
                "Cannot call '{method}' on {} — methods are {METHODS_HINT}",
                obj.type_of()
            )));
        };
        let budget = self.budget;
        budget.spend(items.len())?;

        let each = |el: &Val| -> Res<Val> {
            let Some(Arg::Lambda(param, body)) = args.first() else {
                unreachable!("checked before the first item")
            };
            let scope = Scope::Bind(param, el.clone(), self.scope);
            budget.nested(|| parse(body, &scope, budget, 0, false))
        };
        let plain = |i: usize| match args.get(i) {
            Some(Arg::Val(v)) => v.clone(),
            _ => Val::Undef,
        };
        match method {
            "map" | "filter" | "find" if !matches!(args.first(), Some(Arg::Lambda(..))) => {
                return Err(ExprError::new(format!(
                    "{method}() requires a lambda argument, e.g. items.{method}(x => x.name)"
                )));
            }
            "join" | "includes" | "slice" if args.iter().any(|a| matches!(a, Arg::Lambda(..))) => {
                return Err(ExprError::new(format!(
                    "{method}() does not take a lambda argument"
                )));
            }
            _ => {}
        }
        Ok(match method {
            "map" => Val::Arr(Arc::new(items.iter().map(each).collect::<Res<_>>()?)),
            "filter" => {
                let mut out = Vec::new();
                for el in items.iter() {
                    if each(el)?.truthy() {
                        out.push(el.clone());
                    }
                }
                Val::Arr(Arc::new(out))
            }
            "find" => {
                for el in items.iter() {
                    if each(el)?.truthy() {
                        return Ok(el.clone());
                    }
                }
                Val::Undef
            }
            "join" => {
                let sep = match plain(0) {
                    Val::Undef => ",".into(),
                    v => v.to_text(budget)?,
                };
                Val::Str(join(items, &sep, budget)?.into())
            }
            "includes" => {
                let want = plain(0);
                let nan = |v: &Val| matches!(v, Val::Num(n) if n.is_nan());
                for el in items.iter() {
                    if (nan(el) && nan(&want)) || el.strict_eq(&want, budget)? {
                        return Ok(Val::Bool(true));
                    }
                }
                Val::Bool(false)
            }
            "slice" => {
                let len = items.len() as f64;
                let place = |v: Val| -> Res<usize> {
                    let n = v.to_num(budget)?;
                    let n = if n.is_nan() { 0.0 } else { n.trunc() };
                    let n = if n < 0.0 { n + len } else { n };
                    Ok(n.clamp(0.0, len) as usize)
                };
                let from = place(plain(0))?;
                let to = match plain(1) {
                    Val::Undef => items.len(),
                    v => place(v)?,
                };
                Val::Arr(Arc::new(items.get(from..to).unwrap_or_default().to_vec()))
            }
            _ => return Err(unknown_method(method)),
        })
    }

    fn access(&mut self) -> Res<Val> {
        let mut obj = self.primary()?;
        loop {
            let (ty, _) = self.peek();
            match ty {
                T::Dot | T::OptionalDot => {
                    self.pos += 1;
                    let prop = self.expect(T::Ident)?;
                    let absent = ty == T::OptionalDot && obj.is_nullish();
                    if self.peek().0 == T::LParen {
                        if self.checking && !METHODS.contains(&prop) {
                            return Err(unknown_method(prop));
                        }
                        let args = self.call_args()?;
                        obj = if self.skip > 0 || absent {
                            Val::Undef
                        } else {
                            self.call(&obj, prop, &args)?
                        };
                    } else if self.skip > 0 || absent {
                        obj = Val::Undef;
                    } else if obj.is_nullish() {
                        return Err(ExprError::new(format!(
                            "Cannot access property '{prop}' of {} — {MISSING_HINT}",
                            missing(&obj)
                        )));
                    } else {
                        obj = obj.get(prop, self.budget)?;
                    }
                }
                T::LBracket => {
                    self.pos += 1;
                    let key = self.ternary()?;
                    self.expect(T::RBracket)?;
                    if self.skip > 0 {
                        obj = Val::Undef;
                    } else if obj.is_nullish() {
                        return Err(ExprError::new(format!(
                            "Cannot index into {} — {MISSING_HINT}",
                            missing(&obj)
                        )));
                    } else {
                        obj = obj.get(&key.to_text(self.budget)?, self.budget)?;
                    }
                }
                _ => return Ok(obj),
            }
        }
    }

    fn primary(&mut self) -> Res<Val> {
        self.budget.spend(1)?;
        let (ty, text) = self.peek();
        self.pos += 1;
        Ok(match (ty, text) {
            (T::Number, _) => Val::Num(parse_float(text)),
            (T::String, _) => Val::Str(self.tokens[self.pos - 1].text.clone()),
            (T::Ident, "true") => Val::Bool(true),
            (T::Ident, "false") => Val::Bool(false),
            (T::Ident, "null") => Val::Null,
            (T::Ident, "undefined") => Val::Undef,
            (T::Ident, _) if self.skip > 0 => Val::Undef,
            (T::Ident, _) => match self.scope.get(text) {
                Some(v) => v.clone(),
                None if val::OBJECT.contains(&text) => return Err(val::built_in(text)),
                None => {
                    return Err(ExprError::new(format!("Undefined reference '{text}'")));
                }
            },
            (T::LParen, _) => {
                let v = self.ternary()?;
                self.expect(T::RParen)?;
                v
            }
            _ => {
                return Err(ExprError::new(format!(
                    "Unexpected token '{text}' ({})",
                    ty.name()
                )));
            }
        })
    }
}

fn unknown_method(name: &str) -> ExprError {
    ExprError::new(format!("Unknown method '{name}' — {METHODS_HINT}"))
}

// ── Templates ──────────────────────────────────────────────────────────────

pub(crate) fn evaluate(expr: &str, scope: &Scope<'_>, budget: &Budget) -> Res<Val> {
    let expr = expr.trim_matches(is_space);
    if expr.is_empty() {
        return Err(ExprError::new("Empty expression"));
    }
    parse(&tokenize(expr)?, scope, budget, 0, false)
}

/// Checks an expression's syntax and gives the names it reads.
pub(crate) fn roots(expr: &str) -> Res<BTreeSet<String>> {
    let tokens = tokenize(expr.trim_matches(is_space))?;
    if tokens.is_empty() {
        return Err(ExprError::new("Empty expression"));
    }
    parse(
        &tokens,
        &Scope::Root(&HashMap::new()),
        &Budget::new(),
        1,
        true,
    )?;
    let mut bound = BTreeSet::new();
    let mut out = BTreeSet::new();
    for (i, t) in tokens.iter().enumerate().filter(|(_, t)| t.ty == T::Ident) {
        let name: &str = &t.text;
        if tokens.get(i + 1).is_some_and(|n| n.ty == T::Arrow) {
            bound.insert(name);
        } else if (i == 0 || !matches!(tokens[i - 1].ty, T::Dot | T::OptionalDot))
            && !matches!(name, "true" | "false" | "null" | "undefined")
            && !bound.contains(name)
        {
            out.insert(name.to_string());
        }
    }
    Ok(out)
}

/// The next `{{ expr }}` at or after `from`: where it starts, its expression,
/// and where it ends. Like strut's regex, it never spans a line.
fn next_template(s: &str, from: usize) -> Option<(usize, &str, usize)> {
    let mut at = from;
    loop {
        let start = at + s[at..].find("{{")?;
        let body = start + 2;
        let end = body + s[body..].find("}}")?;
        if !s[body..end].contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
            return Some((start, &s[body..end], end + 2));
        }
        at = start + 1;
    }
}

pub(crate) fn has_templates(s: &str) -> bool {
    next_template(s, 0).is_some()
}

/// The one expression a whole value is, if it is just that: then the value
/// keeps its type instead of turning into text.
fn whole(s: &str) -> Option<&str> {
    let t = s.trim_matches(is_space);
    let expr = t.strip_prefix("{{")?.strip_suffix("}}")?;
    (!t[2..].contains("{{")).then_some(expr)
}

/// Every expression in a string, as `resolve` would evaluate them.
pub(crate) fn expressions(s: &str) -> Vec<&str> {
    if !has_templates(s) {
        return Vec::new();
    }
    if let Some(expr) = whole(s) {
        return vec![expr];
    }
    let mut out = Vec::new();
    let mut at = 0;
    while let Some((_, expr, end)) = next_template(s, at) {
        out.push(expr);
        at = end;
    }
    out
}

fn resolve_text(s: &str, scope: &Scope<'_>, b: &Budget) -> Res<Val> {
    if let Some(expr) = whole(s) {
        return evaluate(expr, scope, b);
    }
    let mut out = String::new();
    let mut at = 0;
    while let Some((start, expr, end)) = next_template(s, at) {
        out.push_str(&s[at..start]);
        push_text(&evaluate(expr, scope, b)?, &mut out, b)?;
        at = end;
    }
    out.push_str(&s[at..]);
    Ok(Val::Str(out.into()))
}

/// A value inside other text: nothing for a missing one, JSON for an object.
pub(crate) fn push_text(v: &Val, out: &mut String, b: &Budget) -> Res<()> {
    match v {
        Val::Undef | Val::Null => Ok(()),
        Val::Arr(_) | Val::Obj(_) => v.stringify(out, b),
        v => {
            let text = v.to_text(b)?;
            out.push_str(&text);
            b.spend_bytes(text.len())
        }
    }
}

/// A copy of a config with every template in it resolved.
pub(crate) fn resolve(config: &Val, scope: &Scope<'_>, b: &Budget) -> Res<Val> {
    Ok(match config {
        Val::Str(s) if has_templates(s) => resolve_text(s, scope, b)?,
        Val::Arr(a) => Val::Arr(Arc::new(
            a.iter().map(|v| resolve(v, scope, b)).collect::<Res<_>>()?,
        )),
        // strut takes these for a schema or a workflow and leaves them alone.
        Val::Obj(o)
            if o.get("_def").is_some() || (o.get("name").is_some() && o.get("steps").is_some()) =>
        {
            config.clone()
        }
        Val::Obj(o) => Val::Obj(Arc::new(
            o.iter()
                .map(|(k, v)| Ok((k.clone(), resolve(v, scope, b)?)))
                .collect::<Res<Map>>()?,
        )),
        v => v.clone(),
    })
}
