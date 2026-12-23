//! Loads a workflow: the part of strut's YAML we run. Anything else is
//! refused here, so nothing in a signed file is quietly left out.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use crate::expr::{self, Budget, Scope};
use crate::val::{Map, Val, is_space};
use crate::{core_steps, yaml};

const MAX_YAML: usize = 256 * 1024;
const MAX_STEPS: usize = 100;

#[derive(Debug)]
pub struct Workflow {
    pub name: String,
    pub(crate) params: Val,
    pub(crate) steps: Vec<StepDef>,
}

#[derive(Debug)]
pub(crate) struct StepDef {
    pub id: String,
    pub call: Call,
    /// Places in `Workflow::steps`.
    pub depends: Vec<usize>,
    /// Every step that is over before this one starts.
    pub upstream: Vec<usize>,
    pub when: Option<bool>,
}

/// A step type and its config, templates unresolved.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub kind: String,
    pub config: Val,
    /// What a `foreach` runs for each item.
    pub body: Option<Arc<Call>>,
}

impl Workflow {
    /// Every step type it uses, those inside a `foreach` too.
    pub fn step_types(&self) -> BTreeSet<&str> {
        let bodies = self.steps.iter().filter_map(|s| s.call.body.as_deref());
        let all = self.steps.iter().map(|s| &s.call).chain(bodies);
        all.map(|c| c.kind.as_str()).collect()
    }
}

fn object<'a>(v: &'a Val, what: &str) -> Result<&'a Map, String> {
    match v {
        Val::Obj(o) => Ok(o),
        _ => Err(format!("{what} must be a mapping")),
    }
}

/// Refuses fields we don't know.
fn only(o: &Map, allowed: &[&str], what: &str) -> Result<(), String> {
    match o.iter().find(|(k, _)| !allowed.contains(&&***k)) {
        Some((k, _)) => Err(format!("{what}: `{k}` is not supported")),
        None => Ok(()),
    }
}

/// A field, with null read as not there, as strut does.
fn field<'a>(o: &'a Map, key: &str) -> Option<&'a Val> {
    o.get(key).filter(|v| !v.is_nullish())
}

pub(crate) fn load(text: &str, known: &dyn Fn(&str) -> bool) -> Result<Workflow, String> {
    if text.len() > MAX_YAML {
        return Err("The workflow is too large".into());
    }
    let doc = yaml::parse(text)?;
    let doc = object(&doc, "A workflow")?;
    only(doc, &["name", "params", "steps"], "The workflow")?;

    let name = match doc.get("name") {
        Some(Val::Str(s)) if !s.is_empty() => s.to_string(),
        _ => return Err("The workflow needs a `name`".into()),
    };
    let params = match field(doc, "params") {
        None => Val::Obj(Arc::default()),
        Some(v) => {
            object(v, "`params`")?;
            resolve_params(v, v)
        }
    };
    let Some(Val::Arr(raw)) = doc.get("steps") else {
        return Err("`steps` must be a list".into());
    };
    if raw.is_empty() || raw.len() > MAX_STEPS {
        return Err(format!("A workflow has 1 to {MAX_STEPS} steps"));
    }

    let mut index = HashMap::new();
    let mut fields = Vec::new();
    for (i, s) in raw.iter().enumerate() {
        let s = object(s, &format!("Step {}", i + 1))?;
        let id = step_id(s.get("id")).map_err(|e| format!("Step {}: {e}", i + 1))?;
        if index.insert(id.to_string(), i).is_some() {
            return Err(format!("Two steps are named `{id}`"));
        }
        fields.push((id.to_string(), s));
    }

    let mut steps = Vec::new();
    for (i, (id, s)) in fields.into_iter().enumerate() {
        let at = |e: String| format!("Step `{id}`: {e}");
        only(s, &["id", "type", "config", "depends", "when"], "it").map_err(at)?;
        let depends = depends(field(s, "depends"), i, &index).map_err(at)?;
        let when = match field(s, "when") {
            None => None,
            Some(Val::Bool(_)) if depends.is_empty() => {
                return Err(at("`when` needs a step to depend on".into()));
            }
            Some(Val::Bool(b)) => Some(*b),
            Some(_) => return Err(at("`when` must be true or false".into())),
        };
        let call = call(s, known, true).map_err(at)?;
        steps.push(StepDef {
            id,
            call,
            depends,
            upstream: Vec::new(),
            when,
        });
    }

    for i in 0..steps.len() {
        let upstream = upstream(&steps, i)?;
        let mut names: BTreeSet<&str> = upstream.iter().map(|d| steps[*d].id.as_str()).collect();
        names.extend(["input", "params", "$runId"]);
        check_call(&steps[i].call, &names).map_err(|e| format!("Step `{}`: {e}", steps[i].id))?;
        steps[i].upstream = upstream;
    }
    Ok(Workflow {
        name,
        params,
        steps,
    })
}

/// A name a template can read, and that hides nothing it already could.
fn step_id(v: Option<&Val>) -> Result<&str, String> {
    let Some(Val::Str(id)) = v else {
        return Err("it needs an `id`".into());
    };
    let ok = id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && id.len() <= 64;
    if !ok {
        return Err(format!("`{id}` must be letters, digits and _"));
    }
    if matches!(&**id, "input" | "params" | "__proto__") {
        return Err(format!("`{id}` can't be a step's name"));
    }
    Ok(id)
}

fn depends(
    v: Option<&Val>,
    i: usize,
    index: &HashMap<String, usize>,
) -> Result<Vec<usize>, String> {
    let find = |v: &Val| match v {
        Val::Str(s) => index
            .get(&**s)
            .copied()
            .ok_or_else(|| format!("it depends on `{s}`, which is not a step")),
        _ => Err("`depends` must be a step's id or a list of them".into()),
    };
    match v {
        None => Ok(i.checked_sub(1).into_iter().collect()),
        Some(Val::Arr(a)) => a.iter().map(find).collect(),
        Some(v) => Ok(vec![find(v)?]),
    }
}

/// Everything a step waits for, however far back. A cycle would never start.
fn upstream(steps: &[StepDef], i: usize) -> Result<Vec<usize>, String> {
    let mut seen = BTreeSet::new();
    let mut todo = steps[i].depends.clone();
    while let Some(d) = todo.pop() {
        if d == i {
            return Err(format!("Step `{}` waits for itself", steps[i].id));
        }
        if seen.insert(d) {
            todo.extend(&steps[d].depends);
        }
    }
    Ok(seen.into_iter().collect())
}

fn call(s: &Map, known: &dyn Fn(&str) -> bool, top: bool) -> Result<Call, String> {
    let Some(Val::Str(kind)) = s.get("type") else {
        return Err("it needs a `type`".into());
    };
    if !known(kind) {
        return Err(format!("the step type `{kind}` is not supported"));
    }
    if !top && &**kind == "foreach" {
        return Err("a `foreach` inside a `foreach` is not supported".into());
    }
    let config = field(s, "config")
        .cloned()
        .unwrap_or_else(|| Val::Obj(Arc::default()));
    let o = object(&config, "`config`")?;
    if let Some(allowed) = core_steps::fields(kind) {
        only(o, allowed, kind)?;
    }
    let body = if &**kind == "foreach" {
        if field(o, "items").is_none() {
            return Err("foreach needs `items`".into());
        }
        let body = field(o, "body").ok_or("foreach needs a `body`")?;
        let body = object(body, "`body`")?;
        only(body, &["id", "type", "config"], "`body`")?;
        Some(Arc::new(call(body, known, false)?))
    } else {
        None
    };
    Ok(Call {
        kind: kind.to_string(),
        config,
        body,
    })
}

/// Checks every template in a step, and a core step's config where nothing
/// in it waits for the run.
fn check_call(call: &Call, names: &BTreeSet<&str>) -> Result<(), String> {
    let Val::Obj(config) = &call.config else {
        return Ok(());
    };
    let mut templates = false;
    for (_, v) in config
        .iter()
        .filter(|(k, _)| call.body.is_none() || &***k != "body")
    {
        templates |= check_value(v, names)?;
    }
    // Spelled out, so whoever signs the workflow sees whose values it reads.
    if call.kind == "state/get"
        && let Some(w) = field(config, "workflow")
        && !matches!(w, Val::Str(s) if core_steps::is_workflow_name(s))
    {
        return Err("state/get: `workflow` must be a workflow's name, not a template".into());
    }
    if !templates {
        core_steps::check(&call.kind, config)?;
    }
    if let Some(body) = &call.body {
        let mut names = names.clone();
        names.extend(["$current", "$index"]);
        check_call(body, &names).map_err(|e| format!("body: {e}"))?;
    }
    Ok(())
}

fn check_value(v: &Val, names: &BTreeSet<&str>) -> Result<bool, String> {
    let mut found = false;
    match v {
        Val::Str(s) => {
            for e in expr::expressions(s) {
                found = true;
                let shown = e.trim_matches(is_space);
                let roots = expr::roots(e).map_err(|err| format!("in {{{{ {shown} }}}}: {err}"))?;
                if let Some(r) = roots.iter().find(|r| !names.contains(r.as_str())) {
                    return Err(format!(
                        "{{{{ {shown} }}}} reads `{r}`, which is not ready when this step runs"
                    ));
                }
            }
        }
        Val::Arr(a) => {
            for v in a.iter() {
                found |= check_value(v, names)?;
            }
        }
        Val::Obj(o) => {
            for (_, v) in o.iter() {
                found |= check_value(v, names)?;
            }
        }
        _ => {}
    }
    Ok(found)
}

/// Fills `{{ params.x }}` inside another param, once, at load. As in strut,
/// one that can't be filled stays as it is written.
fn resolve_params(v: &Val, params: &Val) -> Val {
    match v {
        Val::Str(s) => Val::Str(resolve_param_text(s, params).into()),
        Val::Arr(a) => Val::Arr(Arc::new(
            a.iter().map(|v| resolve_params(v, params)).collect(),
        )),
        Val::Obj(o) => Val::Obj(Arc::new(
            o.iter()
                .map(|(k, v)| (k.clone(), resolve_params(v, params)))
                .collect(),
        )),
        v => v.clone(),
    }
}

fn resolve_param_text(s: &str, params: &Val) -> String {
    let vars = HashMap::from([("params".to_string(), params.clone())]);
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        let filled = param_ref(&rest[start..]).and_then(|(expr, len)| {
            let b = Budget::new();
            let v = expr::evaluate(expr, &Scope::Root(&vars), &b).ok()?;
            let mut text = String::new();
            expr::push_text(&v, &mut text, &b).ok()?;
            (!matches!(v, Val::Undef)).then_some((text, len))
        });
        // Not one to fill: step over a single brace, since `{{{` may hold one.
        let (text, len) = filled.unwrap_or_else(|| ("{".into(), 1));
        out.push_str(&rest[..start]);
        out.push_str(&text);
        rest = &rest[start + len..];
    }
    out + rest
}

/// Reads `{{ params.a[0].b }}` at the start of `s`: the expression, and the
/// length of the whole template.
fn param_ref(s: &str) -> Option<(&str, usize)> {
    let inner = s.strip_prefix("{{")?.trim_start_matches(is_space);
    let mut rest = inner.strip_prefix("params")?;
    let mut parts = 0;
    loop {
        if let Some(r) = rest.strip_prefix('.') {
            let end = r
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(r.len());
            if end == 0 {
                return None;
            }
            rest = &r[end..];
        } else if let Some(r) = rest.strip_prefix('[') {
            let end = r.find(']').filter(|end| *end > 0)?;
            rest = &r[end + 1..];
        } else {
            break;
        }
        parts += 1;
    }
    let expr = &inner[..inner.len() - rest.len()];
    let after = rest.trim_start_matches(is_space).strip_prefix("}}")?;
    (parts > 0).then_some((expr, s.len() - after.len()))
}
