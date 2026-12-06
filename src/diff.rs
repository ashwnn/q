//! Diff two finding sets and render the compact report an agent reads.
use crate::finding::Finding;
use crate::store::Set;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Default)]
pub struct Diff {
    pub new: Vec<Finding>,
    pub resolved: Vec<Finding>,
    /// (before, after)
    pub changed: Vec<(Finding, Finding)>,
    pub unchanged: usize,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.new.is_empty() && self.resolved.is_empty() && self.changed.is_empty()
    }

    /// Keep only findings the predicate accepts; counts of unchanged findings are untouched.
    pub fn filter(mut self, keep: impl Fn(&Finding) -> bool) -> Diff {
        self.new.retain(&keep);
        self.resolved.retain(&keep);
        self.changed.retain(|(a, b)| keep(a) || keep(b));
        self
    }
}

fn rank(
    f: &Finding,
) -> (
    std::cmp::Reverse<crate::finding::Severity>,
    &str,
    &str,
    &str,
) {
    (std::cmp::Reverse(f.severity), &f.target, &f.scanner, &f.key)
}

/// `skipped` = (scanner, target) pairs that did not run; their old findings are not reported as resolved.
pub fn compute(old: &Set, new: &Set, skipped: &BTreeSet<(String, String)>) -> Diff {
    let mut d = Diff::default();
    for (id, f) in new {
        match old.get(id) {
            None => d.new.push(f.clone()),
            Some(o) if o.digest() != f.digest() => d.changed.push((o.clone(), f.clone())),
            Some(_) => d.unchanged += 1,
        }
    }
    for (id, f) in old {
        if !new.contains_key(id) && !skipped.contains(&(f.scanner.clone(), f.target.clone())) {
            d.resolved.push(f.clone());
        }
    }
    d.new.sort_by(|a, b| rank(a).cmp(&rank(b)));
    d.resolved.sort_by(|a, b| rank(a).cmp(&rank(b)));
    d.changed.sort_by(|a, b| rank(&a.1).cmp(&rank(&b.1)));
    d
}

fn compact(v: &Map<String, Value>) -> String {
    if v.is_empty() {
        return String::new();
    }
    let s = Value::Object(v.clone()).to_string();
    if s.chars().count() <= 300 {
        return format!(" {s}");
    }
    format!(" {}…", s.chars().take(299).collect::<String>())
}

fn changed_fields(a: &Finding, b: &Finding) -> Map<String, Value> {
    let mut out = Map::new();
    if a.severity != b.severity {
        out.insert(
            "severity".into(),
            json!([a.severity.as_str(), b.severity.as_str()]),
        );
    }
    if a.title != b.title {
        out.insert("title".into(), json!([a.title, b.title]));
    }
    let keys: BTreeSet<&String> = a.evidence.keys().chain(b.evidence.keys()).collect();
    for k in keys {
        let (x, y) = (a.evidence.get(k), b.evidence.get(k));
        if x != y {
            out.insert(k.clone(), json!([x, y]));
        }
    }
    out
}

fn line(f: &Finding, ev: &Map<String, Value>) -> String {
    format!(
        "- [{}] {} {}: {} `{}`{}",
        f.severity.as_str(),
        f.target,
        f.scanner,
        f.title,
        f.id,
        compact(ev)
    )
}

pub fn render_md(d: &Diff, errors: &[String], first_run: bool) -> String {
    if d.is_empty() && errors.is_empty() {
        return format!("q: no changes ({} findings unchanged)\n", d.unchanged);
    }
    let head = if first_run {
        "baseline (first run)"
    } else {
        "diff vs previous run"
    };
    let mut l = vec![
        format!("# q {head}"),
        format!(
            "+{} new, ~{} changed, -{} resolved, ={} unchanged",
            d.new.len(),
            d.changed.len(),
            d.resolved.len(),
            d.unchanged
        ),
        String::new(),
    ];
    if !d.new.is_empty() {
        l.push("## New".into());
        l.extend(d.new.iter().map(|f| line(f, &f.evidence)));
        l.push(String::new());
    }
    if !d.changed.is_empty() {
        l.push("## Changed".into());
        l.extend(
            d.changed
                .iter()
                .map(|(a, b)| line(b, &changed_fields(a, b))),
        );
        l.push(String::new());
    }
    if !d.resolved.is_empty() {
        l.push("## Resolved".into());
        l.extend(d.resolved.iter().map(|f| line(f, &Map::new())));
        l.push(String::new());
    }
    if !errors.is_empty() {
        l.push("## Scanner errors".into());
        l.extend(errors.iter().map(|e| format!("- {e}")));
        l.push(String::new());
    }
    l.join("\n")
}

pub fn to_json(d: &Diff, errors: &[String]) -> Value {
    json!({
        "new": d.new,
        "changed": d.changed.iter().map(|(a, b)| json!({"id": b.id, "before": a, "after": b})).collect::<Vec<_>>(),
        "resolved": d.resolved,
        "unchanged": d.unchanged,
        "errors": errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn f(key: &str, sev: Severity, v: i64) -> Finding {
        Finding::new(key, sev, key.to_uppercase())
            .with("v", v)
            .seal("s", "t")
    }
    fn set(fs: &[Finding]) -> Set {
        fs.iter().map(|f| (f.id.clone(), f.clone())).collect()
    }

    #[test]
    fn new_changed_resolved() {
        let old = set(&[f("a", Severity::Low, 1), f("b", Severity::High, 1)]);
        let new = set(&[f("a", Severity::Low, 2), f("c", Severity::Critical, 1)]);
        let d = compute(&old, &new, &BTreeSet::new());
        assert_eq!(d.new[0].key, "c");
        assert_eq!(d.resolved[0].key, "b");
        assert_eq!(d.changed.len(), 1);
        assert!(render_md(&d, &[], false).contains(r#"{"v":[1,2]}"#));
    }

    #[test]
    fn skipped_scanner_is_not_resolved() {
        let old = set(&[f("a", Severity::Low, 1)]);
        let skipped = BTreeSet::from([("s".to_string(), "t".to_string())]);
        assert!(compute(&old, &Set::new(), &skipped).is_empty());
    }

    #[test]
    fn no_change_is_one_line() {
        let s = set(&[f("a", Severity::Low, 1)]);
        assert_eq!(
            render_md(&compute(&s, &s, &BTreeSet::new()), &[], false),
            "q: no changes (1 findings unchanged)\n"
        );
    }
}
