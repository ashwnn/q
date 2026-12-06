//! Risky client-side patterns found by static inspection. Minified bundles are skipped on purpose:
//! rules written for source match poorly on minified output and reshuffle on every deploy. The rules
//! run on original sources recovered from public source maps, unminified first-party scripts and inline
//! scripts, and report one finding per rule (count bucket and files), never per occurrence.
use super::jscollect::{bucket, collected, is_ident, slice, Collected, Origin, Source};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub struct JsLint;

impl Scanner for JsLint {
    fn name(&self) -> &'static str {
        "jslint"
    }
    fn description(&self) -> &'static str {
        "risky client-side patterns (DOM XSS sinks, postMessage without origin check) in readable sources"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        Ok(analyze(&c))
    }
}

const TAINT: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "document.referrer",
    "document.URL",
    "document.cookie",
    "window.name",
    "URLSearchParams",
    "searchParams",
    ".data",
];
const SENSITIVE: &[&str] = &["token", "jwt", "auth", "session", "secret", "password"];

/// (rule, tainted): `tainted` = attacker-influenced input appears in the same statement.
pub fn lint(text: &str) -> Vec<(&'static str, bool)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let stmt = |i: usize| -> &str {
        let line_start = text[..i].rfind(['\n', ';']).map(|x| x + 1).unwrap_or(0);
        let end = text[i..]
            .find([';', '\n'])
            .map(|x| i + x)
            .unwrap_or(text.len());
        slice(
            text,
            line_start.max(i.saturating_sub(200)),
            end.min(i + 300),
        )
    };
    let tainted = |i: usize| TAINT.iter().any(|t| stmt(i).contains(t));
    let after = |i: usize| -> &str { slice(text, i, i + 300).trim_start() };
    let literal_only = |rhs: &str| -> bool {
        let Some(q) = rhs.chars().next().filter(|c| "\"'`".contains(*c)) else {
            return false;
        };
        match rhs[1..].find(q) {
            Some(e) => {
                let tail = rhs[e + 2..].trim_start();
                !rhs[1..e + 1].contains("${")
                    && (tail.is_empty() || tail.starts_with([';', ')', ',', '\n', '}']))
            }
            None => false,
        }
    };
    let call = |name: &str| -> Vec<usize> {
        text.match_indices(name)
            .filter(|(i, _)| *i == 0 || !(is_ident(b[i - 1]) || b[i - 1] == b'.'))
            .map(|(i, _)| i)
            .collect()
    };
    for i in call("eval(") {
        if !literal_only(after(i + 5)) {
            out.push(("eval", tainted(i)));
        }
    }
    for (i, _) in text.match_indices("new Function(") {
        out.push(("eval", tainted(i)));
    }
    for name in ["setTimeout(", "setInterval("] {
        for (i, _) in text.match_indices(name) {
            if after(i + name.len()).starts_with(['"', '\'']) {
                out.push(("eval", tainted(i)));
            }
        }
    }
    for prop in [".innerHTML", ".outerHTML"] {
        for (i, _) in text.match_indices(prop) {
            let r = after(i + prop.len());
            let rhs = r
                .strip_prefix("+=")
                .or_else(|| r.strip_prefix('=').filter(|x| !x.starts_with('=')));
            if rhs.is_some_and(|x| !literal_only(x.trim_start())) {
                out.push(("html-sink", tainted(i)));
            }
        }
    }
    for name in [
        "insertAdjacentHTML(",
        "document.write(",
        "document.writeln(",
    ] {
        for (i, _) in text.match_indices(name) {
            out.push(("html-sink", tainted(i)));
        }
    }
    for name in ["dangerouslySetInnerHTML", "v-html=", "bypassSecurityTrust"] {
        for (i, _) in text.match_indices(name) {
            out.push(("framework-html-sink", tainted(i)));
        }
    }
    for pat in [
        "addEventListener(\"message\"",
        "addEventListener('message'",
        "onmessage =",
    ] {
        for (i, _) in text.match_indices(pat) {
            let lead = slice(text, i.saturating_sub(12), i);
            if lead.contains("self.")
                || lead.contains("port")
                || lead.contains("orker.")
                || lead.contains("ocket.")
                || lead.contains("channel.")
            {
                continue;
            }
            let rest = slice(text, i + pat.len(), i + pat.len() + 3000);
            let arg = rest.trim_start_matches([',', ' ', '\n', '\t']);
            let id_len = arg
                .bytes()
                .take_while(|c| is_ident(*c) || *c == b'.')
                .count();
            let named = id_len > 0
                && !matches!(&arg[..id_len], "function" | "async")
                && arg[id_len..]
                    .trim_start()
                    .starts_with([')', ',', ';', '\n']);
            let body = match rest.find('{') {
                // Handler passed by name: look for an origin check anywhere in the file.
                Some(_) if named => text,
                Some(o) => {
                    let mut depth = 0;
                    let mut end = rest.len();
                    for (k, ch) in rest.bytes().enumerate().skip(o) {
                        match ch {
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    end = k;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    slice(rest, o, end)
                }
                None => text,
            };
            if !body.contains(".origin") && !body.contains(".source ") {
                out.push(("postmessage-no-origin", true));
            }
        }
    }
    for (i, _) in text.match_indices(".postMessage(") {
        let s = stmt(i + 1);
        let s = s.replace(' ', "");
        if s.contains(",\"*\")") || s.contains(",'*')") {
            out.push(("postmessage-wildcard", false));
        }
    }
    for name in [
        "location.href =",
        "location.href=",
        "location.assign(",
        "location.replace(",
        "window.open(",
    ] {
        for (i, _) in text.match_indices(name) {
            let st = stmt(i);
            if [
                "searchParams",
                "URLSearchParams",
                "location.search",
                "location.hash",
            ]
            .iter()
            .any(|t| st.contains(t))
            {
                out.push(("open-redirect", true));
            }
        }
    }
    for name in ["localStorage.setItem(", "sessionStorage.setItem("] {
        for (i, _) in text.match_indices(name) {
            let a = after(i + name.len());
            let key = a.split(',').next().unwrap_or("").to_ascii_lowercase();
            if key.starts_with(['"', '\'', '`']) && SENSITIVE.iter().any(|w| key.contains(w)) {
                out.push(("token-in-storage", false));
            }
        }
    }
    for (i, _) in text.match_indices("Math.random()") {
        let l = stmt(i).to_ascii_lowercase();
        if ["token", "nonce", "secret", "password", "csrf", "sessionid"]
            .iter()
            .any(|w| l.contains(w))
        {
            out.push(("insecure-random", false));
        }
    }
    out
}

fn readable(s: &Source) -> bool {
    !s.vendor && (s.origin == Origin::Map || !s.minified)
}

const TITLES: &[(&str, &str, Severity)] = &[
    (
        "eval",
        "dynamic code execution (eval, new Function, string timers)",
        Severity::Low,
    ),
    (
        "html-sink",
        "HTML sink with dynamic input (innerHTML, document.write)",
        Severity::Low,
    ),
    (
        "framework-html-sink",
        "framework raw-HTML escape hatch in use",
        Severity::Info,
    ),
    (
        "postmessage-no-origin",
        "message event handler without an origin check",
        Severity::Medium,
    ),
    (
        "postmessage-wildcard",
        "postMessage sent with target origin *",
        Severity::Low,
    ),
    (
        "open-redirect",
        "navigation target taken from the URL",
        Severity::Medium,
    ),
    (
        "token-in-storage",
        "credential stored in web storage",
        Severity::Low,
    ),
    (
        "insecure-random",
        "Math.random used for a security value",
        Severity::Low,
    ),
];

pub fn analyze(c: &Collected) -> Vec<Finding> {
    let mut hits: BTreeMap<&str, (usize, bool, BTreeSet<&str>)> = BTreeMap::new();
    for s in c.sources.iter().filter(|s| readable(s)) {
        for (rule, tainted) in lint(&s.text) {
            let e = hits.entry(rule).or_default();
            e.0 += 1;
            e.1 |= tainted;
            e.2.insert(&s.name);
        }
    }
    hits.into_iter()
        .map(|(rule, (n, tainted, files))| {
            let (_, title, base) = TITLES.iter().find(|t| t.0 == rule).unwrap();
            let sev = if tainted && matches!(rule, "eval" | "html-sink" | "framework-html-sink") {
                Severity::Medium
            } else {
                *base
            };
            Finding::new(format!("lint:{rule}"), sev, *title)
                .with("count", bucket(n))
                .with("tainted_input", tainted)
                .with("files", files.into_iter().take(3).collect::<Vec<_>>())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    fn rules(t: &str) -> Vec<&'static str> {
        lint(t).into_iter().map(|x| x.0).collect()
    }

    #[test]
    fn sinks() {
        assert_eq!(lint("el.innerHTML = location.hash;"), [("html-sink", true)]);
        assert_eq!(lint("el.innerHTML = render(x);"), [("html-sink", false)]);
        assert!(lint(
            "el.innerHTML = '<b>ok</b>';\nif (a.innerHTML === b) {}\nel.innerHTML = \"\";"
        )
        .is_empty());
        assert_eq!(
            rules("eval(src); medieval(x); eval('1'); setTimeout('go()', 1); new Function(a)"),
            ["eval", "eval", "eval"]
        );
        assert_eq!(
            rules("location.href = new URLSearchParams(location.search).get('next');"),
            ["open-redirect"]
        );
        assert_eq!(
            rules("localStorage.setItem('theme', t); sessionStorage.setItem(\"jwtToken\", t)"),
            ["token-in-storage"]
        );
        assert_eq!(
            rules("const csrfToken = Math.random().toString(36); const x = Math.random();"),
            ["insecure-random"]
        );
    }

    #[test]
    fn post_message() {
        let bad = "window.addEventListener('message', (e) => { run(e.data); });";
        let good = "window.addEventListener(\"message\", function (e) { if (e.origin !== o) return; run(e.data); });";
        let named = "window.addEventListener('message', onMsg);\nfunction onMsg(e) { if (e.origin === o) run(e.data) }";
        assert_eq!(rules(bad), ["postmessage-no-origin"]);
        assert!(rules(good).is_empty() && rules(named).is_empty());
        assert!(rules("self.onmessage = (e) => work(e.data)").is_empty());
        assert_eq!(
            rules("parent.postMessage(msg, '*'); w.postMessage(msg, origin)"),
            ["postmessage-wildcard"]
        );
    }

    #[test]
    fn only_readable_sources_and_one_finding_per_rule() {
        let c = fixture::deploy_a();
        let f = analyze(&c);
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "lint:eval",
                "lint:html-sink",
                "lint:postmessage-no-origin",
                "lint:postmessage-wildcard",
                "lint:token-in-storage"
            ]
        );
        let html = &f[1];
        assert_eq!(html.severity, Severity::Medium);
        // The minified bundle also assigns innerHTML; only the map source is reported.
        assert_eq!(
            html.evidence["files"],
            serde_json::json!(["app/src/widget.ts"])
        );
        assert_eq!(html.evidence["count"], "1");
        assert_eq!(f, analyze(&fixture::deploy_b()));
    }
}
