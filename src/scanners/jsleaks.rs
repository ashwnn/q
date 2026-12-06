//! Internals leaked through client-side code: API endpoint and host inventories, internal hostnames,
//! private IPs, staging hosts, cloud buckets, public env variable names, credential TODO comments,
//! and GraphQL endpoints (with one GET introspection probe each).
use super::jscollect::{
    bucket, cap, clean, collected, is_ident, is_ip, origin, set_hash, sha12, site, slice,
    Collected, Origin,
};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

pub struct JsLeaks;

const NAME: &str = "jsleaks";
const INTROSPECTION: &str = "?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D";

impl Scanner for JsLeaks {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "endpoints, hosts, internal names, env variables and GraphQL exposure found in client-side code"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        let probe = |url: &str| -> Option<bool> {
            let r = ctx.send(Request::get(url).max_bytes(100_000));
            if r.status == 0 {
                return None;
            }
            let t = r.text();
            Some(t.contains("\"__schema\"") && t.contains("\"queryType\""))
        };
        let on = ctx.opt_bool(NAME, target, "graphql_introspection", true);
        analyze(&c, if on { Some(&probe) } else { None })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UrlRef {
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub first_seg: String,
}

/// Absolute http(s)/ws(s) URLs in a text, reduced to scheme, host, port and first path segment.
pub fn urls(text: &str) -> BTreeSet<UrlRef> {
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    for (i, _) in text.match_indices("://") {
        let mut s = i;
        while s > 0 && i - s < 6 && b[s - 1].is_ascii_alphabetic() {
            s -= 1;
        }
        let scheme = text[s..i].to_ascii_lowercase();
        if !["http", "https", "ws", "wss"].contains(&scheme.as_str()) {
            continue;
        }
        let h0 = i + 3;
        let mut j = h0;
        while j < b.len()
            && (b[j].is_ascii_alphanumeric() || b[j] == b'.' || b[j] == b'-')
            && j - h0 < 200
        {
            j += 1;
        }
        let host = text[h0..j].to_ascii_lowercase();
        let mut port = String::new();
        if b.get(j) == Some(&b':') {
            let p0 = j + 1;
            j = p0;
            while j < b.len() && b[j].is_ascii_digit() && j - p0 < 5 {
                j += 1;
            }
            port = text[p0..j].to_string();
        }
        // A host followed by more URL-ish junk (userinfo, template) is not a host.
        if matches!(b.get(j), Some(b'@' | b'$' | b'{' | b'_')) || !valid_host(&host) {
            continue;
        }
        let mut first_seg = String::new();
        if b.get(j) == Some(&b'/') {
            let p0 = j + 1;
            j = p0;
            while j < b.len()
                && (b[j].is_ascii_alphanumeric() || b"._-".contains(&b[j]))
                && j - p0 < 63
            {
                j += 1;
            }
            first_seg = text[p0..j].to_ascii_lowercase();
        }
        out.insert(UrlRef {
            scheme,
            host,
            port,
            first_seg,
        });
    }
    out
}

fn valid_host(h: &str) -> bool {
    if h.is_empty()
        || h.len() > 100
        || h.split('.')
            .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
    {
        return false;
    }
    if is_ip(h) || !h.contains('.') {
        return true;
    }
    let tld = h.rsplit('.').next().unwrap_or("");
    (2..=24).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Documentation, namespace and licence hosts that every bundle carries.
const NOISE_SITES: &[&str] = &[
    "w3.org",
    "schema.org",
    "reactjs.org",
    "react.dev",
    "fb.me",
    "github.com",
    "mozilla.org",
    "npmjs.com",
    "nextjs.org",
    "vuejs.org",
    "angular.io",
    "angular.dev",
    "example.com",
    "example.org",
    "example.net",
    "stackoverflow.com",
    "tc39.es",
    "webpack.js.org",
    "jquery.com",
    "jquery.org",
    "lodash.com",
    "underscorejs.org",
    "momentjs.com",
    "feross.org",
    "opensource.org",
    "apache.org",
    "creativecommons.org",
    "git.io",
    "bit.ly",
    "goo.gl",
    "mths.be",
    "purl.org",
    "adobe.com",
    "xmlns.com",
    "json-schema.org",
    "vitejs.dev",
    "vite.dev",
    "svelte.dev",
    "nuxt.com",
    "mui.com",
    "wikipedia.org",
    "whatwg.org",
    "ietf.org",
    "rfc-editor.org",
    "unicode.org",
    "openjsf.org",
    "js.foundation",
    "sizzlejs.com",
    "babeljs.io",
    "typescriptlang.org",
    "eslint.org",
    "nodejs.org",
    "ecma-international.org",
    "chromium.org",
    "webkit.org",
    "microsoft.com",
    "aka.ms",
    "g.co",
    "web.dev",
    "caniuse.com",
    "radix-ui.com",
    "tailwindcss.com",
];
const INTERNAL_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".lan",
    ".corp",
    ".intra",
    ".intranet",
    ".cluster.local",
    ".home.arpa",
    ".localdomain",
    ".private",
];
const SINGLE_LABEL_NOISE: &[&str] = &[
    "localhost",
    "fake",
    "example",
    "host",
    "hostname",
    "server",
    "domain",
    "test",
    "site",
    "proxy",
    "user",
    "username",
    "base",
    "dummy",
    "placeholder",
    "invalid",
    "unix",
    "undefined",
    "null",
];
const STAGING: &[&str] = &[
    "staging",
    "stage",
    "stg",
    "dev",
    "develop",
    "development",
    "qa",
    "uat",
    "test",
    "testing",
    "sandbox",
    "preprod",
    "preview",
    "canary",
    "beta",
    "internal",
    "demo",
];

fn private_ip(h: &str) -> Option<&'static str> {
    let o: Vec<u8> = h.split('.').filter_map(|x| x.parse().ok()).collect();
    if o.len() != 4 || h.contains(':') {
        return None;
    }
    match (o[0], o[1]) {
        (169, 254) => Some("link-local"),
        (10, _) | (192, 168) => Some("rfc1918"),
        (172, x) if (16..32).contains(&x) => Some("rfc1918"),
        (100, x) if (64..128).contains(&x) => Some("cgnat"),
        _ => None,
    }
}

fn bucket_name(u: &UrlRef) -> Option<String> {
    let h = &u.host;
    let sub = |suffix: &str| {
        h.strip_suffix(suffix)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
    };
    if h.ends_with(".amazonaws.com") {
        let i = h.find(".s3.").or_else(|| h.find(".s3-"))?;
        return Some(format!("s3:{}", &h[..i]));
    }
    if h == "storage.googleapis.com" && !u.first_seg.is_empty() {
        return Some(format!("gcs:{}", u.first_seg));
    }
    for (suffix, kind) in [
        (".blob.core.windows.net", "azure"),
        (".firebaseio.com", "firebase"),
        (".firebasestorage.app", "firebase"),
        (".digitaloceanspaces.com", "spaces"),
        (".r2.dev", "r2"),
    ] {
        if let Some(n) = sub(suffix) {
            return Some(format!("{kind}:{n}"));
        }
    }
    None
}

const API_ROOTS: &[&str] = &[
    "api", "apis", "_api", "graphql", "gql", "rest", "internal", "admin", "auth", "oauth",
    "oauth2", "rpc", "trpc", "debug", "actuator", "swagger", "ajax", "services", "private",
    "backend", "webhook", "webhooks",
];
const INTERESTING: &[&str] = &[
    "admin", "internal", "debug", "actuator", "swagger", "graphql", "gql", "private", "backend",
];

/// Normalize an API path literal: ids become `{id}`, query dropped, at most five segments.
pub fn norm_path(lit: &str) -> Option<String> {
    let p = lit.split(['?', '#']).next().unwrap_or("");
    let mut segs = Vec::new();
    for s in p.split('/').filter(|s| !s.is_empty()).take(5) {
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~{}$:-".contains(&b))
        {
            return None;
        }
        let id = s.contains('$')
            || s.contains('{')
            || s.starts_with(':')
            || s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
        segs.push(if id {
            "{id}".to_string()
        } else {
            s.to_string()
        });
    }
    let first = segs.first()?.to_ascii_lowercase();
    let versioned = first.len() <= 3
        && first.starts_with('v')
        && first[1..].bytes().all(|b| b.is_ascii_digit())
        && first.len() > 1;
    if !(API_ROOTS.contains(&first.as_str()) || versioned) {
        return None;
    }
    let last = segs.last()?.to_ascii_lowercase();
    if [
        ".js", ".css", ".png", ".svg", ".json", ".html", ".map", ".jpg", ".ico",
    ]
    .iter()
    .any(|e| last.ends_with(e))
    {
        return None;
    }
    Some(format!("/{}", segs.join("/")))
}

/// Quoted string literals that look like API paths.
pub fn endpoints(text: &str) -> BTreeSet<String> {
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    for q in ["\"/", "'/", "`/"] {
        for (i, _) in text.match_indices(q) {
            let s = i + 1;
            let mut j = s;
            while j < b.len() && b[j] != b[i] && !b[j].is_ascii_whitespace() && j - s < 150 {
                j += 1;
            }
            if b.get(j) == Some(&b[i]) {
                out.extend(norm_path(&text[s..j]));
            }
        }
    }
    out
}

const ENV_PREFIXES: &[&str] = &[
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "NUXT_PUBLIC_",
    "GATSBY_",
];
const ENV_OBJECTS: &[&str] = &[
    "window.__ENV__",
    "window.__ENV",
    "window._env_",
    "window.__env",
    "window.ENV",
    "window.env",
    "window.__RUNTIME_CONFIG__",
    "window.__APP_CONFIG__",
    "window.__CONFIG__",
];
const SUSPICIOUS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "private_key",
    "service_role",
    "database_url",
    "db_pass",
    "admin_key",
];

/// Names (never values) of public env variables and of keys in window-level env objects.
pub fn env_names(text: &str) -> BTreeSet<String> {
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    for p in ENV_PREFIXES {
        for (i, _) in text.match_indices(p) {
            if i > 0 && is_ident(b[i - 1]) {
                continue;
            }
            let mut j = i + p.len();
            while j < b.len()
                && (b[j].is_ascii_uppercase() || b[j].is_ascii_digit() || b[j] == b'_')
                && j - i < 60
            {
                j += 1;
            }
            if j > i + p.len() + 1 {
                out.insert(text[i..j].to_string());
            }
        }
    }
    for m in ENV_OBJECTS {
        for (i, _) in text.match_indices(m) {
            let rest = slice(text, i + m.len(), i + m.len() + 8000);
            let t = rest.trim_start();
            let Some(t) = t.strip_prefix('=') else {
                continue;
            };
            let t = t.trim_start();
            if t.starts_with('{') {
                out.extend(object_keys(t).into_iter().take(50));
            }
        }
    }
    out
}

/// Top-level keys of a JS/JSON object literal starting at `{`.
fn object_keys(t: &str) -> Vec<String> {
    let b = t.as_bytes();
    let (mut depth, mut i, mut keys) = (0i32, 0, Vec::new());
    let mut expect_key = false;
    while i < b.len() {
        let ch = b[i];
        match ch {
            b'{' | b'[' | b'(' => {
                depth += 1;
                expect_key = ch == b'{' && depth == 1;
            }
            b'}' | b']' | b')' => {
                depth -= 1;
                if depth <= 0 {
                    break;
                }
            }
            b',' if depth == 1 => expect_key = true,
            b'"' | b'\'' | b'`' => {
                let s = i + 1;
                i = s;
                while i < b.len() && b[i] != ch {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                if expect_key && depth == 1 && i <= b.len() {
                    keys.push(clean(slice(t, s, i), 40));
                    expect_key = false;
                }
            }
            c if is_ident(c) && expect_key && depth == 1 => {
                let s = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                keys.push(clean(&t[s..i], 40));
                expect_key = false;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    keys
}

const TODO_WORDS: &[&str] = &[
    "todo",
    "fixme",
    "hack",
    "xxx",
    "temporary",
    "remove",
    "hardcod",
    "hard-cod",
];
const CRED_WORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api key",
    "apikey",
    "api_key",
    "credential",
];

/// Comments that say a credential is hardcoded or still to be removed. Quoted literals are masked.
pub fn cred_comments(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines().filter(|l| l.len() < 400) {
        let t = line.trim_start();
        let comment = if t.starts_with('*') || t.starts_with("/*") {
            Some(t)
        } else {
            line.find("//")
                .filter(|i| *i == 0 || !line[..*i].ends_with(':'))
                .map(|i| &line[i..])
        };
        let Some(c) = comment else { continue };
        let l = c.to_ascii_lowercase();
        if !(TODO_WORDS.iter().any(|w| l.contains(w)) && CRED_WORDS.iter().any(|w| l.contains(w))) {
            continue;
        }
        let mut masked = String::new();
        let mut quote: Option<char> = None;
        for ch in c.chars() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None if ch == '"' || ch == '\'' || ch == '`' => {
                    quote = Some(ch);
                    masked.push('*');
                }
                None => masked.push(ch),
            }
        }
        out.insert(clean(masked.trim_start_matches(['/', '*', ' ']), 80));
    }
    out
}

/// Introspection probe: `Some(true)` = schema returned, `None` = request failed.
pub type Probe<'a> = &'a dyn Fn(&str) -> Option<bool>;

pub fn analyze(c: &Collected, probe: Option<Probe>) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let (mut all_urls, mut paths, mut env, mut comments) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    for s in c.own() {
        all_urls.extend(urls(&s.text));
        paths.extend(endpoints(&s.text));
        env.extend(env_names(&s.text));
        if s.origin == Origin::Map || !s.minified {
            comments.extend(cred_comments(&s.text));
        }
    }
    let my_site = site(&c.host);

    if !paths.is_empty() {
        let hot = |p: &&String| {
            p.split('/')
                .any(|s| INTERESTING.contains(&s.to_ascii_lowercase().as_str()))
        };
        out.push(
            Finding::new(
                "endpoints",
                Severity::Info,
                "API paths referenced by client-side code",
            )
            .with("count", bucket(paths.len()))
            .with("interesting", cap(paths.iter().filter(hot), 8))
            .with("sample", cap(paths.iter().filter(|p| !hot(p)), 8))
            .with("set", set_hash(paths.iter())),
        );
    }

    let (mut hosts, mut buckets, mut ports) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut internal: BTreeMap<String, Severity> = BTreeMap::new();
    for u in &all_urls {
        let h = u.host.as_str();
        if let Some(b) = bucket_name(u) {
            buckets.insert(clean(&b, 70));
        }
        if h == "localhost" || h.starts_with("127.") || h == "0.0.0.0" {
            ports.insert(if u.port.is_empty() {
                "default".to_string()
            } else {
                u.port.clone()
            });
            continue;
        }
        if let Some(kind) = private_ip(h) {
            let sev = if h == "169.254.169.254" {
                Severity::Medium
            } else {
                Severity::Low
            };
            out.push(
                Finding::new(
                    format!("private-ip:{h}"),
                    sev,
                    format!("private address {h} referenced in client-side code"),
                )
                .with("range", kind),
            );
            continue;
        }
        if is_ip(h) {
            hosts.insert(h.to_string());
            continue;
        }
        if !h.contains('.') {
            if h.len() >= 4
                && !SINGLE_LABEL_NOISE.contains(&h)
                && h.as_bytes()[0].is_ascii_alphabetic()
            {
                internal.entry(h.to_string()).or_insert(Severity::Low);
            }
            continue;
        }
        if INTERNAL_SUFFIXES.iter().any(|s| h.ends_with(s)) {
            internal.insert(h.to_string(), Severity::Medium);
            continue;
        }
        if NOISE_SITES.contains(&site(h).as_str()) {
            continue;
        }
        hosts.insert(h.to_string());
        if site(h) == my_site {
            let sub = h.strip_suffix(my_site.as_str()).unwrap_or("");
            let staging = sub
                .split(['.', '-'])
                .map(|t| t.trim_end_matches(|ch: char| ch.is_ascii_digit()))
                .any(|t| STAGING.contains(&t));
            if staging {
                out.push(Finding::new(
                    format!("staging-host:{h}"),
                    Severity::Low,
                    format!("non-production host {h} referenced in client-side code"),
                ));
            }
        }
    }
    for (h, sev) in internal {
        out.push(Finding::new(
            format!("internal-host:{h}"),
            sev,
            format!("internal hostname {h} referenced in client-side code"),
        ));
    }
    if !hosts.is_empty() {
        out.push(
            Finding::new(
                "hosts",
                Severity::Info,
                "hosts referenced by client-side code",
            )
            .with("count", bucket(hosts.len()))
            .with("hosts", cap(hosts.iter(), 15))
            .with("set", set_hash(hosts.iter())),
        );
    }
    if !ports.is_empty() {
        out.push(
            Finding::new(
                "localhost-ref",
                Severity::Low,
                "localhost URLs shipped in client-side code",
            )
            .with("ports", cap(ports, 5)),
        );
    }
    if !buckets.is_empty() {
        out.push(
            Finding::new(
                "buckets",
                Severity::Info,
                "cloud storage buckets referenced by client-side code",
            )
            .with("buckets", cap(buckets.iter(), 10))
            .with("set", set_hash(buckets.iter())),
        );
    }
    if !env.is_empty() {
        let bad: Vec<&String> = env
            .iter()
            .filter(|n| {
                SUSPICIOUS
                    .iter()
                    .any(|w| n.to_ascii_lowercase().contains(w))
            })
            .collect();
        let (sev, title) = if bad.is_empty() {
            (
                Severity::Info,
                "public environment variables exposed to the browser",
            )
        } else {
            (
                Severity::Medium,
                "secret-looking environment variable names exposed to the browser",
            )
        };
        out.push(
            Finding::new("env", sev, title)
                .with("count", bucket(env.len()))
                .with("names", cap(env.iter(), 12))
                .with("suspicious", cap(bad, 5))
                .with("set", set_hash(env.iter())),
        );
    }
    for text in comments.into_iter().take(10) {
        out.push(
            Finding::new(
                format!("cred-comment:{}", sha12(&text.to_ascii_lowercase())),
                Severity::Low,
                "comment mentions a hardcoded or temporary credential",
            )
            .with("comment", text),
        );
    }
    let gql: Vec<&String> = paths
        .iter()
        .filter(|p| matches!(p.rsplit('/').next(), Some("graphql" | "gql")) && !p.contains('{'))
        .take(2)
        .collect();
    for p in gql {
        let mut f = Finding::new(
            format!("graphql:{p}"),
            Severity::Info,
            format!("GraphQL endpoint {p}"),
        );
        if let (Some(probe), Some(org)) = (probe, origin(&c.base)) {
            match probe(&format!("{org}{p}{INTROSPECTION}")) {
                None => bail!("graphql probe failed"),
                Some(true) => {
                    f = Finding::new(
                        format!("graphql:{p}"),
                        Severity::Medium,
                        format!("GraphQL endpoint {p} answers introspection"),
                    )
                    .with("introspection", "enabled");
                }
                Some(false) => f = f.with("introspection", "not confirmed"),
            }
        }
        out.push(f);
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    #[test]
    fn url_and_path_extraction() {
        let u = urls("a='https://API.t.test:8443/v1/x';b=`https://${host}/x`;c='ftp://x.test';d='wss://rt.t.test'");
        let hosts: Vec<_> = u
            .iter()
            .map(|x| (x.host.as_str(), x.port.as_str()))
            .collect();
        assert_eq!(hosts, [("api.t.test", "8443"), ("rt.t.test", "")]);
        let e = endpoints(
            r#"f("/api/v1/users/123?x=1");g('/api/v1/users/${id}/orders');h("/static/app.js");i("/v2/items/0a1b2c3d4e5f")"#,
        );
        assert_eq!(
            e.into_iter().collect::<Vec<_>>(),
            [
                "/api/v1/users/{id}",
                "/api/v1/users/{id}/orders",
                "/v2/items/{id}"
            ]
        );
    }

    #[test]
    fn env_and_comments() {
        let n = env_names("a=process.env.NEXT_PUBLIC_API_URL;window.__ENV__ = {A_KEY:\"v\",\"b\":{c:1},d:[1,2]};xVITE_NOPE");
        assert_eq!(
            n.into_iter().collect::<Vec<_>>(),
            ["A_KEY", "NEXT_PUBLIC_API_URL", "b", "d"]
        );
        let c = cred_comments("x = 1; // TODO: remove hardcoded password \"hunter2hunter2\"\nurl = 'http://a.test/todo-password'\n// plain note");
        assert_eq!(
            c.into_iter().collect::<Vec<_>>(),
            ["TODO: remove hardcoded password *"]
        );
    }

    #[test]
    fn fixture_leaks() {
        let probe = |u: &str| Some(u.ends_with(INTROSPECTION));
        let f = analyze(&fixture::deploy_a(), Some(&probe)).unwrap();
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        for k in [
            "endpoints",
            "hosts",
            "env",
            "buckets",
            "localhost-ref",
            "private-ip:10.1.2.3",
            "internal-host:jenkins.corp.internal",
            "staging-host:staging-api.t.test",
            "graphql:/graphql",
        ] {
            assert!(keys.contains(&k), "{k} not in {keys:?}");
        }
        let get = |k: &str| f.iter().find(|x| x.key == k).unwrap();
        assert_eq!(
            get("endpoints").evidence["interesting"],
            serde_json::json!(["/api/admin/export", "/graphql"])
        );
        assert_eq!(get("env").severity, Severity::Medium);
        assert_eq!(
            get("env").evidence["suspicious"],
            serde_json::json!(["ADMIN_SECRET"])
        );
        assert_eq!(get("graphql:/graphql").severity, Severity::Medium);
        assert!(!get("hosts").evidence["hosts"]
            .to_string()
            .contains("w3.org"));
        let comment = f
            .iter()
            .find(|x| x.key.starts_with("cred-comment:"))
            .unwrap();
        assert!(!comment.evidence["comment"].to_string().contains("hunter2"));
        assert_eq!(f, analyze(&fixture::deploy_b(), Some(&probe)).unwrap());
    }

    #[test]
    fn failed_graphql_probe_is_a_scanner_error() {
        assert!(analyze(&fixture::deploy_a(), Some(&|_| None)).is_err());
        let off = analyze(&fixture::deploy_a(), None).unwrap();
        assert!(off
            .iter()
            .any(|x| x.key == "graphql:/graphql" && x.severity == Severity::Info));
    }
}
