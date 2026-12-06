//! Secrets and credentials in bundles, inline scripts and original sources recovered from public
//! source maps. A finding is keyed on rule + sha256 prefix of the secret, never on the file, and the
//! value is always redacted.
use super::jscollect::{b64, clean, collected, is_ident, sha12, slice, Collected};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{redact, Finding, Severity};
use anyhow::Result;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub struct JsSecrets;

impl Scanner for JsSecrets {
    fn name(&self) -> &'static str {
        "jssecrets"
    }
    fn description(&self) -> &'static str {
        "secrets and credentials in JavaScript bundles, inline scripts and public source maps"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        Ok(analyze(&c))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule: &'static str,
    pub severity: Severity,
    pub value: String,
    /// Extra non-secret facts (identifier name, JWT claims, URL scheme).
    pub facts: Vec<(&'static str, Value)>,
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn word(b: u8) -> bool {
    alnum(b) || b == b'_' || b == b'-'
}
fn hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}
fn upper(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}
fn b64ch(b: u8) -> bool {
    alnum(b) || b"+/=".contains(&b)
}
fn dotted(b: u8) -> bool {
    word(b) || b == b'.'
}
fn slashed(b: u8) -> bool {
    word(b) || b == b'/'
}
fn token(b: u8) -> bool {
    alnum(b) || b"+/=_.~-".contains(&b)
}

struct Rule {
    id: &'static str,
    severity: Severity,
    prefixes: &'static [&'static str],
    body: fn(u8) -> bool,
    min: usize,
    max: usize,
}

use Severity::{Critical, High, Low, Medium};

/// Provider tokens with a fixed prefix: prefix, body alphabet, body length range.
#[rustfmt::skip]
const RULES: &[Rule] = &[
    Rule { id: "aws-access-key-id", severity: High, prefixes: &["AKIA", "ASIA"], body: upper, min: 16, max: 16 },
    Rule { id: "github-token", severity: Critical, prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], body: alnum, min: 36, max: 255 },
    Rule { id: "github-token", severity: Critical, prefixes: &["github_pat_"], body: word, min: 60, max: 100 },
    Rule { id: "gitlab-token", severity: Critical, prefixes: &["glpat-"], body: word, min: 20, max: 64 },
    Rule { id: "slack-token", severity: High, prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxs-", "xoxr-"], body: word, min: 20, max: 255 },
    Rule { id: "slack-webhook", severity: Medium, prefixes: &["hooks.slack.com/services/"], body: slashed, min: 30, max: 80 },
    Rule { id: "discord-webhook", severity: Medium, prefixes: &["discord.com/api/webhooks/", "discordapp.com/api/webhooks/"], body: slashed, min: 50, max: 120 },
    Rule { id: "stripe-secret-key", severity: Critical, prefixes: &["sk_live_", "rk_live_"], body: alnum, min: 20, max: 120 },
    Rule { id: "stripe-test-secret-key", severity: Medium, prefixes: &["sk_test_", "rk_test_"], body: alnum, min: 20, max: 120 },
    Rule { id: "sendgrid-key", severity: Critical, prefixes: &["SG."], body: dotted, min: 60, max: 80 },
    Rule { id: "openai-key", severity: Critical, prefixes: &["sk-proj-", "sk-svcacct-"], body: word, min: 32, max: 300 },
    Rule { id: "anthropic-key", severity: Critical, prefixes: &["sk-ant-"], body: word, min: 32, max: 300 },
    Rule { id: "npm-token", severity: Critical, prefixes: &["npm_"], body: alnum, min: 36, max: 36 },
    Rule { id: "digitalocean-token", severity: Critical, prefixes: &["dop_v1_", "doo_v1_", "dor_v1_"], body: hex, min: 64, max: 64 },
    Rule { id: "shopify-token", severity: Critical, prefixes: &["shpat_", "shpca_", "shppa_", "shpss_"], body: hex, min: 32, max: 32 },
    Rule { id: "square-token", severity: High, prefixes: &["sq0atp-", "sq0csp-"], body: word, min: 22, max: 43 },
    Rule { id: "mailgun-key", severity: High, prefixes: &["key-"], body: hex, min: 32, max: 32 },
    Rule { id: "azure-storage-key", severity: Critical, prefixes: &["AccountKey="], body: b64ch, min: 60, max: 120 },
    // Browser keys are public by design; reported low so the owner checks the key's restrictions once.
    Rule { id: "google-api-key", severity: Low, prefixes: &["AIza"], body: word, min: 35, max: 35 },
];

const DB_SCHEMES: &[&str] = &[
    "postgres://",
    "postgresql://",
    "mysql://",
    "mariadb://",
    "mongodb://",
    "mongodb+srv://",
    "redis://",
    "rediss://",
    "amqp://",
    "amqps://",
    "mssql://",
];

const KEYWORDS: &[&str] = &[
    "secret",
    "passw",
    "pwd",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "accesstoken",
    "auth_token",
    "authtoken",
    "private_key",
    "privatekey",
    "credential",
    "signing_key",
    "encryption_key",
];

const PUBLIC_PREFIXES: &[&str] = &[
    "pk_live_", "pk_test_", "AIza", "GTM-", "UA-", "G-", "sha256-", "sha384-", "sha512-",
];
const FILE_EXTS: &[&str] = &[
    ".svg", ".png", ".jpg", ".gif", ".ico", ".js", ".css", ".json", ".html", ".map", ".ts", ".tsx",
    ".woff", ".woff2", ".md",
];

pub fn entropy(s: &str) -> f64 {
    let mut n = [0usize; 256];
    for b in s.bytes() {
        n[b as usize] += 1;
    }
    let len = s.len() as f64;
    n.iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Template variables, documentation examples and filler values.
pub fn placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    let distinct = l.bytes().collect::<BTreeSet<u8>>().len();
    distinct <= 4
        || [
            "example",
            "placeholder",
            "changeme",
            "change_me",
            "redacted",
            "your",
            "xxxx",
            "dummy",
            "sample",
            "123456",
            "${",
            "{{",
            "%s",
            "****",
            "....",
            "<",
            "insert",
            "replace",
        ]
        .iter()
        .any(|p| l.contains(p))
        || [
            "password",
            "secret",
            "token",
            "null",
            "undefined",
            "test",
            "testing",
            "todo",
        ]
        .contains(&l.as_str())
}

fn generic_ok(name: &str, v: &str) -> bool {
    let b = v.as_bytes();
    let digit = b.iter().any(|c| c.is_ascii_digit());
    let alpha = b.iter().any(|c| c.is_ascii_alphabetic());
    if !digit || !alpha || placeholder(v) {
        return false;
    }
    if PUBLIC_PREFIXES.iter().any(|p| v.starts_with(p)) || v.starts_with('/') || v.starts_with('.')
    {
        return false;
    }
    let l = v.to_ascii_lowercase();
    if FILE_EXTS.iter().any(|e| l.ends_with(e)) {
        return false;
    }
    let all_hex = b.iter().all(|c| c.is_ascii_hexdigit());
    if all_hex {
        return v.len() >= 32 && entropy(v) >= 3.0;
    }
    let uuid =
        v.len() == 36 && v.split('-').map(|p| p.len()).collect::<Vec<_>>() == [8, 4, 4, 4, 12];
    if uuid && !name.to_ascii_lowercase().contains("secret") {
        return false;
    }
    // Mostly dictionary-like segments (kebab-case ids, dotted paths) are names, not secrets.
    let segs: Vec<&str> = v
        .split(['-', '_', '.', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    let random = |s: &&str| {
        let d = s.bytes().any(|c| c.is_ascii_digit());
        let a = s.bytes().any(|c| c.is_ascii_alphabetic());
        (s.len() >= 6 && d && a) || s.len() >= 12
    };
    if segs.len() > 1 && !segs.iter().any(random) {
        return false;
    }
    entropy(v) >= 3.5
}

fn left_ok(b: &[u8], i: usize) -> bool {
    i == 0 || !(alnum(b[i - 1]) || b[i - 1] == b'_' || b[i - 1] == b'-')
}

fn jwt(tok: &str) -> Option<Hit> {
    let parts: Vec<&str> = tok.split('.').collect();
    if parts.len() != 3 || parts[0].len() < 10 || parts[1].len() < 10 || parts[2].len() < 16 {
        return None;
    }
    let head: Value = serde_json::from_slice(&b64(parts[0])?).ok()?;
    let body: Value = serde_json::from_slice(&b64(parts[1])?).ok()?;
    let claims: Vec<String> = body
        .as_object()?
        .keys()
        .take(8)
        .map(|k| clean(k, 20))
        .collect();
    let role = body.get("role").and_then(|r| r.as_str()).unwrap_or("");
    let (severity, kind) = match role {
        "service_role" => (Critical, "service_role"),
        "anon" => (Severity::Info, "anon"),
        _ => (Medium, ""),
    };
    let mut facts = vec![
        (
            "alg",
            Value::from(clean(
                head.get("alg").and_then(|a| a.as_str()).unwrap_or(""),
                10,
            )),
        ),
        ("claims", Value::from(claims)),
    ];
    if !kind.is_empty() {
        facts.push(("role", kind.into()));
    }
    Some(Hit {
        rule: "jwt",
        severity,
        value: tok.to_string(),
        facts,
    })
}

/// user:password@host after a scheme; returns the password.
fn userinfo_password(rest: &str) -> Option<&str> {
    let end = rest
        .find(|c: char| c.is_whitespace() || "\"'`<>\\/?#".contains(c))
        .unwrap_or(rest.len())
        .min(300);
    let auth = slice(rest, 0, end);
    let (ui, hostpart) = auth.rsplit_once('@')?;
    let (user, pass) = ui.split_once(':')?;
    let ok = !user.is_empty()
        && !hostpart.is_empty()
        && (3..=128).contains(&pass.len())
        && !pass.contains(['$', '{', '}', '%', ':', '@'])
        && !placeholder(pass);
    ok.then_some(pass)
}

/// All secret-shaped values in one text. Pure; the specific rules run before the generic one.
pub fn scan_text(text: &str) -> Vec<Hit> {
    let b = text.as_bytes();
    let mut hits = Vec::new();
    let mut push = |rule, severity, value: &str, facts| {
        hits.push(Hit {
            rule,
            severity,
            value: value.to_string(),
            facts,
        })
    };
    for r in RULES {
        for p in r.prefixes {
            for (i, _) in text.match_indices(p) {
                if !left_ok(b, i) {
                    continue;
                }
                let s = i + p.len();
                let mut j = s;
                while j < b.len() && (r.body)(b[j]) && j - s <= r.max {
                    j += 1;
                }
                let v = &text[i..j];
                let distinct = b[s..j].iter().collect::<BTreeSet<_>>().len();
                if (r.min..=r.max).contains(&(j - s)) && distinct >= 6 && !placeholder(v) {
                    if r.id == "sendgrid-key" && v.matches('.').count() != 2 {
                        continue;
                    }
                    push(r.id, r.severity, v, vec![]);
                }
            }
        }
    }
    for (i, _) in text.match_indices("PRIVATE KEY-----") {
        let Some(s) = slice(text, i.saturating_sub(40), i).rfind("-----BEGIN ") else {
            continue;
        };
        let s = i.saturating_sub(40) + s;
        let rest = slice(text, i, i + 8000);
        if let Some(e) = rest.find("-----END").filter(|e| *e > 100) {
            push("private-key", Critical, slice(text, s, i + e), vec![]);
        }
    }
    for (i, _) in text.match_indices("eyJ") {
        if !left_ok(b, i) {
            continue;
        }
        let mut j = i;
        while j < b.len() && dotted(b[j]) {
            j += 1;
        }
        if let Some(h) = jwt(&text[i..j]) {
            hits.push(h);
        }
    }
    let mut push = |rule, severity, value: &str, facts| {
        hits.push(Hit {
            rule,
            severity,
            value: value.to_string(),
            facts,
        })
    };
    for scheme in DB_SCHEMES {
        for (i, _) in text.match_indices(scheme) {
            if let Some(pw) = userinfo_password(&text[i + scheme.len()..]).filter(|_| left_ok(b, i))
            {
                let s = scheme.trim_end_matches("://");
                push(
                    "connection-string",
                    Critical,
                    pw,
                    vec![("scheme", s.into())],
                );
            }
        }
    }
    for scheme in ["http://", "https://"] {
        for (i, _) in text.match_indices(scheme) {
            if let Some(pw) = userinfo_password(&text[i + scheme.len()..]) {
                push("basic-auth-url", High, pw, vec![]);
            }
        }
    }
    for (i, _) in text.match_indices("Bearer ") {
        let s = i + 7;
        let mut j = s;
        while j < b.len() && token(b[j]) {
            j += 1;
        }
        let quoted =
            i > 0 && matches!(b[i - 1], b'"' | b'\'' | b'`') && b.get(j) == Some(&b[i - 1]);
        let v = &text[s..j];
        if quoted && v.len() >= 20 && !v.starts_with("eyJ") && !placeholder(v) && entropy(v) >= 3.0
        {
            push("bearer-token", High, v, vec![]);
        }
    }
    // Generic: <identifier containing a credential word> [:=] "<high-entropy literal>"
    let lower = text.to_ascii_lowercase();
    for kw in KEYWORDS {
        for (i, _) in lower.match_indices(kw) {
            let mut j = i + kw.len();
            while j < b.len() && (is_ident(b[j]) || b[j] == b'-') {
                j += 1;
            }
            let name_end = j;
            if j < b.len() && matches!(b[j], b'"' | b'\'') {
                j += 1;
            }
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j >= b.len() || !matches!(b[j], b':' | b'=') || b.get(j + 1) == Some(&b'=') {
                continue;
            }
            j += 1;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            if j >= b.len() || !matches!(b[j], b'"' | b'\'' | b'`') {
                continue;
            }
            let q = b[j];
            let v0 = j + 1;
            j = v0;
            while j < b.len() && token(b[j]) && j - v0 <= 200 {
                j += 1;
            }
            if b.get(j) != Some(&q) || !(16..=200).contains(&(j - v0)) {
                continue;
            }
            let mut s = i;
            while s > 0 && (is_ident(b[s - 1]) || b[s - 1] == b'-') {
                s -= 1;
            }
            let (name, v) = (&text[s..name_end], &text[v0..j]);
            if !generic_ok(name, v) {
                continue;
            }
            let aws = name.to_ascii_lowercase().contains("aws") && v.len() == 40;
            let (rule, sev) = if aws {
                ("aws-secret-key", Critical)
            } else {
                ("generic-secret", Medium)
            };
            push(rule, sev, v, vec![("name", clean(name, 40).into())]);
        }
    }
    hits
}

pub fn analyze(c: &Collected) -> Vec<Finding> {
    // value hash -> (first hit by rule order, source names, origins)
    let mut found: BTreeMap<String, (Hit, BTreeSet<String>, BTreeSet<&'static str>)> =
        BTreeMap::new();
    for s in c.own() {
        for h in scan_text(&s.text) {
            let e = found
                .entry(sha12(&h.value))
                .or_insert_with(|| (h, BTreeSet::new(), BTreeSet::new()));
            e.1.insert(s.name.clone());
            e.2.insert(s.origin.as_str());
        }
    }
    found
        .into_iter()
        .map(|(hash, (h, names, origins))| {
            let mut f = Finding::new(
                format!("secret:{}:{hash}", h.rule),
                h.severity,
                format!("{} exposed in client-side code", h.rule),
            )
            .with("secret", redact(&h.value))
            .with("in", names.into_iter().take(3).collect::<Vec<_>>())
            .with("origin", origins.into_iter().collect::<Vec<_>>());
            for (k, v) in h.facts {
                f = f.with(k, v);
            }
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    fn rules(text: &str) -> Vec<&'static str> {
        scan_text(text).into_iter().map(|h| h.rule).collect()
    }

    #[test]
    fn provider_tokens() {
        let gh = format!("ghp_{}", "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5");
        let t = format!(
            "a=\"{}\";b='{gh}';c=\"{}\";d=\"xoxb-{}\"",
            fixture::aws_key(),
            fixture::stripe_key(),
            "7391825-abcdefgHIJKLMNopqrstuv"
        );
        assert_eq!(
            rules(&t),
            [
                "aws-access-key-id",
                "github-token",
                "slack-token",
                "stripe-secret-key"
            ]
        );
    }

    #[test]
    fn negatives_do_not_fire() {
        for t in [
            "k=\"AKIAIOSFODNN7EXAMPLE\"",
            "pk=\"pk_live_51Habcdefghijklmnopqrstuv\"",
            "apiKey:\"YOUR_API_KEY_GOES_HERE_12345\"",
            "password:\"${process.env.PASSWORD}\"",
            "secretLabel:\"my-application-config-v2\"",
            "passwordIcon=\"/static/media/password-icon.3f2a1b9c.svg\"",
            "apiKey:\"6b1c2d3e-aaaa-4bbb-8ccc-0123456789ab\"",
            "u=\"postgres://user:${pw}@host/db\"",
            "u=\"https://example.com/a:b@c\"",
            "task-0123456789abcdef0123456789abcdef",
            "notAKIAQ7ZT2MVLX4WJ9RBDX",
            "h={Authorization:\"Bearer \"+t}",
            "if(secret==\"abcDEF123456ghiJKL789\")",
        ] {
            assert!(scan_text(t).is_empty(), "{t} -> {:?}", scan_text(t));
        }
    }

    #[test]
    fn generic_and_structured() {
        let t = format!(
            "clientSecret:\"{}\",\"aws_secret_access_key\" = \"{}\",h=\"Bearer {}\",u=\"mongodb+srv://app:{}@c0.t.test/db\"",
            "q7Zt2MvLx4Wj9RbD81nC", "wJa1rXUtnFEMIK7MDENGbPxRfiCYzQ8vT3mK9pLs", "Zx81mQpLw04nBv7xT5rKe9Aa", fixture::db_password()
        );
        let h = scan_text(&t);
        let r: Vec<_> = h.iter().map(|x| x.rule).collect();
        assert_eq!(
            r,
            [
                "connection-string",
                "bearer-token",
                "generic-secret",
                "aws-secret-key"
            ]
        );
        assert_eq!(h[2].facts[0].1, "clientSecret");
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\\n{}\\n-----END RSA PRIVATE KEY-----",
            "MIIEow9".repeat(30)
        );
        assert_eq!(rules(&pem), ["private-key"]);
    }

    #[test]
    fn jwt_claims_without_values() {
        let h = scan_text(&format!("k='{}'", fixture::jwt()));
        assert_eq!((h[0].rule, h[0].severity), ("jwt", Severity::Critical));
        assert_eq!(h[0].facts[1].1, serde_json::json!(["iss", "ref", "role"]));
    }

    #[test]
    fn fixture_findings_are_redacted_and_deploy_stable() {
        let a = analyze(&fixture::deploy_a());
        let rules: BTreeSet<&str> = a.iter().map(|f| f.key.split(':').nth(1).unwrap()).collect();
        for r in [
            "aws-access-key-id",
            "jwt",
            "connection-string",
            "stripe-secret-key",
        ] {
            assert!(rules.contains(r), "{r} not in {rules:?}");
        }
        let dump = serde_json::to_string(&a).unwrap();
        for secret in [
            fixture::aws_key(),
            fixture::stripe_key(),
            fixture::jwt(),
            fixture::db_password(),
        ] {
            assert!(!dump.contains(&secret), "full secret leaked into a finding");
        }
        let stripe = a.iter().find(|f| f.key.contains("stripe")).unwrap();
        assert_eq!(stripe.evidence["origin"], serde_json::json!(["map"]));
        assert_eq!(
            stripe.evidence["in"],
            serde_json::json!(["app/src/config.ts"])
        );
        assert_eq!(a, analyze(&fixture::deploy_b()));
    }
}
