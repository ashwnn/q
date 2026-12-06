//! gitleaks wrapper: secrets in the root page and its same-origin scripts.
//! Docs: docs/scanners/external.md
use super::extcmd::{self, clean, str_of};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{redact, Finding, Severity};
use anyhow::{bail, Context as _, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub struct Gitleaks;

const NAME: &str = "gitleaks";
static SEQ: AtomicUsize = AtomicUsize::new(0);

impl Scanner for Gitleaks {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "gitleaks over the root page and same-origin scripts (secrets are stored redacted)"
    }
    fn requires(&self) -> &'static [&'static str] {
        &["gitleaks"]
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let bin = ctx.which("gitleaks").expect("checked by the runner");
        let root = ctx.fetch(&target.url);
        if root.status == 0 {
            bail!("target unreachable");
        }
        let max = ctx.opt_int(NAME, target, "max_files", 30).clamp(1, 200) as usize;
        let mut urls = vec![root.url.clone()];
        urls.extend(script_urls(&root.text(), &root.url));
        for p in ctx.opt_list(NAME, target, "extra_paths") {
            urls.push(format!(
                "{}/{}",
                origin(&target.url),
                p.trim_start_matches('/')
            ));
        }
        urls.dedup();
        urls.truncate(max);

        let dir = std::env::temp_dir().join(format!(
            "q-gitleaks-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir)?;
        let result = (|| {
            for (i, u) in urls.iter().enumerate() {
                let r = ctx.fetch(u);
                if r.ok() {
                    std::fs::write(dir.join(format!("{i}.txt")), &r.body)?;
                }
            }
            let report = dir.join("report.json");
            let args: Vec<String> = [
                "dir",
                &dir.to_string_lossy(),
                "-f",
                "json",
                "-r",
                &report.to_string_lossy(),
                "--no-banner",
                "--exit-code",
                "0",
                "--log-level",
                "error",
                "--max-target-megabytes",
                "10",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let out = extcmd::run(&bin, &args, &[], Duration::from_secs(300))?;
            if out.code != Some(0) {
                bail!("gitleaks exited with {:?}: {}", out.code, out.last_error());
            }
            let text = std::fs::read_to_string(&report).context("gitleaks wrote no report")?;
            analyze(&text, &urls)
        })();
        let _ = std::fs::remove_dir_all(&dir); // holds page copies and the unredacted report
        result
    }
}

fn origin(url: &str) -> String {
    let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
    let end = url[scheme_end..]
        .find(['/', '?', '#'])
        .map(|i| i + scheme_end)
        .unwrap_or(url.len());
    url[..end].to_string()
}

/// `src` of every `<script>` on the page that is served from the page's own origin, in page order.
pub fn script_urls(html: &str, page_url: &str) -> Vec<String> {
    let org = origin(page_url);
    let scheme = org.split("://").next().unwrap_or("https");
    let lower = html.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<script") {
        let start = pos + i;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(lower.len());
        pos = end;
        let tag = &html[start..end];
        let Some(s) = tag.to_ascii_lowercase().find("src=") else {
            continue;
        };
        let rest = tag[s + 4..].trim_start();
        let src = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
            _ => rest.split(|c: char| c.is_whitespace()).next().unwrap_or(""),
        };
        let src = src.trim();
        let abs = if src.starts_with("//") {
            format!("{scheme}:{src}")
        } else if src.contains("://") {
            src.to_string()
        } else if src.starts_with('/') {
            format!("{org}{src}")
        } else if src.is_empty() || src.starts_with("data:") {
            continue;
        } else {
            format!("{org}/{src}")
        };
        if origin(&abs) == org && !out.contains(&abs) {
            out.push(abs);
        }
    }
    out
}

/// URL path with content hashes masked, so the label survives a redeploy that renames bundles.
fn label(url: &str) -> String {
    let path = &url[origin(url).len()..];
    let path = path.split(['?', '#']).next().unwrap_or("");
    let mut out = String::new();
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        let hashy = token.len() >= 6
            && token.chars().all(|c| c.is_ascii_alphanumeric())
            && token.chars().any(|c| c.is_ascii_digit());
        out.push_str(if hashy { "*" } else { token.as_str() });
        token.clear();
    };
    for c in path.chars() {
        if matches!(c, '/' | '.' | '-' | '_') {
            flush(&mut token, &mut out);
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&mut token, &mut out);
    clean(if out.is_empty() { "/" } else { &out }, 80)
}

/// `report` is gitleaks' JSON report; `urls[i]` is the page saved as `<i>.txt`.
pub fn analyze(report: &str, urls: &[String]) -> Result<Vec<Finding>> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(report).context("unreadable gitleaks report")?;
    let mut out: BTreeMap<String, (String, Finding)> = BTreeMap::new();
    for r in &rows {
        let secret = str_of(r, "Secret");
        let rule = clean(str_of(r, "RuleID"), 60);
        if secret.is_empty() || rule.is_empty() {
            continue;
        }
        let digest: String = Sha256::digest(secret.as_bytes())
            .iter()
            .take(6)
            .map(|b| format!("{b:02x}"))
            .collect();
        let stem = str_of(r, "File").rsplit(['/', '\\']).next().unwrap_or("");
        let file = stem
            .split('.')
            .next()
            .and_then(|i| i.parse::<usize>().ok())
            .and_then(|i| urls.get(i));
        let file = file.map(|u| label(u)).unwrap_or_default();
        // Identity is rule + secret, not file or line: bundle names and offsets change on deploy.
        let key = format!("{rule}:{digest}");
        let severity = if rule == "generic-api-key" {
            Severity::Medium
        } else {
            Severity::High
        };
        let f = Finding::new(
            key.clone(),
            severity,
            format!("secret in served content ({rule})"),
        )
        .with("rule", rule)
        .with("secret", clean(&redact(secret), 60))
        .with("file", file.clone());
        match out.get(&key) {
            Some((seen, _)) if *seen <= file => {} // same secret in several files: keep the smallest label
            _ => {
                out.insert(key, (file, f));
            }
        }
    }
    Ok(out.into_values().map(|x| x.1).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("fixtures/gitleaks.json");

    #[test]
    fn parses_recorded_report_without_storing_secrets() {
        let urls = vec![
            "http://t.test/static/app.3f9a1c2b.js".to_string(),
            "http://t.test".to_string(),
        ];
        let f = analyze(FIXTURE, &urls).unwrap();
        let rules: Vec<&str> = f
            .iter()
            .map(|x| x.evidence["rule"].as_str().unwrap())
            .collect();
        assert_eq!(
            rules,
            [
                "aws-access-token",
                "generic-api-key",
                "github-pat",
                "stripe-access-token"
            ]
        );
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[1].severity, Severity::Medium);
        assert_eq!(f[0].evidence["file"], "/static/app.*.js");
        let all = serde_json::to_string(&f).unwrap();
        for secret in [
            "9bC1dE2fG3hI4jK5",
            "QYLPMN5HHHFPZAM2",
            "R8bQ2nVx7LmZ",
            "4eC39HqLyjWD",
        ] {
            assert!(!all.contains(secret), "secret leaked into findings");
        }
        // a redeploy renames the bundle and moves the secret: same findings
        let moved = FIXTURE.replace("\"StartLine\": 2", "\"StartLine\": 9");
        let urls2 = vec!["http://t.test/static/app.77aa01ff.js".to_string()];
        assert_eq!(analyze(&moved, &urls2).unwrap(), f);
    }

    #[test]
    fn script_urls_are_same_origin_only() {
        let html = r#"<SCRIPT SRC="/static/app.js"></script><script src='https://cdn.example.net/x.js'></script>
            <script>inline()</script><script defer src=main.js></script><script src="//t.test/a.js"></script>
            <script src="https://t.test/static/app.js"></script>"#;
        assert_eq!(
            script_urls(html, "https://t.test/index.html"),
            [
                "https://t.test/static/app.js",
                "https://t.test/main.js",
                "https://t.test/a.js"
            ]
        );
    }

    #[test]
    fn labels_mask_hashes() {
        assert_eq!(
            label("https://t.test/_next/static/chunks/main-8f3a9c1d2e.js?v=3"),
            "/_next/static/chunks/main-*.js"
        );
        assert_eq!(label("https://t.test"), "/");
    }
}
