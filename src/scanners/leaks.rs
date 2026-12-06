//! Public code leak watch: GitHub code search for files mentioning the domain. Optional: needs a
//! token in `Q_GITHUB_TOKEN` and is skipped without one. Only repository and
//! file names are stored, never file content.
use super::osint::{bucket, clean, enc, is_public_name, registrable, source};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::BTreeSet;

pub struct Leaks;

/// File names that tend to hold credentials or infrastructure detail.
const SENSITIVE: &[&str] = &[
    ".env",
    "credentials",
    "secret",
    "password",
    "passwd",
    "id_rsa",
    ".pem",
    ".key",
    ".sql",
    "dump",
    "backup",
    ".tfvars",
    ".tfstate",
    "htpasswd",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "wp-config",
    "config.php",
    "settings.py",
    "application.properties",
    "application.yml",
    "appsettings",
    "docker-compose",
    "kubeconfig",
    "shadow",
    ".ovpn",
    "connectionstrings",
];
const MAX_FILES: usize = 25;

pub fn sensitive(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or("");
    SENSITIVE.iter().any(|s| name.contains(s))
}

/// One code-search result page -> (repo, path) pairs outside the owner's own accounts.
pub fn hits(v: &Value, ignore_owners: &BTreeSet<String>) -> Vec<(String, String)> {
    let ok = |s: &str| !s.is_empty() && s.len() <= 200 && !s.chars().any(|c| c.is_control());
    v["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| {
            let repo = i["repository"]["full_name"].as_str()?;
            let path = i["path"].as_str()?;
            let owner = repo.split('/').next()?.to_ascii_lowercase();
            (ok(repo) && ok(path) && !ignore_owners.contains(&owner))
                .then(|| (repo.to_string(), path.to_string()))
        })
        .collect()
}

/// Search ranking is unstable at the tail, so ordinary mentions are reported as a bucket and
/// only sensitive-looking files get their own finding.
pub fn findings(all: &BTreeSet<(String, String)>) -> Vec<Finding> {
    let mut out = Vec::new();
    let risky: Vec<&(String, String)> = all.iter().filter(|(_, p)| sensitive(p)).collect();
    for (repo, path) in risky.iter().take(MAX_FILES) {
        out.push(
            Finding::new(
                format!("github:{repo}:{path}"),
                Severity::Medium,
                format!(
                    "domain mentioned in sensitive-looking public file in {}",
                    clean(repo, 60)
                ),
            )
            .with("repo", clean(repo, 80))
            .with("path", clean(path, 120)),
        );
    }
    if risky.len() > MAX_FILES {
        out.push(
            Finding::new(
                "github-overflow",
                Severity::Info,
                "more sensitive-looking files than reported",
            )
            .with("files", bucket(risky.len())),
        );
    }
    if !all.is_empty() {
        let repos: BTreeSet<&String> = all.iter().map(|(r, _)| r).collect();
        out.push(
            Finding::new(
                "github-mentions",
                Severity::Info,
                "public code mentions the domain",
            )
            .with("repos", bucket(repos.len()))
            .with("files", bucket(all.len())),
        );
    }
    out
}

impl Scanner for Leaks {
    fn name(&self) -> &'static str {
        "leaks"
    }
    fn description(&self) -> &'static str {
        "public code mentioning the domain in sensitive-looking files (GitHub code search; needs Q_GITHUB_TOKEN)"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let n = self.name();
        let host = target.host().to_ascii_lowercase();
        let token = ["Q_GITHUB_TOKEN"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
        let Some(token) = token else {
            return Ok(Vec::new());
        };
        if !is_public_name(&host) {
            return Ok(Vec::new());
        }
        let mut terms = ctx.opt_list(n, target, "terms");
        if terms.is_empty() {
            terms.push(registrable(&host));
        }
        terms.truncate(5);
        let ignore: BTreeSet<String> = ctx
            .opt_list(n, target, "ignore_owners")
            .into_iter()
            .map(|o| o.to_ascii_lowercase())
            .collect();
        let mut all = BTreeSet::new();
        for term in &terms {
            let url = format!(
                "https://api.github.com/search/code?q={}&per_page=100",
                enc(&format!("\"{term}\""))
            );
            let req = Request::get(&url)
                .header("Authorization", &format!("Bearer {}", token.trim()))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            let r = source(ctx, "github", req)?;
            let v: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            if !r.ok() || !v["items"].is_array() {
                // 401/403/422: bad token, missing permission or rate limit. Never "no leaks".
                bail!("github code search failed (HTTP {})", r.status);
            }
            all.extend(hits(&v, &ignore));
        }
        Ok(findings(&all))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sensitive_names() {
        for p in [
            "deploy/.env.prod",
            "config/credentials.yml",
            "db/dump.sql",
            "keys/id_rsa",
            "terraform.tfvars",
        ] {
            assert!(sensitive(p), "{p}");
        }
        for p in [
            "README.md",
            "src/secret-santa/index.html.j2/main.rs",
            "docs/links.txt",
        ] {
            assert!(!sensitive(p), "{p}");
        }
    }

    #[test]
    fn reports_sensitive_files_and_buckets_the_rest() {
        let v = json!({"total_count": 3, "items": [
            {"path": "README.md", "repository": {"full_name": "someone/notes"}},
            {"path": "deploy/.env", "repository": {"full_name": "someone/infra"}},
            {"path": "deploy/.env", "repository": {"full_name": "Acme/site"}},
            {"path": "x\ny/.env", "repository": {"full_name": "bad/actor"}}
        ]});
        let ignore: BTreeSet<String> = ["acme".to_string()].into();
        let all: BTreeSet<_> = hits(&v, &ignore).into_iter().collect();
        assert_eq!(all.len(), 2);
        let f = findings(&all);
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            ["github:someone/infra:deploy/.env", "github-mentions"]
        );
        assert_eq!(f[1].evidence["repos"], "1-10");
        assert!(findings(&BTreeSet::new()).is_empty());
    }
}
