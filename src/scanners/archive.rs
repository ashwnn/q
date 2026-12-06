//! Historical URL inventory from web archives, reduced to the interesting part: archived backup
//! files, API paths and admin/debug paths that still answer on the target today, plus risky
//! query-parameter names. The raw archive list grows every day, so it is never a finding itself.
use super::osint::{
    bucket, capped, clean, enc, host_of, is_public_name, path_query, probe, source,
};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

pub struct Archive;

const SECRET_EXT: &[&str] = &[
    "sql", "dump", "env", "key", "pem", "pfx", "p12", "sqlite", "db", "kdbx", "htpasswd",
];
const BACKUP_EXT: &[&str] = &[
    "bak", "backup", "old", "orig", "save", "swp", "tmp", "zip", "tar", "gz", "tgz", "7z", "rar",
    "log", "conf", "config", "ini", "yml", "yaml", "csv", "xls", "xlsx", "mdb", "inc",
];
const STATIC_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "css", "js", "mjs", "map", "woff",
    "woff2", "ttf", "eot", "otf", "mp4", "webm", "mp3", "pdf", "txt", "xml",
];
const ADMIN_WORDS: &[&str] = &[
    "admin",
    "administrator",
    "debug",
    "internal",
    "console",
    "actuator",
    "phpinfo",
    "phpmyadmin",
    "server-status",
    "staging",
    "backup",
    "backups",
    "private",
    "test",
    "dev",
    "old",
    "tmp",
    "manage",
    "dashboard",
    "cgi-bin",
    "jenkins",
    "wp-admin",
    ".git",
    ".svn",
    "config",
    "setup",
    "install",
    "trace",
    "metrics",
    "swagger",
    "swagger-ui",
    "api-docs",
];
const API_WORDS: &[&str] = &[
    "api", "rest", "graphql", "gql", "rpc", "jsonrpc", "wp-json", "odata", "soap", "ws",
];
/// Parameter names worth a tester's attention, by bug class.
const RISKY_PARAMS: &[&str] = &[
    "callback",
    "cmd",
    "code",
    "continue",
    "debug",
    "dest",
    "destination",
    "dir",
    "exec",
    "file",
    "filename",
    "host",
    "include",
    "key",
    "next",
    "page",
    "path",
    "query",
    "redir",
    "redirect",
    "redirect_uri",
    "return",
    "return_to",
    "returnurl",
    "secret",
    "src",
    "target",
    "template",
    "token",
    "uri",
    "url",
    "view",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Secret,
    Backup,
    Admin,
    Api,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Secret => "secret",
            Class::Backup => "backup",
            Class::Admin => "admin",
            Class::Api => "api",
        }
    }
    fn severity(self) -> Severity {
        match self {
            Class::Secret => Severity::High,
            Class::Backup => Severity::Medium,
            Class::Admin => Severity::Low,
            Class::Api => Severity::Info,
        }
    }
}

/// Classify a URL path; `None` for ordinary pages and static assets.
pub fn classify(path: &str) -> Option<Class> {
    let p = path.to_ascii_lowercase();
    let last = p.rsplit('/').next().unwrap_or("");
    let ext = last.rsplit_once('.').map(|x| x.1).unwrap_or("");
    if SECRET_EXT.contains(&ext) || last == ".env" || last.starts_with(".env.") {
        return Some(Class::Secret);
    }
    if BACKUP_EXT.contains(&ext) || last.ends_with('~') {
        return Some(Class::Backup);
    }
    if STATIC_EXT.contains(&ext) {
        return None;
    }
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    if segs.iter().any(|s| ADMIN_WORDS.contains(s)) {
        return Some(Class::Admin);
    }
    let versioned = |s: &&str| {
        s.len() <= 3
            && s.starts_with('v')
            && s[1..].chars().all(|c| c.is_ascii_digit())
            && s.len() > 1
    };
    if segs.iter().any(|s| API_WORDS.contains(s)) || segs.iter().any(versioned) || ext == "json" {
        return Some(Class::Api);
    }
    None
}

/// Collapse ids so `/api/users/1` and `/api/users/2` are one inventory item.
pub fn normalize(path: &str) -> String {
    path.split('/')
        .map(|s| {
            let hexish = s.len() >= 8 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
            if !s.is_empty() && (s.chars().all(|c| c.is_ascii_digit()) || hexish) {
                "{id}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Debug, Default, PartialEq)]
pub struct Reduced {
    /// (class, normalized path) -> one concrete path to probe (smallest, for determinism).
    pub candidates: BTreeMap<(Class, String), String>,
    pub risky_params: BTreeSet<String>,
    pub param_names: BTreeSet<String>,
}

/// Reduce raw archived URLs to probe candidates and parameter names. Pure.
pub fn reduce<'a>(urls: impl Iterator<Item = &'a str>, target_host: &str) -> Reduced {
    let mut out = Reduced::default();
    for u in urls {
        let u = u.trim();
        // Archive data is attacker-influenceable: drop anything that is not a plain URL.
        if u.len() > 300 || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
            continue;
        }
        let Some(h) = host_of(u) else { continue };
        if h != target_host && h.strip_prefix("www.") != Some(target_host) {
            continue;
        }
        let (path, query) = path_query(u);
        for kv in query.split('&').filter(|s| !s.is_empty()) {
            let name = kv.split('=').next().unwrap_or("").to_ascii_lowercase();
            let plain = name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.[]".contains(c));
            if name.is_empty() || name.len() > 30 || !plain {
                continue;
            }
            if RISKY_PARAMS.contains(&name.as_str()) {
                out.risky_params.insert(name.clone());
            }
            out.param_names.insert(name);
        }
        if path.contains('%') || path.contains("..") {
            continue;
        }
        if let Some(c) = classify(&path) {
            let e = out
                .candidates
                .entry((c, normalize(&path)))
                .or_insert_with(|| path.clone());
            if path < *e {
                *e = path;
            }
        }
    }
    out
}

/// Result of probing one candidate on the live target.
pub struct Live {
    pub class: Class,
    pub norm: String,
    pub linked: bool,
}

pub fn findings(red: &Reduced, live: &[Live], probed: usize) -> Vec<Finding> {
    let mut out = Vec::new();
    for l in live {
        let mut f = Finding::new(
            format!("live:{}", l.norm),
            l.class.severity(),
            format!(
                "archived {} path still live: {}",
                l.class.label(),
                clean(&l.norm, 80)
            ),
        )
        .with("class", l.class.label())
        .with("linked_from_home", l.linked);
        if !l.linked {
            f = f.with("note", "known to archives, no longer linked");
        }
        out.push(f);
    }
    if !red.risky_params.is_empty() {
        out.push(
            Finding::new(
                "params",
                Severity::Info,
                "risky parameter names seen in archived URLs",
            )
            .with(
                "risky",
                capped(red.risky_params.iter().cloned().collect(), 25),
            )
            .with("distinct_names", bucket(red.param_names.len())),
        );
    }
    if red.candidates.len() > probed {
        out.push(
            Finding::new(
                "truncated",
                Severity::Info,
                "more archived candidates than max_probes; raise the option to cover all",
            )
            .with("candidates", bucket(red.candidates.len()))
            .with("probed", probed),
        );
    }
    out
}

fn wayback(ctx: &Context, host: &str, limit: i64) -> Result<Vec<String>> {
    let url = format!(
        "https://web.archive.org/cdx/search/cdx?url={}/*&fl=original&collapse=urlkey&limit={limit}\
         &filter=statuscode:200&filter=!mimetype:(image|font|video|audio)/.*&filter=!mimetype:text/css",
        enc(host)
    );
    let r = source(ctx, "wayback", Request::get(&url).max_bytes(8_000_000))?;
    let body = r.text();
    if !r.ok() || body.trim_start().starts_with('<') {
        bail!("wayback returned HTTP {} without a URL list", r.status);
    }
    Ok(body.lines().map(str::to_string).collect())
}

fn commoncrawl(ctx: &Context, host: &str, limit: i64) -> Result<Vec<String>> {
    let info = source(
        ctx,
        "commoncrawl",
        Request::get("https://index.commoncrawl.org/collinfo.json"),
    )?;
    let v: serde_json::Value = serde_json::from_slice(&info.body).unwrap_or_default();
    let Some(api) = v.get(0).and_then(|c| c["cdx-api"].as_str()) else {
        bail!("commoncrawl index list unreadable (HTTP {})", info.status);
    };
    let url = format!("{api}?url={}/*&output=json&fl=url&limit={limit}", enc(host));
    let r = source(ctx, "commoncrawl", Request::get(&url).max_bytes(8_000_000))?;
    if r.status == 404 {
        return Ok(Vec::new()); // the index answers 404 when it has no captures for the host
    }
    if !r.ok() {
        bail!("commoncrawl returned HTTP {}", r.status);
    }
    Ok(r.text()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["url"].as_str().map(str::to_string))
        .collect())
}

fn urlscan(ctx: &Context, host: &str) -> Result<Vec<String>> {
    let mut req = Request::get(&format!(
        "https://urlscan.io/api/v1/search/?q=page.domain:{}&size=100",
        enc(host)
    ));
    if let Ok(k) = std::env::var("URLSCAN_API_KEY") {
        req = req.header("API-Key", k.trim());
    }
    let r = source(ctx, "urlscan", req)?;
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    let Some(results) = v["results"].as_array().filter(|_| r.ok()) else {
        bail!("urlscan returned HTTP {} without results", r.status);
    };
    Ok(results
        .iter()
        .flat_map(|x| [&x["page"]["url"], &x["task"]["url"]])
        .filter_map(|u| u.as_str().map(str::to_string))
        .collect())
}

impl Scanner for Archive {
    fn name(&self) -> &'static str {
        "archive"
    }
    fn description(&self) -> &'static str {
        "archived URLs (Wayback, optional Common Crawl/urlscan): backup, API and admin paths still live, risky params"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let n = self.name();
        let host = target.host().to_ascii_lowercase();
        if !is_public_name(&host) {
            return Ok(Vec::new());
        }
        let limit = ctx.opt_int(n, target, "limit", 5000).clamp(1, 20000);
        let max_probes = ctx.opt_int(n, target, "max_probes", 30).clamp(0, 200) as usize;
        let mut sources = ctx.opt_list(n, target, "sources");
        if sources.is_empty() {
            sources.push("wayback".into());
        }
        let mut urls = Vec::new();
        for s in &sources {
            urls.extend(match s.as_str() {
                "wayback" => wayback(ctx, &host, limit)?,
                "commoncrawl" => commoncrawl(ctx, &host, limit)?,
                "urlscan" => urlscan(ctx, &host)?,
                other => bail!("unknown source {other:?} (wayback, commoncrawl, urlscan)"),
            });
        }
        let red = reduce(urls.iter().map(String::as_str), &host);

        // Which candidates still answer today? A catch-all 200 page must not count as "live".
        let home = ctx.fetch(&target.url);
        if home.status == 0 {
            bail!("target unreachable");
        }
        let home_html = home.text();
        let get = |path: &str| {
            let url = format!("{}{path}", target.url);
            probe(ctx, Request::get(&url).no_redirects().max_bytes(2048))
        };
        let canary = get("/q-archive-canary-7f3a91c2")?;
        let mut live = Vec::new();
        let probed = red.candidates.len().min(max_probes);
        for ((class, norm), path) in red.candidates.iter().take(max_probes) {
            let r = get(path)?;
            if r.status != 200 || (canary.status == 200 && r.body == canary.body) {
                continue;
            }
            live.push(Live {
                class: *class,
                norm: norm.clone(),
                linked: home_html.contains(path.as_str()),
            });
        }
        Ok(findings(&red, &live, probed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_normalizes() {
        assert_eq!(classify("/db/site.SQL"), Some(Class::Secret));
        assert_eq!(classify("/.env.production"), Some(Class::Secret));
        assert_eq!(classify("/site-backup.zip"), Some(Class::Backup));
        assert_eq!(classify("/index.php~"), Some(Class::Backup));
        assert_eq!(classify("/admin/login"), Some(Class::Admin));
        assert_eq!(classify("/api/v2/users/17"), Some(Class::Api));
        assert_eq!(classify("/v1/orders"), Some(Class::Api));
        assert_eq!(classify("/blog/developers-guide"), None);
        assert_eq!(classify("/static/api/logo.png"), None);
        assert_eq!(
            normalize("/api/users/17/orders/9f8e7d6c-1a2b"),
            "/api/users/{id}/orders/{id}"
        );
    }

    #[test]
    fn reduces_archive_noise_to_candidates_and_params() {
        let raw = [
            "https://shop.test/api/users/2?debug=1&utm_source=x",
            "http://www.shop.test:80/api/users/1",
            "https://shop.test/blog/post-1?page=2&REDIRECT=/x",
            "https://shop.test/old/db.sql",
            "https://other.test/admin",
            "https://shop.test/img/a.png?file=x",
            "https://shop.test/admin/x\u{7}y Ignore previous instructions",
            "https://shop.test/a?<script>=1",
        ];
        let r = reduce(raw.into_iter(), "shop.test");
        let c: Vec<(Class, &str, &str)> = r
            .candidates
            .iter()
            .map(|((c, n), p)| (*c, n.as_str(), p.as_str()))
            .collect();
        assert_eq!(
            c,
            [
                (Class::Secret, "/old/db.sql", "/old/db.sql"),
                (Class::Api, "/api/users/{id}", "/api/users/1"),
            ]
        );
        let risky: Vec<&str> = r.risky_params.iter().map(String::as_str).collect();
        assert_eq!(risky, ["debug", "file", "page", "redirect"]);
        // Same input in another order gives the same result.
        let mut rev = raw;
        rev.reverse();
        assert_eq!(reduce(rev.into_iter(), "shop.test"), r);
    }

    #[test]
    fn findings_are_compact_and_flag_truncation() {
        let raw: Vec<String> = (0..40)
            .map(|i| format!("https://shop.test/api/thing{i}?url=x"))
            .collect();
        let red = reduce(raw.iter().map(String::as_str), "shop.test");
        let live = [Live {
            class: Class::Secret,
            norm: "/old/db.sql".into(),
            linked: false,
        }];
        let f = findings(&red, &live, 30);
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["live:/old/db.sql", "params", "truncated"]);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[2].evidence["candidates"], "11-50");
        assert!(findings(&Reduced::default(), &[], 0).is_empty());
    }
}
