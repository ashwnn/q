//! robots.txt, sitemap.xml and security.txt review.
use super::expo_util::{self as u, Baseline};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Response;
use anyhow::Result;
use std::collections::BTreeSet;

pub struct WellKnown;

const NAME: &str = "wellknown";
const INTERESTING: &[&str] = &[
    ".env",
    ".git",
    "admin",
    "backup",
    "bak",
    "cgi-bin",
    "conf",
    "console",
    "dashboard",
    "debug",
    "dev",
    "dump",
    "export",
    "graphql",
    "internal",
    "jenkins",
    "login",
    "manage",
    "old",
    "phpmyadmin",
    "private",
    "secret",
    "sql",
    "staging",
    "swagger",
    "test",
    "tmp",
    "upload",
    "wp-admin",
];
const MAX_LISTED: usize = 12;

fn interesting(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
        .any(|seg| {
            INTERESTING
                .iter()
                .any(|k| seg == *k || (k.len() > 4 && seg.starts_with(k)))
        })
}

/// A real text file, not an HTML page or the site's soft 404.
fn is_text_file(r: &Response, path: &str, base: &Baseline) -> bool {
    r.status == 200 && !u::is_html(r) && !base.is_soft404(r, path)
}

fn safe_path(p: &str) -> Option<String> {
    let p = p
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches(['*', '$']);
    let ok = p.starts_with('/')
        && p.len() > 1
        && p.len() <= 80
        && p.chars()
            .all(|c| c.is_ascii_graphic() && !"<>\"'`\\".contains(c));
    ok.then(|| p.to_string())
}

fn listed(key: &str, title: &str, paths: BTreeSet<String>) -> Vec<Finding> {
    if paths.is_empty() {
        return Vec::new();
    }
    let total = paths.len();
    let shown: Vec<String> = paths.into_iter().take(MAX_LISTED).collect();
    let mut f = Finding::new(key, Severity::Info, title).with("paths", shown);
    if total > MAX_LISTED {
        f = f.with("truncated", true);
    }
    vec![f]
}

fn analyze_robots(body: &str) -> Vec<Finding> {
    let paths = body
        .lines()
        .filter_map(|l| {
            let l = l.split('#').next().unwrap_or("");
            let (k, v) = l.split_once(':')?;
            matches!(k.trim().to_ascii_lowercase().as_str(), "disallow" | "allow")
                .then(|| v.trim().to_string())
        })
        .filter(|p| interesting(p))
        .filter_map(|p| safe_path(&p))
        .collect();
    listed(
        "robots-interesting",
        "robots.txt lists sensitive-looking paths",
        paths,
    )
}

fn analyze_sitemap(body: &str) -> Vec<Finding> {
    let paths = body
        .split("<loc>")
        .skip(1)
        .filter_map(|s| s.split("</loc>").next())
        .map(|url| u::path_of(url.trim()))
        .filter(|p| interesting(p))
        .filter_map(|p| safe_path(&p))
        .collect();
    listed(
        "sitemap-interesting",
        "sitemap lists sensitive-looking paths",
        paths,
    )
}

/// `found` is the security.txt body and whether it came from the legacy `/security.txt` location.
fn analyze_security_txt(found: Option<(&str, bool)>, now: i64) -> Vec<Finding> {
    let Some((body, legacy)) = found else {
        return vec![Finding::new(
            "security-txt-missing",
            Severity::Low,
            "no security.txt",
        )];
    };
    let field = |name: &str| -> Vec<String> {
        body.lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .collect()
    };
    let mut out = Vec::new();
    if legacy {
        out.push(Finding::new(
            "security-txt-legacy-location",
            Severity::Info,
            "security.txt only at /security.txt, not /.well-known/",
        ));
    }
    if field("contact").iter().all(|c| c.is_empty()) {
        out.push(Finding::new(
            "security-txt-no-contact",
            Severity::Low,
            "security.txt has no Contact field",
        ));
    }
    match field("expires").first() {
        None => out.push(Finding::new(
            "security-txt-no-expires",
            Severity::Low,
            "security.txt has no Expires field",
        )),
        Some(v) => match u::parse_rfc3339(v) {
            None => out.push(
                Finding::new(
                    "security-txt-bad-expires",
                    Severity::Low,
                    "security.txt Expires is not an RFC 3339 date",
                )
                .with("expires", u::clean(v, 40)),
            ),
            Some(t) => {
                if let Some(bucket) = u::expiry_bucket(t - now) {
                    let (sev, title) = match bucket {
                        "expired" => (Severity::Medium, "security.txt has expired"),
                        _ => (Severity::Info, "security.txt expires soon"),
                    };
                    out.push(
                        Finding::new("security-txt-expiry", sev, title).with("expires_in", bucket),
                    );
                }
            }
        },
    }
    out
}

impl Scanner for WellKnown {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "robots.txt / sitemap.xml sensitive paths and security.txt presence, contact and expiry"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        u::root(target, ctx)?;
        let origin = u::origin(&target.url);
        let base = Baseline::fetch(ctx, &origin)?;
        let follow = |path: &str| {
            u::send(
                ctx,
                crate::http::Request::get(&format!("{origin}{path}")).max_bytes(262_144),
            )
        };
        let mut out = Vec::new();

        let robots = follow("/robots.txt");
        if is_text_file(&robots, "/robots.txt", &base) {
            out.extend(analyze_robots(&robots.text()));
        }
        if ctx.opt_bool(NAME, target, "sitemap", true) {
            let sm = follow("/sitemap.xml");
            if sm.status == 200
                && sm.text().contains("<loc>")
                && !base.is_soft404(&sm, "/sitemap.xml")
            {
                out.extend(analyze_sitemap(&sm.text()));
            }
        }
        if ctx.opt_bool(NAME, target, "security_txt", true) {
            let looks = |r: &Response, p: &str| {
                is_text_file(r, p, &base) && r.text().to_ascii_lowercase().contains("contact:")
            };
            let modern = follow("/.well-known/security.txt");
            let legacy = follow("/security.txt");
            if modern.status == 0 && legacy.status == 0 {
                anyhow::bail!("target unreachable for security.txt");
            }
            let m = modern.text();
            let l = legacy.text();
            let found = if looks(&modern, "/.well-known/security.txt") {
                Some((m.as_str(), false))
            } else if looks(&legacy, "/security.txt") {
                Some((l.as_str(), true))
            } else {
                None
            };
            out.extend(analyze_security_txt(found, u::now()));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_paths_are_sorted_filtered_and_sanitized() {
        let body = "User-agent: *\nDisallow: /zeta/admin/\nDisallow: /cart\nAllow: /backup.zip # old\nDisallow: /admin/<script>\nDisallow: /Private*\nSitemap: https://x/s.xml\n";
        let out = analyze_robots(body);
        assert_eq!(
            out[0].evidence["paths"],
            serde_json::json!(["/Private", "/backup.zip", "/zeta/admin/"])
        );
        assert!(
            analyze_robots("User-agent: *\nDisallow: /cart\nDisallow: /latest-news\n").is_empty()
        );
    }

    #[test]
    fn sitemap_paths() {
        let body = "<urlset><url><loc>https://x.test/blog/a</loc></url><url><loc> https://x.test/staging/login </loc></url></urlset>";
        assert_eq!(
            analyze_sitemap(body)[0].evidence["paths"],
            serde_json::json!(["/staging/login"])
        );
    }

    #[test]
    fn security_txt_states() {
        let now = u::epoch(2026, 6, 1, 0, 0, 0);
        let keys = |f: Option<(&str, bool)>| -> Vec<String> {
            analyze_security_txt(f, now)
                .into_iter()
                .map(|f| f.key)
                .collect()
        };
        assert_eq!(keys(None), ["security-txt-missing"]);
        assert!(keys(Some((
            "Contact: mailto:a@x.test\nExpires: 2027-01-01T00:00:00Z\n",
            false
        )))
        .is_empty());
        assert_eq!(
            keys(Some(("Contact: mailto:a@x.test\n", true))),
            ["security-txt-legacy-location", "security-txt-no-expires"]
        );
        let out = analyze_security_txt(
            Some(("Contact: x\nExpires: 2026-01-01T00:00:00Z", false)),
            now,
        );
        assert_eq!(
            (out[0].severity, out[0].evidence["expires_in"].as_str()),
            (Severity::Medium, Some("expired"))
        );
        let out = analyze_security_txt(
            Some(("Contact: x\nExpires: 2026-06-10T00:00:00Z", false)),
            now,
        );
        assert_eq!(out[0].evidence["expires_in"], "<14d");
        assert_eq!(
            keys(Some(("Expires: tomorrow", false))),
            ["security-txt-no-contact", "security-txt-bad-expires"]
        );
    }
}
