//! Third-party origins a page loads code from (scripts, styles, frames) and the origins its CSP allows:
//! inventory, missing Subresource Integrity, hosts that no longer resolve, compromised or unpinned CDNs.
//! Everything is reduced to hosts: full URLs carry versions and cache-busters that change per deploy.
//! Scripts injected at runtime (tag managers) are invisible without a browser.
use super::jscollect::{
    bucket, cap, clean, collected, host, is_ip, path, resolve, set_hash, Collected,
};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::net::ToSocketAddrs;

pub struct ThirdParty;

const NAME: &str = "thirdparty";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dns {
    Resolves,
    /// Definitive "no such name".
    NxDomain,
    /// Timeout or resolver failure: the item is skipped.
    Unknown,
}

fn lookup(h: &str) -> Dns {
    match (h, 443).to_socket_addrs() {
        Ok(_) => Dns::Resolves,
        Err(e) => {
            let m = e.to_string().to_ascii_lowercase();
            let nx = ["not known", "nodename nor servname", "no such host"];
            if nx.iter().any(|x| m.contains(x)) {
                Dns::NxDomain
            } else {
                Dns::Unknown
            }
        }
    }
}

impl Scanner for ThirdParty {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "third-party script/style/frame and CSP origin inventory, missing SRI, dangling or compromised hosts"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        let exempt = ctx.opt_list(NAME, target, "sri_exempt");
        // A dangling result needs two definitive answers and a resolver that works for the target itself.
        let resolver_ok =
            ctx.opt_bool(NAME, target, "check_dns", true) && lookup(&c.host) == Dns::Resolves;
        let dns = |h: &str| match lookup(h) {
            Dns::NxDomain => lookup(h),
            other => other,
        };
        Ok(analyze(
            &c,
            &exempt,
            if resolver_ok { Some(&dns) } else { None },
        ))
    }
}

/// Vendor loaders that change without notice and cannot be pinned with SRI.
const SRI_EXEMPT: &[&str] = &[
    "googletagmanager.com",
    "google-analytics.com",
    "google.com",
    "gstatic.com",
    "recaptcha.net",
    "stripe.com",
    "paypal.com",
    "hcaptcha.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "intercom.io",
    "intercomcdn.com",
    "segment.com",
    "hotjar.com",
    "facebook.net",
    "twitter.com",
    "linkedin.com",
    "clarity.ms",
    "sentry-cdn.com",
    "plausible.io",
    "youtube.com",
    "vimeo.com",
    "googlesyndication.com",
    "doubleclick.net",
    "hs-scripts.com",
    "hsforms.net",
    "typekit.net",
];
/// Public CDNs that serve arbitrary user-chosen packages or files.
const OPEN_CDNS: &[&str] = &[
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "raw.githubusercontent.com",
    "rawgit.com",
    "cdn.rawgit.com",
    "esm.sh",
    "cdn.skypack.dev",
    "ajax.googleapis.com",
];
/// Domains involved in the 2024 polyfill.io supply-chain incident.
const COMPROMISED: &[&str] = &[
    "polyfill.io",
    "bootcss.com",
    "bootcdn.net",
    "staticfile.org",
    "staticfile.net",
];
/// Wildcards on shared hosting let anyone publish to an allowed origin.
const SHARED_WILDCARDS: &[&str] = &[
    "*.amazonaws.com",
    "*.s3.amazonaws.com",
    "*.cloudfront.net",
    "*.github.io",
    "*.githubusercontent.com",
    "*.herokuapp.com",
    "*.azurewebsites.net",
    "*.blob.core.windows.net",
    "*.vercel.app",
    "*.netlify.app",
    "*.pages.dev",
    "*.workers.dev",
    "*.appspot.com",
    "*.googleapis.com",
    "*.firebaseapp.com",
    "*.web.app",
];

fn ends_with_domain(h: &str, d: &str) -> bool {
    h == d || h.ends_with(&format!(".{d}"))
}

/// CSP directive -> source tokens, from every policy on the page (header and meta).
pub fn csp(c: &Collected) -> BTreeMap<String, BTreeSet<String>> {
    let mut policies: Vec<String> = Vec::new();
    for p in &c.pages {
        for (k, v) in &p.headers {
            if k == "content-security-policy" {
                policies.push(v.clone());
            }
        }
        for t in &p.tags {
            let equiv = t.attr("http-equiv").unwrap_or("");
            if t.name == "meta" && equiv.eq_ignore_ascii_case("content-security-policy") {
                policies.extend(t.attr("content").map(str::to_string));
            }
        }
    }
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in policies {
        for d in p.split(';') {
            let mut it = d.split_whitespace();
            let Some(name) = it.next() else { continue };
            let e = out.entry(name.to_ascii_lowercase()).or_default();
            e.extend(it.map(|t| t.to_ascii_lowercase()));
        }
    }
    out
}

/// Host part of a CSP source expression (`https://*.x.test:443/p` -> `*.x.test`); None for keywords and schemes.
fn csp_host(tok: &str) -> Option<String> {
    if tok.starts_with('\'') || tok == "*" || tok.ends_with(':') {
        return None;
    }
    let t = tok.split_once("://").map(|x| x.1).unwrap_or(tok);
    let h = t.split(['/', ':']).next().unwrap_or("");
    let ok = h.contains('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-*".contains(&b));
    ok.then(|| h.to_string())
}

/// jsDelivr/unpkg package referenced without an exact version.
fn unpinned(h: &str, url: &str) -> Option<String> {
    let p = path(url);
    let spec = match h {
        "cdn.jsdelivr.net" => {
            let rest = p.strip_prefix("/npm/").or_else(|| p.strip_prefix("/gh/"))?;
            let n = if rest.starts_with('@') || p.starts_with("/gh/") {
                2
            } else {
                1
            };
            rest.split('/').take(n).collect::<Vec<_>>().join("/")
        }
        "unpkg.com" => {
            let rest = p.strip_prefix('/')?;
            let n = if rest.starts_with('@') { 2 } else { 1 };
            rest.split('/').take(n).collect::<Vec<_>>().join("/")
        }
        _ => return None,
    };
    let (name, ver) = match spec[1..].rfind('@') {
        Some(i) => (&spec[..i + 1], &spec[i + 2..]),
        None => (spec.as_str(), ""),
    };
    let exact = ver.split('.').count() >= 3 && ver.starts_with(|c: char| c.is_ascii_digit());
    (!exact && !name.is_empty()).then(|| clean(name, 40))
}

pub fn analyze(
    c: &Collected,
    extra_exempt: &[String],
    dns: Option<&dyn Fn(&str) -> Dns>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let https = c.base.starts_with("https://");
    // kind -> third-party hosts
    let mut kinds: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for s in c.scripts.iter().filter(|s| s.declared && !s.first_party) {
        kinds.entry("script").or_default().insert(s.host.clone());
    }
    for p in &c.pages {
        for t in &p.tags {
            let (kind, href) = match t.name.as_str() {
                "iframe" => ("frame", t.attr("src")),
                "link"
                    if t.attr("rel")
                        .is_some_and(|r| r.to_ascii_lowercase().contains("stylesheet")) =>
                {
                    ("style", t.attr("href"))
                }
                _ => continue,
            };
            let h = href.and_then(|u| resolve(&p.url, u)).and_then(|u| host(&u));
            if let Some(h) = h.filter(|h| !c.first_party(h)) {
                kinds.entry(kind).or_default().insert(h);
            }
        }
    }
    let all: BTreeSet<String> = kinds
        .iter()
        .flat_map(|(k, v)| v.iter().map(move |h| format!("{k}:{h}")))
        .collect();
    if !all.is_empty() {
        let mut f = Finding::new(
            "origins",
            Severity::Info,
            "third-party origins the page loads code from",
        )
        .with("count", bucket(all.len()))
        .with("set", set_hash(all.iter()));
        for (k, v) in &kinds {
            f = f.with(k, cap(v.iter(), 10));
        }
        out.push(f);
    }

    // Per-host script facts.
    let exempt = |h: &str| {
        SRI_EXEMPT.iter().any(|d| ends_with_domain(h, d))
            || extra_exempt.iter().any(|d| ends_with_domain(h, d))
    };
    let mut no_sri: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let (mut no_cors, mut mixed, mut loose) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeMap::<&str, BTreeSet<String>>::new(),
    );
    for s in c.scripts.iter().filter(|s| s.declared && !s.first_party) {
        let h = s.host.as_str();
        if s.integrity.is_empty() && !exempt(h) {
            no_sri.entry(h).or_default().insert(&s.norm);
        }
        if !s.integrity.is_empty() && !s.crossorigin {
            no_cors.insert(h);
        }
        if https && s.url.starts_with("http://") {
            mixed.insert(h);
        }
        if let Some(pkg) = unpinned(h, &s.url) {
            loose.entry(h).or_default().insert(pkg);
        }
        if is_ip(h) {
            out.push(Finding::new(
                format!("script-from-ip:{h}"),
                Severity::Low,
                format!("script loaded from bare IP {h}"),
            ));
        }
    }
    for (h, names) in no_sri {
        let sev = if OPEN_CDNS.contains(&h) {
            Severity::Medium
        } else {
            Severity::Low
        };
        out.push(
            Finding::new(
                format!("no-sri:{h}"),
                sev,
                format!("scripts from {h} loaded without Subresource Integrity"),
            )
            .with("count", bucket(names.len()))
            .with("scripts", cap(names, 3)),
        );
    }
    for h in no_cors {
        out.push(Finding::new(
            format!("sri-no-crossorigin:{h}"),
            Severity::Info,
            format!("integrity set without crossorigin on scripts from {h}"),
        ));
    }
    for h in mixed {
        out.push(Finding::new(
            format!("mixed-content:{h}"),
            Severity::Medium,
            format!("script from {h} loaded over http"),
        ));
    }
    for (h, pkgs) in loose {
        out.push(
            Finding::new(
                format!("unpinned-cdn:{h}"),
                Severity::Low,
                format!("{h} packages loaded without an exact version"),
            )
            .with("packages", cap(pkgs, 5)),
        );
    }

    // CSP origin inventory.
    let policy = csp(c);
    let effective = ["script-src-elem", "script-src", "default-src"]
        .iter()
        .find_map(|d| policy.get(*d));
    let mut csp_script = BTreeSet::new();
    if !policy.is_empty() {
        let pairs: BTreeSet<String> = policy
            .iter()
            .flat_map(|(d, toks)| {
                toks.iter()
                    .filter_map(move |t| csp_host(t).map(|h| format!("{d} {h}")))
            })
            .collect();
        csp_script = effective
            .map(|t| t.iter().filter_map(|x| csp_host(x)).collect())
            .unwrap_or_default();
        out.push(
            Finding::new(
                "csp-origins",
                Severity::Info,
                "origins allowed by the Content-Security-Policy",
            )
            .with("script", cap(csp_script.iter().map(|h| clean(h, 60)), 12))
            .with("all", bucket(pairs.len()))
            .with("set", set_hash(pairs.iter())),
        );
        let broad: BTreeSet<String> = effective
            .into_iter()
            .flatten()
            .filter(|t| {
                ["*", "https:", "http:", "data:"].contains(&t.as_str())
                    || csp_host(t).is_some_and(|h| {
                        SHARED_WILDCARDS.contains(&h.as_str()) || OPEN_CDNS.contains(&h.as_str())
                    })
            })
            .map(|t| clean(t, 60))
            .collect();
        if !broad.is_empty() {
            out.push(
                Finding::new(
                    "csp-broad",
                    Severity::Low,
                    "CSP script sources that anyone can publish to",
                )
                .with("tokens", cap(broad, 8)),
            );
        }
    }

    // Hosts with a known supply-chain incident, and hosts that no longer resolve.
    let mut check: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (k, hosts) in &kinds {
        for h in hosts {
            check.entry(h.clone()).or_default().insert(k);
        }
    }
    for h in csp_script
        .iter()
        .filter(|h| !h.contains('*') && !c.first_party(h))
    {
        check.entry(h.clone()).or_default().insert("csp");
    }
    for (h, via) in check.iter().take(40) {
        let via: Vec<&str> = via.iter().copied().collect();
        if COMPROMISED.iter().any(|d| ends_with_domain(h, d)) {
            out.push(
                Finding::new(
                    format!("compromised-cdn:{h}"),
                    Severity::High,
                    format!("{h} has a known supply-chain compromise"),
                )
                .with("via", via.clone()),
            );
        }
        if is_ip(h) {
            continue;
        }
        if dns.is_some_and(|d| d(h) == Dns::NxDomain) {
            out.push(
                Finding::new(
                    format!("dangling-host:{h}"),
                    Severity::High,
                    format!("{h} is trusted by the page but does not resolve (registrable?)"),
                )
                .with("via", via),
            );
        }
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    fn fake_dns(h: &str) -> Dns {
        match h {
            h if h.ends_with(".invalid") => Dns::NxDomain,
            "fonts.cdn-t.test" => Dns::Unknown,
            _ => Dns::Resolves,
        }
    }

    #[test]
    fn fixture_third_parties() {
        let f = analyze(&fixture::deploy_a(), &[], Some(&fake_dns));
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "compromised-cdn:cdn.polyfill.io",
                "csp-broad",
                "csp-origins",
                "dangling-host:gone.invalid",
                "dangling-host:old.invalid",
                "no-sri:cdn.jsdelivr.net",
                "no-sri:cdn.polyfill.io",
                "no-sri:gone.invalid",
                "origins",
                "sri-no-crossorigin:cdnjs.cloudflare.com",
                "unpinned-cdn:cdn.jsdelivr.net",
            ]
        );
        let get = |k: &str| f.iter().find(|x| x.key == k).unwrap();
        assert_eq!(get("no-sri:cdn.jsdelivr.net").severity, Severity::Medium);
        assert_eq!(
            get("unpinned-cdn:cdn.jsdelivr.net").evidence["packages"],
            serde_json::json!(["left-pad"])
        );
        assert_eq!(
            get("dangling-host:old.invalid").evidence["via"],
            serde_json::json!(["csp"])
        );
        assert_eq!(
            get("csp-broad").evidence["tokens"],
            serde_json::json!(["*.cloudfront.net", "https:", "https://cdn.jsdelivr.net"])
        );
        let o = get("origins");
        assert_eq!(
            o.evidence["frame"],
            serde_json::json!(["player.video-t.test"])
        );
        assert_eq!(o.evidence["style"], serde_json::json!(["fonts.cdn-t.test"]));
        assert_eq!(f, analyze(&fixture::deploy_b(), &[], Some(&fake_dns)));
    }

    #[test]
    fn options_and_offline() {
        let f = analyze(&fixture::deploy_a(), &["jsdelivr.net".to_string()], None);
        assert!(!f
            .iter()
            .any(|x| x.key == "no-sri:cdn.jsdelivr.net" || x.key.starts_with("dangling")));
    }

    #[test]
    fn pinning() {
        assert_eq!(
            unpinned(
                "cdn.jsdelivr.net",
                "https://cdn.jsdelivr.net/npm/@scope/pkg@latest/x.js"
            )
            .unwrap(),
            "@scope/pkg"
        );
        assert!(unpinned(
            "cdn.jsdelivr.net",
            "https://cdn.jsdelivr.net/npm/@scope/pkg@1.2.3/x.js"
        )
        .is_none());
        assert_eq!(
            unpinned("unpkg.com", "https://unpkg.com/react@18/umd/react.js").unwrap(),
            "react"
        );
        assert!(unpinned(
            "cdn.jsdelivr.net",
            "https://cdn.jsdelivr.net/gh/u/repo@1.0.0/x.js"
        )
        .is_none());
    }
}
