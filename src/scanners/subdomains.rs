//! Passive subdomain discovery (certificate transparency) confirmed by live DNS: one `host:` finding
//! per subdomain that resolves, so a new one shows up in the diff. See docs/scanners/dns.md.
//!
//! The discovered set is kept in `<state_dir>/subdomains/<domain>.json` and only ever grows: CT search
//! returns unexpired certificates only, so without it a host would vanish when its certificate lapses.
use super::dnsq::{self, clean, Doh, HostStatus};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::{anyhow, bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

pub struct Subdomains;

const MAX_PAGES: usize = 20;
// Labels that mark non-production or administrative hosts, the first places an attacker looks.
const FLAGGED: &[&str] = &[
    "admin", "backup", "beta", "debug", "demo", "dev", "git", "gitlab", "grafana", "internal",
    "intranet", "jenkins", "kibana", "old", "preprod", "qa", "sandbox", "stage", "staging", "test",
    "uat", "vpn",
];

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Clone)]
pub struct Known {
    pub names: BTreeSet<String>,
    #[serde(default)]
    pub issuers: BTreeSet<String>,
    /// Cert Spotter cursor: id of the last issuance already merged.
    #[serde(default)]
    pub after: String,
}

#[derive(Debug, Default, PartialEq)]
pub struct Candidates {
    /// Sorted, capped at `max_hosts`.
    pub names: Vec<String>,
    pub truncated: bool,
    pub issuers: Vec<String>,
}

impl Scanner for Subdomains {
    fn name(&self) -> &'static str {
        "subdomains"
    }
    fn description(&self) -> &'static str {
        "passive subdomain discovery via certificate transparency, confirmed by DNS"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = dnsq::target_domain(ctx, target) else {
            return Ok(Vec::new());
        };
        let cands = candidates(ctx, target, &domain)?;
        let dns = Doh { ctx };
        let mut out = Vec::new();
        for (name, host) in cands
            .names
            .iter()
            .zip(dnsq::par_map(&cands.names, |n| dnsq::resolve(&dns, n)))
        {
            out.extend(host_findings(name, &host?, &domain));
        }
        out.extend(set_findings(&cands));
        Ok(out)
    }
}

fn set_findings(c: &Candidates) -> Vec<Finding> {
    let mut out = Vec::new();
    if c.truncated {
        out.push(Finding::new(
            "truncated",
            Severity::Low,
            "more subdomains known than max_hosts: some are not being checked",
        ));
    }
    if !c.issuers.is_empty() {
        out.push(
            Finding::new(
                "ct-issuers",
                Severity::Info,
                "certificate authorities seen issuing for this domain",
            )
            .with(
                "issuers",
                c.issuers.iter().take(12).cloned().collect::<Vec<_>>(),
            ),
        );
    }
    out
}

/// Findings for one candidate. Names that do not resolve produce nothing here (CT is full of dead
/// names); the takeover scanner still checks them.
pub fn host_findings(name: &str, host: &dnsq::Host, domain: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if host.status != HostStatus::Resolves || name == domain {
        return out;
    }
    let mut f = Finding::new(
        format!("host:{name}"),
        Severity::Info,
        format!("subdomain {name}"),
    );
    f = match host.cnames.first() {
        Some(c) => f.with("cname", clean(c, 100)),
        None => f.with("nets", dnsq::nets(&host.ips)),
    };
    let sub = name.strip_suffix(domain).unwrap_or(name);
    if let Some(word) = sub.split(['.', '-']).find(|l| FLAGGED.contains(l)) {
        f = f.with("flag", format!("non-production or admin name ({word})"));
    }
    out.push(f);
    if host.cnames.is_empty() && host.ips.iter().any(|ip| dnsq::is_internal(ip)) {
        out.push(Finding::new(
            format!("internal-ip:{name}"),
            Severity::Low,
            format!("{name} publishes a private or loopback address in public DNS"),
        ));
    }
    out
}

/// A name from a passive source, reduced to a hostname under `domain` (wildcard prefix dropped), or `None`.
pub fn in_scope(raw: &str, domain: &str) -> Option<String> {
    let n = dnsq::norm_name(raw.trim().trim_start_matches("*."));
    (dnsq::valid_host(&n) && (n == domain || n.ends_with(&format!(".{domain}")))).then_some(n)
}

/// One Cert Spotter page: (dns names, issuer names, id of the last issuance). `None` = not a valid page.
pub fn parse_certspotter(body: &str) -> Option<(Vec<String>, Vec<String>, Option<String>)> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let (mut names, mut issuers, mut last) = (Vec::new(), Vec::new(), None);
    for item in v.as_array()? {
        last = item.get("id").and_then(|i| i.as_str()).map(str::to_string);
        for n in item
            .get("dns_names")
            .and_then(|d| d.as_array())
            .into_iter()
            .flatten()
        {
            names.extend(n.as_str().map(str::to_string));
        }
        if let Some(i) = item
            .get("issuer")
            .and_then(|i| i.get("friendly_name"))
            .and_then(|n| n.as_str())
        {
            issuers.push(clean(i, 40));
        }
    }
    Some((names, issuers, last))
}

/// crt.sh JSON: `name_value` holds newline-separated names.
pub fn parse_crtsh(body: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    Some(
        v.as_array()?
            .iter()
            .filter_map(|i| i.get("name_value").and_then(|n| n.as_str()))
            .flat_map(|s| s.lines().map(str::to_string))
            .collect(),
    )
}

/// Shallow names first, then alphabetical, so the cap keeps the same hosts on every run.
pub fn select(known: &Known, max: usize) -> Candidates {
    let mut names: Vec<String> = known.names.iter().cloned().collect();
    names.sort_by(|a, b| (a.matches('.').count(), a).cmp(&(b.matches('.').count(), b)));
    let truncated = names.len() > max;
    names.truncate(max);
    names.sort();
    Candidates {
        names,
        truncated,
        issuers: known.issuers.iter().cloned().collect(),
    }
}

fn certspotter(ctx: &Context, domain: &str, known: &mut Known) -> Result<()> {
    for _ in 0..MAX_PAGES {
        let url = format!(
            "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&expand=issuer&after={}",
            known.after
        );
        let r = ctx.send(Request::get(&url));
        if r.status != 200 {
            bail!("certspotter unavailable (HTTP {})", r.status);
        }
        let (names, issuers, last) = parse_certspotter(&r.text())
            .ok_or_else(|| anyhow!("certspotter returned an unexpected body"))?;
        let Some(last) = last else { break };
        known
            .names
            .extend(names.iter().filter_map(|n| in_scope(n, domain)));
        known.issuers.extend(issuers);
        known.after = last;
    }
    Ok(())
}

fn crtsh(ctx: &Context, domain: &str, known: &mut Known) -> Result<()> {
    let r = ctx.send(Request::get(&format!(
        "https://crt.sh/?q=%25.{domain}&output=json"
    )));
    if r.status != 200 {
        bail!("crt.sh unavailable (HTTP {})", r.status);
    }
    let names =
        parse_crtsh(&r.text()).ok_or_else(|| anyhow!("crt.sh returned an unexpected body"))?;
    known
        .names
        .extend(names.iter().filter_map(|n| in_scope(n, domain)));
    Ok(())
}

fn discover(ctx: &Context, target: &Target, domain: &str) -> Result<Candidates> {
    let path = ctx
        .config
        .state_dir
        .join("subdomains")
        .join(format!("{domain}.json"));
    let mut known: Known = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let before = known.clone();
    let mut sources = ctx.opt_list("subdomains", target, "sources");
    if sources.is_empty() {
        sources.push("certspotter".into());
    }
    // A source that is down fails the scanner: the runner then keeps the previous findings.
    for s in &sources {
        match s.as_str() {
            "certspotter" => certspotter(ctx, domain, &mut known)?,
            "crtsh" => crtsh(ctx, domain, &mut known)?,
            other => bail!("unknown source {other:?} (known: certspotter, crtsh)"),
        }
    }
    let extra = ctx.opt_list("subdomains", target, "include");
    known.names.extend(
        extra
            .iter()
            .chain([&target.host().to_string()])
            .filter_map(|n| in_scope(n, domain)),
    );
    let exclude = ctx.opt_list("subdomains", target, "exclude");
    if known != before {
        std::fs::create_dir_all(path.parent().unwrap())
            .and_then(|_| std::fs::write(&path, serde_json::to_string(&known)?))
            .with_context(|| format!("cannot write {}", path.display()))?;
    }
    known.names.retain(|n| {
        !exclude
            .iter()
            .any(|e| n == e || n.ends_with(&format!(".{e}")))
    });
    let max = ctx
        .opt_int("subdomains", target, "max_hosts", 200)
        .clamp(1, 2000) as usize;
    Ok(select(&known, max))
}

type Slot = Arc<OnceLock<std::result::Result<Arc<Candidates>, String>>>;

/// The candidate set for `domain`, computed once per process and shared by `subdomains` and `takeover`.
pub fn candidates(ctx: &Context, target: &Target, domain: &str) -> Result<Arc<Candidates>> {
    static SLOTS: OnceLock<Mutex<HashMap<String, Slot>>> = OnceLock::new();
    let key = format!("{}\0{domain}", ctx.config.state_dir.display());
    let slot = SLOTS
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(key)
        .or_default()
        .clone();
    slot.get_or_init(|| {
        discover(ctx, target, domain)
            .map(Arc::new)
            .map_err(|e| format!("{e:#}"))
    })
    .clone()
    .map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::dnsq::testing::Fake;
    use super::dnsq::{Lookup, A, CNAME};
    use super::*;

    fn resolve_all(dns: &dyn Lookup, names: &[String], domain: &str) -> Result<Vec<Finding>> {
        let mut out = Vec::new();
        for n in names {
            out.extend(host_findings(n, &dnsq::resolve(dns, n)?, domain));
        }
        Ok(out)
    }

    #[test]
    fn parses_sources_and_scopes_names() {
        let page = r#"[{"id":"7","dns_names":["*.a.test","API.a.test","evil.test","a.test"],
            "issuer":{"friendly_name":"Let's Encrypt"}},
            {"id":"9","dns_names":["dev.a.test","bad name.a.test"],"issuer":{"friendly_name":"Sectigo"}}]"#;
        let (names, issuers, last) = parse_certspotter(page).unwrap();
        assert_eq!(last.as_deref(), Some("9"));
        assert_eq!(issuers, ["Let's Encrypt", "Sectigo"]);
        let scoped: BTreeSet<String> = names.iter().filter_map(|n| in_scope(n, "a.test")).collect();
        assert_eq!(
            scoped.into_iter().collect::<Vec<_>>(),
            ["a.test", "api.a.test", "dev.a.test"]
        );
        assert_eq!(parse_certspotter("[]").unwrap().2, None);
        // an error page or quota message is not an empty result
        assert!(parse_certspotter("API count exceeded").is_none());
        assert!(parse_certspotter(r#"{"code":"rate_limited"}"#).is_none());
        assert!(in_scope("nota.test", "a.test").is_none());
        let crt = r#"[{"name_value":"*.a.test\nwww.a.test"},{"name_value":"x.a.test"}]"#;
        assert_eq!(parse_crtsh(crt).unwrap().len(), 3);
        assert!(parse_crtsh("<html>502</html>").is_none());
    }

    #[test]
    fn cap_is_deterministic_and_reported() {
        let mut k = Known::default();
        for n in ["z.a.test", "b.a.test", "x.y.a.test", "a.a.test"] {
            k.names.insert(n.into());
        }
        let c = select(&k, 3);
        assert_eq!(c.names, ["a.a.test", "b.a.test", "z.a.test"]);
        assert!(c.truncated && !select(&k, 4).truncated);
        assert_eq!(super::set_findings(&c)[0].key, "truncated");
    }

    #[test]
    fn only_resolving_hosts_are_reported_and_new_ones_are_new_keys() {
        let dns = Fake::new(&[
            ("www.a.test", CNAME, "a.cdn.test"),
            ("a.cdn.test", A, "198.51.100.9"),
            ("staging-api.a.test", A, "192.0.2.4"),
            ("db.a.test", A, "10.0.0.5"),
        ])
        .nx(&["dead.a.test"]);
        let names: Vec<String> = [
            "a.test",
            "db.a.test",
            "dead.a.test",
            "staging-api.a.test",
            "www.a.test",
        ]
        .map(String::from)
        .to_vec();
        let f = resolve_all(&dns, &names, "a.test").unwrap();
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "host:db.a.test",
                "internal-ip:db.a.test",
                "host:staging-api.a.test",
                "host:www.a.test"
            ]
        );
        assert_eq!(f[3].evidence["cname"], "a.cdn.test");
        assert!(f[3].evidence.get("nets").is_none());
        assert!(f[2].evidence["flag"].as_str().unwrap().contains("staging"));
        assert!(f.iter().all(|x| x.severity <= Severity::Low));
        assert!(resolve_all(
            &Fake {
                down: true,
                ..Default::default()
            },
            &names,
            "a.test"
        )
        .is_err());
    }

    #[test]
    fn known_set_survives_a_roundtrip() {
        let mut k = Known {
            after: "42".into(),
            ..Default::default()
        };
        k.names.insert("a.a.test".into());
        let back: Known = serde_json::from_str(&serde_json::to_string(&k).unwrap()).unwrap();
        assert_eq!(k, back);
    }
}
