//! Dangling DNS pointers an attacker can claim: CNAMEs to unclaimed cloud resources or names that no
//! longer exist, NS delegations and MX records pointing at dead hosts. See docs/scanners/dns.md.
use super::dnsq::{self, clean, Doh, Host, HostStatus, Lookup, WireReply};
use super::{subdomains, Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::Request;
use anyhow::Result;
use std::collections::BTreeSet;
use std::time::Duration;

pub struct Takeover;

#[derive(Debug)]
pub struct Provider {
    pub name: &'static str,
    /// CNAME target suffixes.
    pub suffixes: &'static [&'static str],
    /// Text the provider serves for an unclaimed resource; empty = the signal is NXDOMAIN on the target.
    pub body: &'static [&'static str],
    /// "Edge case" in can-i-take-over-xyz: claimable only under extra conditions.
    pub edge: bool,
}

const fn p(
    name: &'static str,
    suffixes: &'static [&'static str],
    body: &'static [&'static str],
    edge: bool,
) -> Provider {
    Provider {
        name,
        suffixes,
        body,
        edge,
    }
}

/// Fingerprints from EdOverflow/can-i-take-over-xyz `fingerprints.json` (entries marked Vulnerable or
/// Edge case). Suffixes the list leaves empty are the providers' documented CNAME targets.
pub const PROVIDERS: &[Provider] = &[
    p(
        "AWS Elastic Beanstalk",
        &["elasticbeanstalk.com"],
        &[],
        false,
    ),
    p(
        "AWS S3",
        &["s3.amazonaws.com", "amazonaws.com"],
        &["The specified bucket does not exist"],
        false,
    ),
    p(
        "Agile CRM",
        &["agilecrm.com"],
        &["Sorry, this page is no longer available."],
        false,
    ),
    p(
        "Anima",
        &["animaapp.io"],
        &["The page you were looking for does not exist."],
        false,
    ),
    p(
        "Bitbucket",
        &["bitbucket.io"],
        &["Repository not found"],
        false,
    ),
    p(
        "Campaign Monitor",
        &["createsend.com"],
        &["Trying to access your account?"],
        false,
    ),
    p("Discourse", &["trydiscourse.com"], &[], false),
    p(
        "Gemfury",
        &["furyns.com"],
        &["404: This page could not be found."],
        false,
    ),
    p(
        "Ghost",
        &["ghost.io"],
        &[
            "Site unavailable.",
            "Failed to resolve DNS path for this host",
        ],
        false,
    ),
    p(
        "GitHub Pages",
        &["github.io"],
        &["There isn't a GitHub Pages site here."],
        true,
    ),
    p(
        "HatenaBlog",
        &["hatenablog.com"],
        &["404 Blog is not found"],
        false,
    ),
    p(
        "Help Juice",
        &["helpjuice.com"],
        &["We could not find what you're looking for."],
        false,
    ),
    p(
        "Help Scout",
        &["helpscoutdocs.com"],
        &["No settings were found for this company:"],
        false,
    ),
    p(
        "Heroku",
        &["herokuapp.com", "herokudns.com"],
        &["No such app"],
        true,
    ),
    p(
        "Intercom",
        &["custom.intercom.help"],
        &["Uh oh. That page doesn't exist."],
        true,
    ),
    p(
        "JetBrains YouTrack",
        &["youtrack.cloud"],
        &["is not a registered InCloud YouTrack"],
        false,
    ),
    p(
        "Microsoft Azure",
        &[
            "azure-api.net",
            "azurecontainer.io",
            "azurecr.io",
            "azuredatalakestore.net",
            "azureedge.net",
            "azurehdinsight.net",
            "azurewebsites.net",
            "blob.core.windows.net",
            "cloudapp.azure.com",
            "cloudapp.net",
            "database.windows.net",
            "redis.cache.windows.net",
            "search.windows.net",
            "servicebus.windows.net",
            "trafficmanager.net",
        ],
        &[],
        false,
    ),
    p(
        "Netlify",
        &["netlify.app", "netlify.com"],
        &["Not Found - Request ID:"],
        true,
    ),
    p("Ngrok", &["ngrok.io"], &["ngrok.io not found"], false),
    p(
        "Pantheon",
        &["pantheonsite.io"],
        &["404 error unknown site!"],
        false,
    ),
    p(
        "Readme.io",
        &["readme.io"],
        &["The creators of this project are still working on making everything perfect!"],
        false,
    ),
    p(
        "Read the Docs",
        &["readthedocs.io"],
        &["The link you have followed or the URL that you entered does not exist."],
        false,
    ),
    p(
        "Shopify",
        &["myshopify.com"],
        &["Sorry, this shop is currently unavailable."],
        true,
    ),
    p(
        "Strikingly",
        &["s.strikinglydns.com"],
        &["PAGE NOT FOUND."],
        false,
    ),
    p("Surge.sh", &["surge.sh"], &["project not found"], false),
    p(
        "SurveySparrow",
        &["surveysparrow.com"],
        &["Account not found."],
        false,
    ),
    p(
        "Tilda",
        &["tilda.ws"],
        &["Please renew your subscription"],
        true,
    ),
    p(
        "Tumblr",
        &["domains.tumblr.com"],
        &["Whatever you were looking for doesn't currently exist at this address"],
        true,
    ),
    p(
        "Uberflip",
        &["read.uberflip.com"],
        &["The URL you've accessed does not provide a hub."],
        false,
    ),
    p(
        "UptimeRobot",
        &["stats.uptimerobot.com"],
        &["page not found"],
        false,
    ),
    p(
        "Vercel",
        &["vercel.app", "vercel-dns.com", "now.sh"],
        &["DEPLOYMENT_NOT_FOUND"],
        true,
    ),
    p(
        "Webflow",
        &["proxy.webflow.com", "proxy-ssl.webflow.com"],
        &["The page you are looking for doesn't exist or has been moved."],
        true,
    ),
    p(
        "WordPress.com",
        &["wordpress.com"],
        &["Do you want to register"],
        false,
    ),
    p(
        "Worksites",
        &["worksites.net"],
        &["Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."],
        false,
    ),
];

// Managed DNS hosts where anyone can create a zone for a name: a lame delegation there is claimable.
const CLOUD_DNS: &[&str] = &[
    "awsdns",
    "azure-dns",
    "digitalocean.com",
    "googledomains.com",
    "nsone.net",
    "dnsimple.com",
    "hetzner.com",
    "linode.com",
];
const MAX_FETCHES: usize = 30;
const MAX_BROKEN_ZONES: usize = 10;

pub fn provider(cname: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| {
        p.suffixes
            .iter()
            .any(|s| cname == *s || cname.ends_with(&format!(".{s}")))
    })
}

#[derive(Debug)]
pub enum Check {
    Clean,
    Found(Finding),
    /// Resolves through a provider that serves a recognisable page for unclaimed resources.
    Fetch(&'static Provider, String),
}

/// Classify one name from its resolution. `domain` = the owner's zone.
pub fn check_name(dns: &dyn Lookup, name: &str, host: &Host, domain: &str) -> Result<Check> {
    let Some(last) = host.cnames.last() else {
        return Ok(Check::Clean);
    };
    let prov = host.cnames.iter().find_map(|c| provider(c));
    if host.status == HostStatus::NxDomain {
        let internal = last == domain || last.ends_with(&format!(".{domain}"));
        let free = !internal && dnsq::unregistered(dns, last)?;
        let sev = if free {
            Severity::Critical
        } else if prov.is_some() {
            Severity::High
        } else if internal {
            Severity::Low
        } else {
            Severity::Medium
        };
        let mut f = Finding::new(
            format!("cname-nxdomain:{name}"),
            sev,
            format!("dangling CNAME: {name} points to a name that does not exist"),
        )
        .with("cname", clean(last, 100))
        .with("unregistered_domain", free);
        if let Some(p) = prov {
            f = f.with("provider", p.name);
        }
        return Ok(Check::Found(f));
    }
    match prov {
        Some(p) if host.status == HostStatus::Resolves && !p.body.is_empty() => {
            Ok(Check::Fetch(p, last.clone()))
        }
        _ => Ok(Check::Clean),
    }
}

/// `body` = what the name serves over HTTP.
pub fn fingerprint(p: &Provider, name: &str, cname: &str, body: &str) -> Option<Finding> {
    p.body.iter().any(|s| body.contains(s)).then(|| {
        Finding::new(
            format!("takeover:{name}"),
            if p.edge {
                Severity::Medium
            } else {
                Severity::High
            },
            format!(
                "possible subdomain takeover: {name} points to an unclaimed {} resource",
                p.name
            ),
        )
        .with("provider", p.name)
        .with("cname", clean(cname, 100))
        .with(
            "confidence",
            if p.edge {
                "edge-case"
            } else {
                "known-vulnerable"
            },
        )
    })
}

/// NS and MX hosts of `zone` that do not exist any more.
pub fn dangling_records(dns: &dyn Lookup, zone: &str) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let ns = dns.query(zone, dnsq::NS)?.values(dnsq::NS);
    let mx = super::email::mx_hosts(&dns.query(zone, dnsq::MX)?.values(dnsq::MX));
    for (kind, hosts) in [("ns", ns), ("mx", mx)] {
        for h in hosts.iter().filter(|h| dnsq::valid_host(h)).take(13) {
            if dnsq::resolve(dns, h)?.status == HostStatus::NxDomain {
                out.push(dangling(dns, kind, zone, h)?);
            }
        }
    }
    Ok(out)
}

fn dangling(dns: &dyn Lookup, kind: &str, zone: &str, host: &str) -> Result<Finding> {
    let free = dnsq::unregistered(dns, host)?;
    let what = if kind == "ns" {
        "nameserver: whoever controls that name controls the zone"
    } else {
        "mail server: whoever controls that name receives the mail"
    };
    Ok(Finding::new(
        format!("{kind}-dangling:{zone}:{host}"),
        if free {
            Severity::Critical
        } else {
            Severity::High
        },
        format!("{zone} points to nonexistent {what}"),
    )
    .with("host", clean(host, 100))
    .with("unregistered_domain", free))
}

/// The delegation covering `name` in a non-recursive reply from the parent zone's server: (zone, NS hosts).
pub fn referral(w: &WireReply, name: &str, domain: &str) -> Option<(String, Vec<String>)> {
    let covers = |owner: &str| {
        owner != domain
            && owner.ends_with(&format!(".{domain}"))
            && (name == owner || name.ends_with(&format!(".{owner}")))
    };
    let zone = w
        .authority
        .iter()
        .chain(&w.answers)
        .find(|(o, t, _)| *t == dnsq::NS && covers(o))?
        .0
        .clone();
    let ns: BTreeSet<String> = w
        .authority
        .iter()
        .chain(&w.answers)
        .filter(|(o, t, h)| *t == dnsq::NS && *o == zone && dnsq::valid_host(h))
        .map(|x| x.2.clone())
        .collect();
    Some((zone, ns.into_iter().collect()))
}

/// A delegated server that refuses the zone, fails, or answers without authority does not host it.
pub fn is_lame(w: &WireReply) -> bool {
    matches!(w.rcode, 2 | 5) || (w.rcode == 0 && !w.aa && w.answers.is_empty())
}

fn lame_finding(zone: &str, ns: &str) -> Finding {
    let cloud = CLOUD_DNS.iter().any(|c| ns.contains(c));
    Finding::new(
        format!("ns-lame:{zone}:{ns}"),
        if cloud {
            Severity::High
        } else {
            Severity::Medium
        },
        format!("lame delegation: {ns} is listed for {zone} but does not serve it"),
    )
    .with("nameserver", clean(ns, 100))
    .with("claimable_dns_host", cloud)
}

impl Scanner for Takeover {
    fn name(&self) -> &'static str {
        "takeover"
    }
    fn description(&self) -> &'static str {
        "dangling CNAME / subdomain takeover, dangling NS and MX, lame delegations"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = dnsq::target_domain(ctx, target) else {
            return Ok(Vec::new());
        };
        let dns = Doh { ctx };
        let prev = dnsq::previous(ctx, "takeover", &target.name);
        let cands = subdomains::candidates(ctx, target, &domain)?;
        let mut names: BTreeSet<String> = cands.names.iter().cloned().collect();
        names.insert(domain.clone());
        if dnsq::valid_host(target.host()) {
            names.insert(dnsq::norm_name(target.host()));
        }
        let names: Vec<String> = names.into_iter().collect();

        let mut out = dangling_records(&dns, &domain)?;
        let (mut fetches, mut broken) = (Vec::new(), Vec::new());
        for (name, host) in names
            .iter()
            .zip(dnsq::par_map(&names, |n| dnsq::resolve(&dns, n)))
        {
            let host = host?;
            if host.status == HostStatus::ServFail && *name != domain {
                broken.push(name.clone());
            }
            match check_name(&dns, name, &host, &domain)? {
                Check::Found(f) => out.push(f),
                Check::Fetch(p, cname) => fetches.push((name.clone(), p, cname)),
                Check::Clean => {}
            }
        }

        fetches.truncate(MAX_FETCHES);
        let bodies = dnsq::par_map(&fetches, |(name, _, _)| {
            ["http", "https"].iter().find_map(|scheme| {
                let r = ctx.send(Request::get(&format!("{scheme}://{name}/")).max_bytes(200_000));
                (r.status != 0).then(|| r.text())
            })
        });
        for ((name, p, cname), body) in fetches.iter().zip(bodies) {
            match body {
                Some(b) => out.extend(fingerprint(p, name, cname, &b)),
                // no HTTP answer this run: keep what was known rather than report it fixed
                None => out.extend(dnsq::carry(&prev, &format!("takeover:{name}"))),
            }
        }

        if !broken.is_empty() {
            out.extend(self.broken_zones(&dns, ctx, &domain, &broken, &prev)?);
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out.dedup_by(|a, b| a.key == b.key);
        Ok(out)
    }
}

impl Takeover {
    /// Names that SERVFAIL are usually under a broken delegation. A recursive resolver cannot show the
    /// delegation, so ask the parent zone's own servers (one TCP question each) and test the listed hosts.
    fn broken_zones(
        &self,
        dns: &dyn Lookup,
        ctx: &Context,
        domain: &str,
        broken: &[String],
        prev: &[Finding],
    ) -> Result<Vec<Finding>> {
        let timeout = Duration::from_secs(ctx.config.timeout_secs.min(10));
        let mut parents = Vec::new();
        for ns in dns.query(domain, dnsq::NS)?.values(dnsq::NS).iter().take(3) {
            parents.extend(dns.query(ns, dnsq::A)?.values(dnsq::A).into_iter().next());
        }
        let (mut out, mut zones) = (Vec::new(), BTreeSet::new());
        for name in broken.iter().take(MAX_BROKEN_ZONES) {
            let reply = parents
                .iter()
                .find_map(|ip| dnsq::tcp_query(ip, name, dnsq::NS, timeout).ok());
            let Some(reply) = reply else {
                for kind in ["ns-dangling", "ns-lame"] {
                    out.extend(dnsq::carry(prev, &format!("{kind}:{name}:")));
                }
                continue;
            };
            let Some((zone, servers)) = referral(&reply, name, domain) else {
                continue;
            };
            if !zones.insert(zone.clone()) {
                continue;
            }
            for ns in servers.iter().take(6) {
                let host = dnsq::resolve(dns, ns)?;
                if host.status == HostStatus::NxDomain {
                    out.push(dangling(dns, "ns", &zone, ns)?);
                    continue;
                }
                let Some(ip) = host.ips.iter().find(|i| i.contains('.')) else {
                    continue;
                };
                match dnsq::tcp_query(ip, &zone, dnsq::SOA, timeout) {
                    Ok(w) if is_lame(&w) => out.push(lame_finding(&zone, ns)),
                    Ok(_) => {}
                    Err(e) if dnsq::is_definitive(&e) => {}
                    Err(_) => out.extend(dnsq::carry(prev, &format!("ns-lame:{zone}:{ns}"))),
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::dnsq::testing::Fake;
    use super::dnsq::{A, CNAME, MX, NS};
    use super::*;

    fn check(dns: &Fake, name: &str) -> Check {
        let h = dnsq::resolve(dns, name).unwrap();
        check_name(dns, name, &h, "a.test").unwrap()
    }
    fn found(c: Check) -> Finding {
        match c {
            Check::Found(f) => f,
            other => panic!("expected a finding, got {other:?}"),
        }
    }
    #[test]
    fn dangling_cname_severity_depends_on_who_can_claim_the_target() {
        let dns = Fake::new(&[
            ("shop.a.test", CNAME, "old-shop.azurewebsites.net"),
            ("promo.a.test", CNAME, "landing.agency.test"),
            ("blog.a.test", CNAME, "x.expired-vendor.test"),
            ("alias.a.test", CNAME, "removed.a.test"),
            ("ok.a.test", CNAME, "live.agency.test"),
            ("live.agency.test", A, "192.0.2.1"),
            ("plain.a.test", A, "192.0.2.2"),
        ])
        .nx(&[
            "old-shop.azurewebsites.net",
            "landing.agency.test",
            "x.expired-vendor.test",
            "expired-vendor.test",
            "removed.a.test",
        ]);
        let f = found(check(&dns, "shop.a.test"));
        assert_eq!(
            (f.key.as_str(), f.severity),
            ("cname-nxdomain:shop.a.test", Severity::High)
        );
        assert_eq!(f.evidence["provider"], "Microsoft Azure");
        assert_eq!(
            found(check(&dns, "promo.a.test")).severity,
            Severity::Medium
        );
        let f = found(check(&dns, "blog.a.test"));
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.evidence["unregistered_domain"], true);
        assert_eq!(found(check(&dns, "alias.a.test")).severity, Severity::Low);
        assert!(matches!(check(&dns, "ok.a.test"), Check::Clean));
        assert!(matches!(check(&dns, "plain.a.test"), Check::Clean));
    }

    #[test]
    fn provider_fingerprint_needs_both_cname_and_body() {
        let dns = Fake::new(&[
            ("docs.a.test", CNAME, "acme.github.io"),
            ("acme.github.io", A, "192.0.2.3"),
            ("files.a.test", CNAME, "files.a.test.s3.amazonaws.com"),
            ("files.a.test.s3.amazonaws.com", A, "192.0.2.4"),
        ]);
        let Check::Fetch(p, cname) = check(&dns, "docs.a.test") else {
            panic!("expected a fetch")
        };
        assert_eq!(p.name, "GitHub Pages");
        let hit = fingerprint(
            p,
            "docs.a.test",
            &cname,
            "<p>There isn't a GitHub Pages site here.</p>",
        )
        .unwrap();
        assert_eq!(
            (hit.key.as_str(), hit.severity),
            ("takeover:docs.a.test", Severity::Medium)
        );
        assert!(fingerprint(p, "docs.a.test", &cname, "<h1>Docs</h1>").is_none());
        let Check::Fetch(s3, cname) = check(&dns, "files.a.test") else {
            panic!("expected a fetch")
        };
        let hit = fingerprint(
            s3,
            "files.a.test",
            &cname,
            "<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>",
        )
        .unwrap();
        assert_eq!(hit.severity, Severity::High);
        assert!(provider("github.io.evil.test").is_none() && provider("notgithub.io").is_none());
    }

    #[test]
    fn dangling_ns_and_mx() {
        let dns = Fake::new(&[
            ("a.test", NS, "ns1.live.test"),
            ("a.test", NS, "ns2.dropped.test"),
            ("a.test", MX, "10 mx.gone.test"),
            ("a.test", MX, "0 ."),
            ("ns1.live.test", A, "192.0.2.53"),
        ])
        .nx(&["ns2.dropped.test", "dropped.test", "mx.gone.test"]);
        let f = dangling_records(&dns, "a.test").unwrap();
        let k: Vec<(&str, Severity)> = f.iter().map(|f| (f.key.as_str(), f.severity)).collect();
        assert_eq!(
            k,
            [
                ("ns-dangling:a.test:ns2.dropped.test", Severity::Critical),
                ("mx-dangling:a.test:mx.gone.test", Severity::High),
            ]
        );
        assert!(dangling_records(
            &Fake {
                down: true,
                ..Default::default()
            },
            "a.test"
        )
        .is_err());
    }

    #[test]
    fn referral_and_lame_delegation() {
        let w = WireReply {
            authority: vec![
                ("dev.a.test".into(), NS, "ns-1.awsdns-01.org".into()),
                ("dev.a.test".into(), NS, "ns-2.awsdns-02.net".into()),
                ("a.test".into(), NS, "ns1.live.test".into()),
            ],
            ..Default::default()
        };
        let (zone, ns) = referral(&w, "api.dev.a.test", "a.test").unwrap();
        assert_eq!(zone, "dev.a.test");
        assert_eq!(ns, ["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"]);
        assert!(referral(&w, "www.a.test", "a.test").is_none());
        assert!(is_lame(&WireReply {
            rcode: 5,
            ..Default::default()
        }));
        assert!(is_lame(&WireReply::default()));
        let ok = WireReply {
            aa: true,
            answers: vec![("dev.a.test".into(), 6, String::new())],
            ..Default::default()
        };
        assert!(!is_lame(&ok));
        assert_eq!(
            lame_finding("dev.a.test", "ns-1.awsdns-01.org").severity,
            Severity::High
        );
        assert_eq!(
            lame_finding("dev.a.test", "ns1.corp.test").severity,
            Severity::Medium
        );
    }
}
