//! Shodan: open ports, software (CPEs) and known CVEs for the target's own IPs.
//! Keyless by default (InternetDB); uses the host API when SHODAN_API_KEY is set.
//! Shared CDN/cloud edges are skipped: their data describes someone else's infrastructure.
//! Docs: docs/scanners/external.md
use super::extcmd::clean;
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use crate::http::{Request, Response};
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

pub struct Shodan;

const NAME: &str = "shodan";

/// CNAME targets that mean "this address belongs to a shared front end, not to the owner".
const EDGE_SUFFIXES: &[(&str, &str)] = &[
    ("cloudfront.net", "cloudfront"),
    ("elb.amazonaws.com", "aws-elb"),
    ("awsglobalaccelerator.com", "aws-global-accelerator"),
    ("fastly.net", "fastly"),
    ("fastlylb.net", "fastly"),
    ("edgekey.net", "akamai"),
    ("edgesuite.net", "akamai"),
    ("akamaiedge.net", "akamai"),
    ("akamaized.net", "akamai"),
    ("azureedge.net", "azure-cdn"),
    ("azurefd.net", "azure-front-door"),
    ("azurewebsites.net", "azure-app-service"),
    ("trafficmanager.net", "azure-traffic-manager"),
    ("cdn.cloudflare.net", "cloudflare"),
    ("pages.dev", "cloudflare-pages"),
    ("workers.dev", "cloudflare-workers"),
    ("vercel-dns.com", "vercel"),
    ("vercel.app", "vercel"),
    ("netlify.app", "netlify"),
    ("netlifyglobalcdn.com", "netlify"),
    ("github.io", "github-pages"),
    ("herokudns.com", "heroku"),
    ("herokuapp.com", "heroku"),
    ("onrender.com", "render"),
    ("fly.dev", "fly"),
    ("googlehosted.com", "google"),
    ("run.app", "google-cloud-run"),
    ("web.app", "firebase"),
    ("firebaseapp.com", "firebase"),
    ("b-cdn.net", "bunny"),
    ("cdn77.org", "cdn77"),
    ("shopify.com", "shopify"),
    ("wpengine.com", "wpengine"),
    ("squarespace.com", "squarespace"),
    ("webflow.io", "webflow"),
];
/// Response headers only a shared edge adds.
const EDGE_HEADERS: &[(&str, &str)] = &[
    ("cf-ray", "cloudflare"),
    ("x-amz-cf-id", "cloudfront"),
    ("x-vercel-id", "vercel"),
    ("x-nf-request-id", "netlify"),
    ("x-github-request-id", "github-pages"),
    ("x-azure-ref", "azure-front-door"),
    ("x-akamai-transformed", "akamai"),
    ("x-fastly-request-id", "fastly"),
    ("fly-request-id", "fly"),
    ("x-render-origin-server", "render"),
    ("x-bunny-cdn", "bunny"),
];
const EDGE_SERVERS: &[(&str, &str)] = &[
    ("cloudflare", "cloudflare"),
    ("cloudfront", "cloudfront"),
    ("akamaighost", "akamai"),
    ("netlify", "netlify"),
    ("vercel", "vercel"),
    ("github.com", "github-pages"),
];
/// Services that should not face the internet.
const RISKY_PORTS: &[(u16, Severity, &str)] = &[
    (21, Severity::Medium, "ftp"),
    (23, Severity::High, "telnet"),
    (111, Severity::Medium, "rpcbind"),
    (445, Severity::High, "smb"),
    (1433, Severity::Medium, "mssql"),
    (2049, Severity::Medium, "nfs"),
    (2375, Severity::High, "docker api"),
    (3306, Severity::Medium, "mysql"),
    (3389, Severity::High, "rdp"),
    (5432, Severity::Medium, "postgres"),
    (5900, Severity::High, "vnc"),
    (5984, Severity::Medium, "couchdb"),
    (6379, Severity::High, "redis"),
    (9200, Severity::High, "elasticsearch"),
    (11211, Severity::High, "memcached"),
    (27017, Severity::High, "mongodb"),
];

/// What Shodan knows about one address, reduced to the facts that are diffed.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Host {
    /// port -> product/version label ("" when unknown or keyless)
    pub ports: BTreeMap<u16, String>,
    pub cpes: BTreeSet<String>,
    /// CVE -> CVSS score when the host API supplied one
    pub vulns: BTreeMap<String, Option<f64>>,
    pub tags: BTreeSet<String>,
}

impl Scanner for Shodan {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "Shodan (keyless InternetDB, or host API with SHODAN_API_KEY): ports, CPEs, CVEs of non-CDN IPs"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let host = target.host();
        let ips: BTreeSet<IpAddr> = match (host, 0).to_socket_addrs() {
            Ok(a) => a.map(|s| s.ip()).collect(),
            Err(_) => bail!("cannot resolve {host}"),
        };
        if ips.iter().all(|ip| !is_public(ip)) {
            return Ok(vec![]); // loopback/private: nothing Shodan could know
        }
        let skip = ctx.opt_bool(NAME, target, "skip_shared", true);
        if skip {
            let cnames = cname_chain(host);
            let edge = edge_from_cnames(&cnames)
                .or_else(|| edge_from_response(&ctx.fetch(&target.url)))
                .or((ips.len() > 4).then_some("address-pool"));
            if let Some(provider) = edge {
                return Ok(vec![shared(provider)]);
            }
        }
        let key = std::env::var("SHODAN_API_KEY").unwrap_or_default();
        let mut hosts = Vec::new();
        for ip in ips.iter().filter(|ip| is_public(ip)) {
            let known = match lookup_api(ctx, ip, key.trim()) {
                Some(h) => h,
                None => lookup_internetdb(ctx, ip)?,
            };
            if let Some(h) = known {
                if skip && h.tags.contains("cdn") {
                    return Ok(vec![shared("cdn")]);
                }
                hosts.push((ip.to_string(), h));
            }
        }
        Ok(analyze(&hosts))
    }
}

fn shared(provider: &str) -> Finding {
    Finding::new(
        "shared-edge",
        Severity::Info,
        format!("served from a shared edge ({provider}); Shodan data not collected"),
    )
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_documentation()
                || v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            !(v.is_loopback()
                || v.is_unspecified()
                || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// `Ok(None)` = Shodan has nothing on this address. `Err` = the service is unavailable.
fn lookup_internetdb(ctx: &Context, ip: &IpAddr) -> Result<Option<Host>> {
    let r = ctx.fetch(&format!("https://internetdb.shodan.io/{ip}"));
    match r.status {
        200 => match serde_json::from_slice::<Value>(&r.body) {
            Ok(v) => Ok(Some(parse_internetdb(&v))),
            Err(_) => bail!("InternetDB returned an unreadable answer"),
        },
        404 => Ok(None),
        s => bail!("InternetDB unavailable (status {s})"),
    }
}

/// `None` = no key, or the API refused it (fall back to InternetDB). The key never reaches a
/// finding or an error message: nothing from the request or its error text is reported.
fn lookup_api(ctx: &Context, ip: &IpAddr, key: &str) -> Option<Option<Host>> {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let r = ctx.send(Request::get(&format!(
        "https://api.shodan.io/shodan/host/{ip}?key={key}"
    )));
    match r.status {
        200 => serde_json::from_slice::<Value>(&r.body)
            .ok()
            .map(|v| Some(parse_api(&v))),
        404 => Some(None),
        _ => None,
    }
}

fn strings(v: Option<&Value>) -> impl Iterator<Item = String> + '_ {
    v.and_then(|x| x.as_array())
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str())
        .map(|s| clean(s, 80))
}

fn ports(v: Option<&Value>) -> impl Iterator<Item = u16> + '_ {
    v.and_then(|x| x.as_array())
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_u64())
        .filter_map(|p| u16::try_from(p).ok())
}

pub fn parse_internetdb(v: &Value) -> Host {
    Host {
        ports: ports(v.get("ports")).map(|p| (p, String::new())).collect(),
        cpes: strings(v.get("cpes")).collect(),
        vulns: strings(v.get("vulns")).map(|c| (c, None)).collect(),
        tags: strings(v.get("tags")).collect(),
    }
}

pub fn parse_api(v: &Value) -> Host {
    let mut h = Host {
        ports: ports(v.get("ports")).map(|p| (p, String::new())).collect(),
        vulns: strings(v.get("vulns")).map(|c| (c, None)).collect(),
        tags: strings(v.get("tags")).collect(),
        ..Default::default()
    };
    for s in v
        .get("data")
        .and_then(|x| x.as_array())
        .into_iter()
        .flatten()
    {
        h.cpes.extend(strings(s.get("cpe")));
        let field = |k: &str| clean(s.get(k).and_then(|x| x.as_str()).unwrap_or(""), 40);
        if let Some(p) = s
            .get("port")
            .and_then(|x| x.as_u64())
            .and_then(|p| u16::try_from(p).ok())
        {
            let label = format!("{} {}", field("product"), field("version"))
                .trim()
                .to_string();
            let slot = h.ports.entry(p).or_default();
            if slot.is_empty() {
                *slot = label;
            }
        }
        for (cve, d) in s
            .get("vulns")
            .and_then(|x| x.as_object())
            .into_iter()
            .flatten()
        {
            let score = d.get("cvss").and_then(|x| x.as_f64());
            let slot = h.vulns.entry(clean(cve, 80)).or_default();
            *slot = best(*slot, score);
        }
    }
    h
}

fn best(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => a.or(b),
    }
}

fn cve_order(cve: &str) -> (i64, i64) {
    let mut p = cve
        .split('-')
        .skip(1)
        .map(|x| x.parse::<i64>().unwrap_or(0));
    (p.next().unwrap_or(0), p.next().unwrap_or(0))
}

/// `hosts`: (ip, facts) for every dedicated address of the target that Shodan knows.
pub fn analyze(hosts: &[(String, Host)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut port_ips: BTreeMap<u16, (BTreeSet<&str>, &str)> = BTreeMap::new();
    let mut cpes = BTreeSet::new();
    let mut vulns: BTreeMap<&str, Option<f64>> = BTreeMap::new();
    for (ip, h) in hosts {
        for (p, label) in &h.ports {
            let e = port_ips.entry(*p).or_default();
            e.0.insert(ip);
            if e.1.is_empty() {
                e.1 = label;
            }
        }
        cpes.extend(h.cpes.iter().cloned());
        for (c, s) in &h.vulns {
            let slot = vulns.entry(c).or_default();
            *slot = best(*slot, *s);
        }
    }
    for (port, (ips, label)) in port_ips {
        let risky = RISKY_PORTS.iter().find(|r| r.0 == port);
        let (sev, what) = risky
            .map(|r| (r.1, format!(" ({})", r.2)))
            .unwrap_or((Severity::Info, String::new()));
        let mut f = Finding::new(
            format!("port:{port}"),
            sev,
            format!("port {port}{what} open according to Shodan"),
        )
        .with("ips", ips.into_iter().collect::<Vec<_>>());
        if !label.is_empty() {
            f = f.with("service", label);
        }
        out.push(f);
    }
    if !cpes.is_empty() {
        let n = cpes.len();
        let list: Vec<String> = cpes.into_iter().take(8).collect();
        out.push(
            Finding::new(
                "cpes",
                Severity::Info,
                format!("{n} software identifiers (CPE) seen by Shodan"),
            )
            .with("cpes", list),
        );
    }
    if !vulns.is_empty() {
        // Shodan infers these from version banners; they are hints to check, not confirmed.
        let n = vulns.len();
        let top = vulns.values().flatten().cloned().fold(0.0, f64::max);
        let mut list: Vec<(&str, Option<f64>)> = vulns.into_iter().collect();
        list.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(cve_order(b.0).cmp(&cve_order(a.0)))
        });
        let shown: Vec<String> = list.iter().take(10).map(|(c, _)| c.to_string()).collect();
        let sev = if top >= 7.0 {
            Severity::High
        } else {
            Severity::Medium
        };
        let mut f = Finding::new(
            "vulns",
            sev,
            format!("{n} CVEs inferred from service versions by Shodan (unverified)"),
        )
        .with("cves", shown)
        .with("total", n);
        if top > 0.0 {
            f = f.with("max_cvss", top);
        }
        out.push(f);
    }
    out
}

pub fn edge_from_cnames(cnames: &[String]) -> Option<&'static str> {
    cnames.iter().find_map(|c| {
        let c = c.trim_end_matches('.').to_ascii_lowercase();
        EDGE_SUFFIXES
            .iter()
            .find(|(s, _)| c == *s || c.ends_with(&format!(".{s}")))
            .map(|(_, p)| *p)
    })
}

pub fn edge_from_response(r: &Response) -> Option<&'static str> {
    if let Some((_, p)) = EDGE_HEADERS.iter().find(|(h, _)| r.header(h).is_some()) {
        return Some(p);
    }
    let server = r.header("server").unwrap_or("").to_ascii_lowercase();
    EDGE_SERVERS
        .iter()
        .find(|(s, _)| server.starts_with(s))
        .map(|(_, p)| *p)
}

// The standard library cannot return CNAMEs, so one plain DNS query goes to the system resolver.
// Best effort: any failure means "no CNAME known" and the other edge checks still apply.

fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0x71, 0x51, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]; // id, RD, one question
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len().min(63) as u8);
        q.extend(&label.as_bytes()[..label.len().min(63)]);
    }
    q.extend([0, 0, 1, 0, 1]); // root, type A, class IN
    q
}

fn dns_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let (mut name, mut end, mut jumps) = (String::new(), None, 0);
    loop {
        let len = *msg.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
        } else if len == 0 {
            return Some((name, end.unwrap_or(pos + 1)));
        } else {
            let label = msg.get(pos + 1..pos + 1 + len)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
            pos += 1 + len;
        }
    }
}

/// CNAME targets in the answer section of a DNS response.
pub fn dns_cnames(msg: &[u8]) -> Vec<String> {
    let parse = || -> Option<Vec<String>> {
        let count = |i: usize| Some(u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]) as usize);
        let (questions, answers) = (count(4)?, count(6)?);
        let mut pos = 12;
        for _ in 0..questions {
            pos = dns_name(msg, pos)?.1 + 4;
        }
        let mut out = Vec::new();
        for _ in 0..answers {
            pos = dns_name(msg, pos)?.1;
            let rtype = count(pos)?;
            let rdlen = count(pos + 8)?;
            if rtype == 5 {
                out.push(dns_name(msg, pos + 10)?.0);
            }
            pos += 10 + rdlen;
        }
        Some(out)
    };
    parse().unwrap_or_default()
}

fn cname_chain(host: &str) -> Vec<String> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let server = conf.lines().find_map(|l| {
        l.trim()
            .strip_prefix("nameserver")?
            .trim()
            .parse::<IpAddr>()
            .ok()
    });
    let Some(server) = server else { return vec![] };
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let ask = || -> std::io::Result<Vec<u8>> {
        let sock = UdpSocket::bind(bind)?;
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock.send_to(&dns_query(host), (server, 53))?;
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf)?;
        Ok(buf[..n].to_vec())
    };
    ask().map(|m| dns_cnames(&m)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERNETDB: &str = include_str!("fixtures/internetdb.json");
    const HOST_API: &str = include_str!("fixtures/shodan_host.json");

    fn idb(line: usize) -> Host {
        parse_internetdb(&serde_json::from_str(INTERNETDB.lines().nth(line).unwrap()).unwrap())
    }

    #[test]
    fn internetdb_fixture_becomes_port_cpe_and_vuln_findings() {
        let f = analyze(&[("45.33.32.156".to_string(), idb(0))]);
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "port:22",
                "port:80",
                "port:123",
                "port:9929",
                "cpes",
                "vulns"
            ]
        );
        assert!(f[..4].iter().all(|x| x.severity == Severity::Info));
        let v = &f[5];
        assert_eq!(v.severity, Severity::Medium);
        assert_eq!(v.evidence["total"], 15);
        assert_eq!(v.evidence["cves"].as_array().unwrap().len(), 10);
        assert_eq!(v.evidence["cves"][0], "CVE-2026-48005"); // newest first, independent of input order
        assert!(serde_json::to_string(&f).unwrap().len() < 1500);
    }

    #[test]
    fn host_api_fixture_adds_services_and_cvss() {
        let h = parse_api(&serde_json::from_str(HOST_API).unwrap());
        assert_eq!(h.ports[&22], "OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13");
        assert_eq!(h.ports[&9929], "");
        let f = analyze(&[("45.33.32.156".to_string(), h)]);
        let v = f.iter().find(|x| x.key == "vulns").unwrap();
        assert_eq!(v.severity, Severity::High);
        assert!(v.evidence["max_cvss"].as_f64().unwrap() >= 7.0);
        let all = serde_json::to_string(&f).unwrap();
        for volatile in ["last_update", "timestamp", "2026-12-0", "epss"] {
            assert!(!all.contains(volatile), "{volatile} leaked into findings");
        }
    }

    #[test]
    fn risky_ports_are_raised_and_ips_merged() {
        let a = Host {
            ports: BTreeMap::from([(6379, String::new()), (443, String::new())]),
            ..Default::default()
        };
        let b = Host {
            ports: BTreeMap::from([(443, String::new())]),
            ..Default::default()
        };
        let f = analyze(&[("203.0.113.9".into(), b), ("203.0.113.5".into(), a)]);
        assert_eq!(
            f[0].evidence["ips"],
            serde_json::json!(["203.0.113.5", "203.0.113.9"])
        );
        assert_eq!(
            (f[1].key.as_str(), f[1].severity),
            ("port:6379", Severity::High)
        );
    }

    #[test]
    fn shared_edges_are_recognized() {
        assert!(idb(1).tags.contains("cdn"));
        assert!(!idb(0).tags.contains("cdn")); // "cloud" alone is a dedicated VM
        assert_eq!(
            edge_from_cnames(&["d111abcdef8.CloudFront.net.".into()]),
            Some("cloudfront")
        );
        assert_eq!(
            edge_from_cnames(&["my-lb-1.us-east-1.elb.amazonaws.com".into()]),
            Some("aws-elb")
        );
        assert_eq!(
            edge_from_cnames(&["origin.example.com".into(), "notcloudfront.net".into()]),
            None
        );
        let r = |h: &[(&str, &str)]| Response {
            status: 200,
            headers: h
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            edge_from_response(&r(&[("cf-ray", "8f1-YVR")])),
            Some("cloudflare")
        );
        assert_eq!(
            edge_from_response(&r(&[("server", "AkamaiGHost")])),
            Some("akamai")
        );
        assert_eq!(edge_from_response(&r(&[("server", "nginx/1.24.0")])), None);
    }

    #[test]
    fn private_addresses_are_not_looked_up() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
        ] {
            assert!(!is_public(&ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public(&"45.33.32.156".parse().unwrap()));
    }

    #[test]
    fn dns_response_cname_chain_is_parsed() {
        // www.t.test CNAME edge.cloudfront.net ; edge.cloudfront.net A 192.0.2.1 (with compression)
        let mut m = dns_query("www.t.test");
        m[2] = 0x81;
        m[7] = 2;
        m.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 21]);
        let rdata_at = m.len();
        m.extend(b"\x04edge\x0acloudfront\x03net\x00");
        m.extend([
            0xc0,
            rdata_at as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            4,
            192,
            0,
            2,
            1,
        ]);
        assert_eq!(dns_cnames(&m), ["edge.cloudfront.net"]);
        assert_eq!(edge_from_cnames(&dns_cnames(&m)), Some("cloudfront"));
        assert!(dns_cnames(&m[..20]).is_empty());
        assert!(dns_cnames(&[0xc0; 40]).is_empty());
    }
}
