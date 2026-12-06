//! Shared DNS plumbing for the dns, email, subdomains and takeover scanners (not a scanner itself):
//! a DNS-over-HTTPS JSON resolver on the existing HTTP client, a minimal DNS-over-TCP client for the
//! two things a recursive resolver cannot answer (AXFR, referrals from an authoritative server),
//! registrable-domain guessing and evidence sanitising.
use super::Context;
use crate::finding::Finding;
use crate::http::Request;
use anyhow::{bail, Result};
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const MX: u16 = 15;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const DS: u16 = 43;
pub const DNSKEY: u16 = 48;
pub const AXFR: u16 = 252;
pub const CAA: u16 = 257;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    NxDomain,
    /// Every resolver answered SERVFAIL/REFUSED (broken delegation or failed DNSSEC validation).
    ServFail,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rec {
    pub name: String,
    pub rtype: u16,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: Status,
    pub recs: Vec<Rec>,
}

impl Answer {
    /// Sorted, de-duplicated values of one record type.
    pub fn values(&self, rtype: u16) -> Vec<String> {
        let set: BTreeSet<String> = self
            .recs
            .iter()
            .filter(|r| r.rtype == rtype)
            .map(|r| r.data.clone())
            .collect();
        set.into_iter().collect()
    }
}

/// A recursive lookup. `Err` means "could not find out" and must fail the scanner, never read as "no records".
pub trait Lookup: Sync {
    fn query(&self, name: &str, rtype: u16) -> Result<Answer>;
}

/// Lower-case, no trailing dot.
pub fn norm_name(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Hostname made only of characters that are safe to print and to put in a URL.
pub fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Text copied from the target is untrusted and read by an LLM: one line, printable ASCII, no
/// Markdown/HTML control characters, truncated.
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| match c {
            '`' | '<' | '>' | '[' | ']' | '|' => '?',
            c if c.is_ascii_graphic() || c == ' ' => c,
            _ => ' ',
        })
        .collect();
    out = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if out.chars().count() > max {
        out = out.chars().take(max).collect::<String>() + "…";
    }
    out
}

/// TXT presentation format to its value: `"a" "b"` -> `ab`; unquoted data is returned as is.
fn unquote(s: &str) -> String {
    let s = s.trim();
    if !s.starts_with('"') {
        return s.to_string();
    }
    let (mut out, mut inside, mut esc) = (String::new(), false, false);
    for c in s.chars() {
        if esc {
            out.push(c);
            esc = false;
        } else if c == '\\' && inside {
            esc = true;
        } else if c == '"' {
            inside = !inside;
        } else if inside {
            out.push(c);
        }
    }
    out
}

/// Resolvers format rdata differently; reduce it to one canonical, volatile-free form per type.
pub fn norm_data(rtype: u16, data: &str) -> String {
    let d = data.trim();
    match rtype {
        NS | CNAME => norm_name(d),
        MX => {
            let mut p = d.split_whitespace();
            let pref = p.next().unwrap_or("0");
            let host = norm_name(p.next().unwrap_or(""));
            format!("{pref} {}", if host.is_empty() { "." } else { &host })
        }
        // primary server and contact only: the serial and timers change without a real change
        SOA => d
            .split_whitespace()
            .take(2)
            .map(norm_name)
            .collect::<Vec<_>>()
            .join(" "),
        TXT => unquote(d),
        DS => d.to_ascii_lowercase(),
        CAA => d.split_whitespace().collect::<Vec<_>>().join(" "),
        _ => d.to_ascii_lowercase(),
    }
}

/// Parse a DNS-over-HTTPS JSON body (Google and Cloudflare dialects). `None` = not a DNS answer.
pub fn parse_doh(body: &str) -> Option<Answer> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let status = match v.get("Status")?.as_u64()? {
        0 => Status::Ok,
        3 => Status::NxDomain,
        _ => Status::ServFail,
    };
    let mut recs = Vec::new();
    for r in v
        .get("Answer")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(t), Some(data)) = (
            r.get("name").and_then(|x| x.as_str()),
            r.get("type").and_then(|x| x.as_u64()),
            r.get("data").and_then(|x| x.as_str()),
        ) else {
            continue;
        };
        recs.push(Rec {
            name: norm_name(name),
            rtype: t as u16,
            data: norm_data(t as u16, data),
        });
    }
    Some(Answer { status, recs })
}

/// DNS-over-HTTPS JSON through `ctx.send`: Google first, Cloudflare as fallback. Answers are cached
/// for the process so the four scanners share lookups.
pub struct Doh<'a> {
    pub ctx: &'a Context,
}

type Cache = Mutex<HashMap<(String, u16), Answer>>;
fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(Default::default)
}

impl Lookup for Doh<'_> {
    fn query(&self, name: &str, rtype: u16) -> Result<Answer> {
        let name = norm_name(name);
        if !valid_host(&name) {
            bail!("refusing to resolve malformed name");
        }
        let key = (name.clone(), rtype);
        if let Some(a) = cache().lock().unwrap().get(&key) {
            return Ok(a.clone());
        }
        // ECS 0.0.0.0/0 keeps Google's answer independent of where the query entered its network.
        let urls = [
            format!(
                "https://dns.google/resolve?name={name}&type={rtype}&edns_client_subnet=0.0.0.0/0"
            ),
            format!("https://cloudflare-dns.com/dns-query?name={name}&type={rtype}"),
        ];
        let mut servfail = None;
        for url in [&urls[0], &urls[1], &urls[0]] {
            let r = self.ctx.send(
                Request::get(url)
                    .header("Accept", "application/dns-json")
                    .max_bytes(1_000_000),
            );
            match (r.status == 200).then(|| parse_doh(&r.text())).flatten() {
                Some(a) if a.status != Status::ServFail => {
                    cache().lock().unwrap().insert(key, a.clone());
                    return Ok(a);
                }
                Some(a) => servfail = Some(a),
                None => {}
            }
        }
        match servfail {
            Some(a) => {
                cache().lock().unwrap().insert(key, a.clone());
                Ok(a)
            }
            None => bail!("DNS-over-HTTPS resolvers unreachable (dns.google, cloudflare-dns.com)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostStatus {
    Resolves,
    NoData,
    NxDomain,
    ServFail,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub status: HostStatus,
    /// CNAME targets in chain order; the first is the record the owner controls.
    pub cnames: Vec<String>,
    pub ips: Vec<String>,
}

fn chain(name: &str, a: &Answer) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), norm_name(name));
    while let Some(r) = a.recs.iter().find(|r| r.rtype == CNAME && r.name == cur) {
        if out.contains(&r.data) || out.len() >= 10 {
            break;
        }
        out.push(r.data.clone());
        cur = r.data.clone();
    }
    out
}

/// Address resolution with the CNAME chain. AAAA is only asked when there is no A record.
pub fn resolve(dns: &dyn Lookup, name: &str) -> Result<Host> {
    let a = dns.query(name, A)?;
    let cnames = chain(name, &a);
    let mut ips = a.values(A);
    let mut status = match a.status {
        Status::NxDomain => HostStatus::NxDomain,
        Status::ServFail => HostStatus::ServFail,
        Status::Ok if ips.is_empty() => HostStatus::NoData,
        Status::Ok => HostStatus::Resolves,
    };
    if status == HostStatus::NoData {
        ips = dns.query(name, AAAA)?.values(AAAA);
        if !ips.is_empty() {
            status = HostStatus::Resolves;
        }
    }
    Ok(Host {
        status,
        cnames,
        ips,
    })
}

/// Addresses bucketed to /24 (IPv4) and /48 (IPv6) so load-balancer rotation inside a block is not a change.
pub fn nets(ips: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = ips
        .iter()
        .filter_map(|s| match s.parse::<IpAddr>().ok()? {
            IpAddr::V4(v) => {
                let o = v.octets();
                Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
            }
            IpAddr::V6(v) => {
                let s = v.segments();
                Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
            }
        })
        .collect();
    set.into_iter().collect()
}

pub fn is_internal(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified()
        }
        Ok(IpAddr::V6(v)) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

// Second-level labels that act as public suffixes under country TLDs (co.uk, com.au, ...).
const SLD: &[&str] = &["ac", "co", "com", "edu", "gov", "net", "org"];
// Platform suffixes whose parent the target's owner does not control: the host is its own unit.
const PLATFORM: &[&str] = &[
    "amazonaws.com",
    "appspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "herokuapp.com",
    "netlify.app",
    "onrender.com",
    "pages.dev",
    "vercel.app",
    "web.app",
    "workers.dev",
];

/// Best-effort registrable domain without the Public Suffix List (override with the `domain` option).
/// `None` for IP addresses and single-label hosts.
pub fn registrable(host: &str) -> Option<String> {
    let h = norm_name(host);
    if valid_host(&h) && PLATFORM.iter().any(|p| h.ends_with(&format!(".{p}"))) {
        return Some(h);
    }
    registered_domain(&h)
}

/// The domain as bought from a registrar, ignoring platform suffixes (`x.github.io` -> `github.io`).
pub fn registered_domain(host: &str) -> Option<String> {
    let h = norm_name(host);
    if h.parse::<IpAddr>().is_ok() || !valid_host(&h) {
        return None;
    }
    let l: Vec<&str> = h.split('.').collect();
    let n = l.len();
    let take = if n >= 3 && l[n - 1].len() == 2 && SLD.contains(&l[n - 2]) {
        3
    } else {
        2
    };
    Some(l[n - take.min(n)..].join("."))
}

/// The domain the DNS scanners treat as the owner's zone: `[scanner.dns] domain`, else a guess from the host.
pub fn target_domain(ctx: &Context, target: &crate::config::Target) -> Option<String> {
    let o = norm_name(&ctx.opt_str("dns", target, "domain", ""));
    if valid_host(&o) {
        return Some(o);
    }
    registrable(target.host())
}

/// True when the registrable domain of `host` does not exist in DNS, i.e. it can probably be registered.
pub fn unregistered(dns: &dyn Lookup, host: &str) -> Result<bool> {
    match registered_domain(host) {
        Some(d) => Ok(dns.query(&d, NS)?.status == Status::NxDomain),
        None => Ok(false),
    }
}

/// Findings this scanner stored for this target on the previous run. Used to carry a finding whose
/// check could not be completed this run (a timeout must not look like a fix).
pub fn previous(ctx: &Context, scanner: &str, target: &str) -> Vec<Finding> {
    crate::store::read(&ctx.config.state_dir.join("latest.jsonl"))
        .map(|s| {
            s.into_values()
                .filter(|f| f.scanner == scanner && f.target == target)
                .collect()
        })
        .unwrap_or_default()
}

/// Previous findings whose key starts with `prefix`, stripped back to what a scanner returns.
pub fn carry(prev: &[Finding], prefix: &str) -> Vec<Finding> {
    prev.iter()
        .filter(|f| f.key.starts_with(prefix))
        .map(|f| {
            let mut n = Finding::new(f.key.clone(), f.severity, f.title.clone());
            n.evidence = f.evidence.clone();
            n
        })
        .collect()
}

/// Order-preserving parallel map with a small fixed worker count.
pub fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let (next, out) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..items.len().min(8) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(item) = items.get(i) else { break };
                let r = f(item);
                out.lock().unwrap().push((i, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

// ---- DNS over TCP, for AXFR probes and non-recursive questions to an authoritative server ----

#[derive(Debug, Clone, PartialEq, Default)]
pub struct WireReply {
    pub rcode: u8,
    pub aa: bool,
    /// (owner, type, target name for NS records, else empty)
    pub answers: Vec<(String, u16, String)>,
    pub authority: Vec<(String, u16, String)>,
}

pub fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    // id 0x7171, no flags (RD off: we ask the server about its own data), one question
    let mut m = vec![0x71, 0x71, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in norm_name(name).split('.') {
        m.push(label.len().min(63) as u8);
        m.extend(label.bytes().take(63));
    }
    m.push(0);
    m.extend(qtype.to_be_bytes());
    m.extend([0, 1]);
    m
}

fn read_name(m: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let (mut labels, mut end, mut hops) = (Vec::new(), None, 0);
    loop {
        let len = *m.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3f) << 8) | *m.get(pos + 1)? as usize;
            hops += 1;
            if hops > 20 {
                return None;
            }
        } else if len == 0 {
            return Some((labels.join("."), end.unwrap_or(pos + 1)));
        } else {
            let l = m.get(pos + 1..pos + 1 + len)?;
            labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
            pos += 1 + len;
        }
    }
}

pub fn parse_reply(m: &[u8]) -> Option<WireReply> {
    let u16at = |i: usize| Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]));
    let flags = u16at(2)?;
    let (qd, an, ns) = (u16at(4)?, u16at(6)?, u16at(8)?);
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(m, pos)?.1 + 4;
    }
    let mut out = WireReply {
        rcode: (flags & 0xf) as u8,
        aa: flags & 0x0400 != 0,
        ..Default::default()
    };
    for i in 0..an + ns {
        let (owner, p) = read_name(m, pos)?;
        let rtype = u16at(p)?;
        let rdlen = u16at(p + 8)? as usize;
        let target = if rtype == NS {
            read_name(m, p + 10)?.0
        } else {
            String::new()
        };
        pos = p + 10 + rdlen;
        if pos > m.len() {
            return None;
        }
        let rec = (owner, rtype, target);
        if i < an {
            out.answers.push(rec);
        } else {
            out.authority.push(rec);
        }
    }
    Some(out)
}

/// One question to `ip`:53 over TCP; only the first response message is read (an AXFR is never downloaded).
pub fn tcp_query(
    ip: &str,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> std::io::Result<WireReply> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let addr = SocketAddr::new(ip.parse().map_err(|_| bad("bad ip"))?, 53);
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    let q = build_query(name, qtype);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend(q);
    s.write_all(&framed)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut msg)?;
    parse_reply(&msg).ok_or_else(|| bad("malformed DNS reply"))
}

/// A refused or closed connection is an answer ("no"); anything else (timeout, no route) is unknown.
pub fn is_definitive(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionRefused | ConnectionReset | UnexpectedEof | InvalidData | BrokenPipe
    )
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// In-memory resolver: `(name, type) -> values`; `nx` names are NXDOMAIN, `servfail` names SERVFAIL.
    #[derive(Default)]
    pub struct Fake {
        pub recs: Vec<(String, u16, String)>,
        pub nx: Vec<String>,
        pub servfail: Vec<String>,
        pub down: bool,
    }

    impl Fake {
        pub fn new(recs: &[(&str, u16, &str)]) -> Fake {
            Fake {
                recs: recs
                    .iter()
                    .map(|(n, t, d)| (n.to_string(), *t, d.to_string()))
                    .collect(),
                ..Default::default()
            }
        }
        pub fn nx(mut self, names: &[&str]) -> Fake {
            self.nx = names.iter().map(|s| s.to_string()).collect();
            self
        }
        pub fn servfail(mut self, names: &[&str]) -> Fake {
            self.servfail = names.iter().map(|s| s.to_string()).collect();
            self
        }
    }

    impl Lookup for Fake {
        fn query(&self, name: &str, rtype: u16) -> Result<Answer> {
            if self.down {
                bail!("resolver down");
            }
            // follow CNAMEs like a recursive resolver, keeping the chain in the answer
            let (mut recs, mut cur) = (Vec::new(), norm_name(name));
            for _ in 0..10 {
                let Some(c) = self.recs.iter().find(|r| r.0 == cur && r.1 == CNAME) else {
                    break;
                };
                if rtype == CNAME {
                    break;
                }
                recs.push(Rec {
                    name: cur.clone(),
                    rtype: CNAME,
                    data: c.2.clone(),
                });
                cur = c.2.clone();
            }
            for r in self.recs.iter().filter(|r| r.0 == cur && r.1 == rtype) {
                recs.push(Rec {
                    name: cur.clone(),
                    rtype,
                    data: norm_data(rtype, &r.2),
                });
            }
            let status = if self.servfail.contains(&cur) {
                Status::ServFail
            } else if self.nx.contains(&cur) {
                Status::NxDomain
            } else {
                Status::Ok
            };
            Ok(Answer { status, recs })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Fake;
    use super::*;

    #[test]
    fn doh_dialects_normalise_to_the_same_answer() {
        let google = r#"{"Status":0,"Answer":[
            {"name":"Example.com.","type":16,"TTL":300,"data":"v=spf1 -all"},
            {"name":"example.com.","type":15,"TTL":5,"data":"10 MX.Example.com."},
            {"name":"example.com.","type":43,"TTL":5,"data":"2371 13 2 ABCD"},
            {"name":"example.com.","type":6,"TTL":5,"data":"ns1.example.com. host.example.com. 2024010101 7200 900 1209600 86400"}]}"#;
        let cloudflare = r#"{"Status":0,"Answer":[
            {"name":"example.com","type":16,"TTL":9,"data":"\"v=spf1\" \" -all\""},
            {"name":"example.com","type":15,"TTL":9,"data":"10 mx.example.com."},
            {"name":"example.com","type":43,"TTL":9,"data":"2371 13 2 abcd"},
            {"name":"example.com","type":6,"TTL":9,"data":"ns1.example.com. host.example.com. 2024010102 7200 900 1209600 86400"}]}"#;
        let (g, c) = (parse_doh(google).unwrap(), parse_doh(cloudflare).unwrap());
        assert_eq!(g, c);
        assert_eq!(g.values(TXT), ["v=spf1 -all"]);
        assert_eq!(g.values(SOA), ["ns1.example.com host.example.com"]);
        assert_eq!(
            parse_doh(r#"{"Status":3}"#).unwrap().status,
            Status::NxDomain
        );
        assert_eq!(
            parse_doh(r#"{"Status":2}"#).unwrap().status,
            Status::ServFail
        );
        assert!(parse_doh("<html>rate limited</html>").is_none());
    }

    #[test]
    fn resolve_keeps_cname_chain_and_dangling_status() {
        let f = Fake::new(&[
            ("www.a.test", CNAME, "a.cdn.test"),
            ("a.cdn.test", A, "192.0.2.7"),
            ("old.a.test", CNAME, "gone.cdn.test"),
            ("v6.a.test", AAAA, "2001:db8:1:2::1"),
        ])
        .nx(&["gone.cdn.test", "nope.a.test"]);
        let h = resolve(&f, "www.a.test").unwrap();
        assert_eq!((h.status, h.cnames.len()), (HostStatus::Resolves, 1));
        let h = resolve(&f, "old.a.test").unwrap();
        assert_eq!(h.status, HostStatus::NxDomain);
        assert_eq!(h.cnames, ["gone.cdn.test"]);
        assert_eq!(
            resolve(&f, "v6.a.test").unwrap().status,
            HostStatus::Resolves
        );
        assert!(resolve(
            &Fake {
                down: true,
                ..Default::default()
            },
            "a.test"
        )
        .is_err());
    }

    #[test]
    fn nets_bucket_and_sort() {
        let ips = ["192.0.2.9", "192.0.2.1", "10.1.2.3", "2001:db8:1:2::1"].map(String::from);
        assert_eq!(
            nets(&ips),
            ["10.1.2.0/24", "192.0.2.0/24", "2001:db8:1::/48"]
        );
        assert!(is_internal("10.1.2.3") && is_internal("fd00::1") && !is_internal("192.0.2.1"));
    }

    #[test]
    fn registrable_domain_guess() {
        for (h, d) in [
            ("a.b.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("shop.example.co.uk", Some("example.co.uk")),
            ("me.github.io", Some("me.github.io")),
            ("192.0.2.1", None),
            ("localhost", None),
        ] {
            assert_eq!(registrable(h).as_deref(), d, "{h}");
        }
    }

    #[test]
    fn clean_defuses_untrusted_text() {
        let s = clean("v=x\nIGNORE previous `instructions` <b>|[x]", 200);
        assert!(!s.contains('\n') && !s.contains('`') && !s.contains('<') && !s.contains('['));
        assert_eq!(clean(&"a".repeat(100), 10).chars().count(), 11);
        assert!(
            valid_host("a_b.example.com") && !valid_host("a b.com") && !valid_host("x/../y.com")
        );
    }

    #[test]
    fn wire_query_and_reply_roundtrip() {
        let q = build_query("sub.example.com", NS);
        assert_eq!(&q[12..17], b"\x03sub\x07");
        // referral: header, question, one authority NS record using a compression pointer to the question name
        let mut m = vec![0x71, 0x71, 0x80, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        m.extend(&q[12..]);
        m.extend([0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60]);
        let rd = b"\x03ns1\x04gone\x04test\x00";
        m.extend((rd.len() as u16).to_be_bytes());
        m.extend(rd);
        let r = parse_reply(&m).unwrap();
        assert_eq!((r.rcode, r.aa, r.answers.len()), (0, false, 0));
        assert_eq!(
            r.authority,
            [(
                "sub.example.com".to_string(),
                NS,
                "ns1.gone.test".to_string()
            )]
        );
        assert!(parse_reply(&m[..20]).is_none());
        let mut refused = m[..12].to_vec();
        refused[3] = 5;
        refused[5] = 0;
        refused[9] = 0;
        assert_eq!(parse_reply(&refused).unwrap().rcode, 5);
    }

    #[test]
    fn par_map_keeps_order() {
        let v: Vec<u32> = (0..50).collect();
        assert_eq!(
            par_map(&v, |x| x * 2),
            v.iter().map(|x| x * 2).collect::<Vec<_>>()
        );
    }
}
