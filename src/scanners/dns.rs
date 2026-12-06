//! DNS record inventory and zone hygiene for the target host and its registrable domain:
//! record snapshot, CAA, DNSSEC, wildcard DNS, zone-transfer exposure. See docs/scanners/dns.md.
use super::dnsq::{self, clean, Doh, HostStatus, Lookup, Status};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::time::Duration;

pub struct Dns;

const MAX_VALUES: usize = 12;
const MAX_AXFR_SERVERS: usize = 4;

impl Scanner for Dns {
    fn name(&self) -> &'static str {
        "dns"
    }
    fn description(&self) -> &'static str {
        "DNS record inventory, CAA, DNSSEC, wildcard DNS, zone transfer exposure"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = dnsq::target_domain(ctx, target) else {
            return Ok(Vec::new()); // IP address or single-label host: nothing to inventory
        };
        let dns = Doh { ctx };
        let host = dnsq::norm_name(target.host());
        let addresses = ctx.opt_bool("dns", target, "addresses", true);
        let mut out = inventory(&dns, &host, &domain, addresses)?;
        if ctx.opt_bool("dns", target, "axfr", true) {
            let prev = dnsq::previous(ctx, "dns", &target.name);
            let timeout = Duration::from_secs(ctx.config.timeout_secs.min(10));
            let servers: Vec<String> = dns
                .query(&domain, dnsq::NS)?
                .values(dnsq::NS)
                .into_iter()
                .filter(|n| dnsq::valid_host(n))
                .take(MAX_AXFR_SERVERS)
                .collect();
            for ns in servers {
                let ip = dns.query(&ns, dnsq::A)?.values(dnsq::A).into_iter().next();
                let probe = match ip {
                    Some(ip) => axfr_state(dnsq::tcp_query(&ip, &domain, dnsq::AXFR, timeout)),
                    None => Axfr::Closed,
                };
                match probe {
                    Axfr::Open => out.push(axfr_finding(&ns)),
                    Axfr::Closed => {}
                    // could not reach the server this run: keep whatever was known
                    Axfr::Unknown => out.extend(dnsq::carry(&prev, &format!("axfr:{ns}"))),
                }
            }
        }
        Ok(out)
    }
}

#[derive(Debug, PartialEq)]
pub enum Axfr {
    Open,
    Closed,
    Unknown,
}

/// A transfer is open when the first reply is NOERROR and starts with records (the zone's SOA).
pub fn axfr_state(r: std::io::Result<dnsq::WireReply>) -> Axfr {
    match r {
        Ok(w) if w.rcode == 0 && !w.answers.is_empty() => Axfr::Open,
        Ok(_) => Axfr::Closed,
        Err(e) if dnsq::is_definitive(&e) => Axfr::Closed,
        Err(_) => Axfr::Unknown,
    }
}

fn axfr_finding(ns: &str) -> Finding {
    Finding::new(
        format!("axfr:{ns}"),
        Severity::High,
        format!("zone transfer (AXFR) allowed by {ns}"),
    )
    .with("nameserver", ns)
}

fn record(name: &str, rtype: &str, mut values: Vec<String>) -> Finding {
    let more = values.len().saturating_sub(MAX_VALUES);
    values.truncate(MAX_VALUES);
    let mut f = Finding::new(
        format!("record:{name}:{rtype}"),
        Severity::Info,
        format!("{rtype} records of {name}"),
    )
    .with("values", values);
    if more > 0 {
        f = f.with("more", more);
    }
    f
}

/// Two labels derived from the domain, so the probe is the same on every run and cannot exist by accident.
pub fn wildcard_probes(domain: &str) -> [String; 2] {
    let d = Sha256::digest(domain.as_bytes());
    let hex: String = d.iter().take(5).map(|b| format!("{b:02x}")).collect();
    [
        format!("q-wildcard-{hex}.{domain}"),
        format!("q-wildcard-{hex}.q-probe.{domain}"),
    ]
}

fn address_records(dns: &dyn Lookup, name: &str, out: &mut Vec<Finding>) -> Result<HostStatus> {
    let h = dnsq::resolve(dns, name)?;
    if let Some(c) = h.cnames.first() {
        // only the record the owner controls; the provider's own chain and addresses rotate
        out.push(record(name, "CNAME", vec![clean(c, 100)]));
    } else {
        let mut ips = h.ips.clone();
        if h.status == HostStatus::Resolves {
            ips.extend(dns.query(name, dnsq::AAAA)?.values(dnsq::AAAA));
        }
        let (v4, v6): (Vec<String>, Vec<String>) =
            dnsq::nets(&ips).into_iter().partition(|n| n.contains('.'));
        if !v4.is_empty() {
            out.push(record(name, "A", v4));
        }
        if !v6.is_empty() {
            out.push(record(name, "AAAA", v6));
        }
    }
    Ok(h.status)
}

/// Everything answerable through the recursive resolver. `addresses = false` leaves out A/AAAA values.
pub fn inventory(
    dns: &dyn Lookup,
    host: &str,
    domain: &str,
    addresses: bool,
) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let mut names = vec![domain.to_string()];
    if host != domain {
        names.push(host.to_string());
    }
    for name in &names {
        let mut recs = Vec::new();
        let status = address_records(dns, name, &mut recs)?;
        out.extend(
            recs.into_iter()
                .filter(|f| addresses || f.key.ends_with(":CNAME")),
        );
        if name == host && matches!(status, HostStatus::NxDomain) {
            out.push(Finding::new(
                format!("nxdomain:{host}"),
                Severity::Medium,
                format!("target host {host} does not exist in DNS"),
            ));
        }
    }

    let ns = dns.query(domain, dnsq::NS)?.values(dnsq::NS);
    for (rtype, label, width) in [
        (dnsq::NS, "NS", 100),
        (dnsq::MX, "MX", 100),
        (dnsq::SOA, "SOA", 120),
        (dnsq::TXT, "TXT", 70),
    ] {
        let mut vals: Vec<String> = dns
            .query(domain, rtype)?
            .values(rtype)
            .iter()
            .map(|v| clean(v, width))
            .collect();
        vals.sort();
        vals.dedup();
        if !vals.is_empty() {
            out.push(record(domain, label, vals));
        }
    }
    if ns.len() == 1 {
        out.push(
            Finding::new(
                "ns-single",
                Severity::Low,
                "only one nameserver for the domain",
            )
            .with("nameserver", clean(&ns[0], 100)),
        );
    }

    // CAA applies from the closest ancestor that has a record set (RFC 8659), so climb from the host.
    let mut caa_at = None;
    let mut cur = host.to_string();
    loop {
        let vals = dns.query(&cur, dnsq::CAA)?.values(dnsq::CAA);
        if !vals.is_empty() {
            caa_at = Some((cur.clone(), vals));
            break;
        }
        if cur == domain || !cur.ends_with(&format!(".{domain}")) {
            break;
        }
        cur = cur
            .split_once('.')
            .map(|x| x.1.to_string())
            .unwrap_or_default();
    }
    match caa_at {
        Some((name, vals)) => out.push(record(
            &name,
            "CAA",
            vals.iter().map(|v| clean(v, 80)).collect(),
        )),
        None => out.push(Finding::new(
            "caa-missing",
            Severity::Low,
            "no CAA record: any CA may issue certificates for this domain",
        )),
    }

    out.extend(dnssec(
        &dns.query(domain, dnsq::DS)?.values(dnsq::DS),
        &dns.query(domain, dnsq::DNSKEY)?,
        domain,
    ));

    let probes = wildcard_probes(domain);
    let first = dnsq::resolve(dns, &probes[0])?;
    if first.status == HostStatus::Resolves
        && dnsq::resolve(dns, &probes[1])?.status == HostStatus::Resolves
    {
        let mut f = Finding::new(
            format!("wildcard:{domain}"),
            Severity::Info,
            format!("wildcard DNS: every name under {domain} resolves"),
        );
        f = match first.cnames.first() {
            Some(c) => f.with("cname", clean(c, 100)),
            None => f.with("nets", dnsq::nets(&first.ips)),
        };
        out.push(f);
    }
    Ok(out)
}

// DNSSEC algorithm numbers that are deprecated or must not be used for signing (RFC 8624).
const WEAK_ALGS: &[u32] = &[1, 3, 5, 6, 7, 12];

fn field(s: &str, i: usize) -> Option<u32> {
    s.split_whitespace().nth(i)?.parse().ok()
}

/// `ds` = DS record data at the parent (`keytag alg digesttype digest`), `keys` = the DNSKEY answer.
pub fn dnssec(ds: &[String], keys: &dnsq::Answer, domain: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if ds.is_empty() {
        out.push(Finding::new(
            "dnssec-unsigned",
            Severity::Low,
            "DNSSEC not enabled (no DS record at the parent zone)",
        ));
        return out;
    }
    let mut summary: Vec<String> = ds
        .iter()
        .filter_map(|d| Some(format!("alg {} digest {}", field(d, 1)?, field(d, 2)?)))
        .collect();
    summary.sort();
    summary.dedup();
    out.push(record(domain, "DS", summary));
    let dnskeys = keys.values(dnsq::DNSKEY);
    if keys.status == Status::ServFail || dnskeys.is_empty() {
        out.push(Finding::new(
            "dnssec-broken",
            Severity::High,
            "DS record published but the zone's DNSKEY does not validate or is missing: validating resolvers cannot resolve the domain",
        ));
        return out;
    }
    let mut weak: Vec<u32> = ds
        .iter()
        .filter_map(|d| field(d, 1))
        .chain(dnskeys.iter().filter_map(|k| field(k, 2)))
        .filter(|a| WEAK_ALGS.contains(a))
        .collect();
    weak.sort();
    weak.dedup();
    let sha1_ds = ds.iter().all(|d| field(d, 2) == Some(1));
    if !weak.is_empty() || sha1_ds {
        let mut f = Finding::new(
            "dnssec-weak-algo",
            Severity::Low,
            "DNSSEC uses a deprecated signing algorithm or SHA-1 DS digest",
        )
        .with("algorithms", weak);
        if sha1_ds {
            f = f.with("ds_digest", "sha1-only");
        }
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::dnsq::testing::Fake;
    use super::dnsq::{A, CAA, CNAME, DNSKEY, DS, MX, NS, SOA, TXT};
    use super::*;

    fn keys(fs: &[Finding]) -> Vec<&str> {
        fs.iter().map(|f| f.key.as_str()).collect()
    }

    fn zone() -> Vec<(&'static str, u16, &'static str)> {
        vec![
            ("a.test", A, "192.0.2.10"),
            ("a.test", A, "192.0.2.99"),
            ("a.test", NS, "ns2.dns.test."),
            ("a.test", NS, "ns1.dns.test."),
            ("a.test", MX, "10 mx.a.test."),
            (
                "a.test",
                SOA,
                "ns1.dns.test. admin.a.test. 2024010101 1 2 3 4",
            ),
            ("a.test", TXT, "v=spf1 -all"),
            ("a.test", CAA, "0 issue \"letsencrypt.org\""),
            ("www.a.test", CNAME, "a.cdn.test"),
            ("a.cdn.test", A, "198.51.100.1"),
        ]
    }

    #[test]
    fn inventory_is_normalised_and_order_independent() {
        let f1 = inventory(&Fake::new(&zone()), "www.a.test", "a.test", true).unwrap();
        let mut rev = zone();
        rev.reverse();
        let f2 = inventory(&Fake::new(&rev), "www.a.test", "a.test", true).unwrap();
        assert_eq!(f1, f2);
        let k = keys(&f1);
        for want in [
            "record:a.test:A",
            "record:a.test:NS",
            "record:a.test:MX",
            "record:a.test:SOA",
            "record:a.test:TXT",
            "record:a.test:CAA",
            "record:www.a.test:CNAME",
            "dnssec-unsigned",
        ] {
            assert!(k.contains(&want), "{want} not in {k:?}");
        }
        assert!(!k.contains(&"caa-missing") && !k.contains(&"ns-single"));
        assert!(!k
            .iter()
            .any(|x| x.starts_with("wildcard") || x.starts_with("record:www.a.test:A")));
        let a = f1.iter().find(|f| f.key == "record:a.test:A").unwrap();
        assert_eq!(a.evidence["values"], serde_json::json!(["192.0.2.0/24"]));
        let soa = f1.iter().find(|f| f.key == "record:a.test:SOA").unwrap();
        assert!(!soa.evidence["values"].to_string().contains("2024010101"));
        let hidden = inventory(&Fake::new(&zone()), "www.a.test", "a.test", false).unwrap();
        assert!(!keys(&hidden).contains(&"record:a.test:A"));
        assert!(keys(&hidden).contains(&"record:www.a.test:CNAME"));
    }

    #[test]
    fn flags_missing_caa_single_ns_wildcard_and_nxdomain() {
        let p = wildcard_probes("b.test");
        assert_eq!(p, wildcard_probes("b.test"));
        let recs = [
            ("b.test", A, "192.0.2.1"),
            ("b.test", NS, "ns1.dns.test"),
            (p[0].as_str(), A, "192.0.2.1"),
            (p[1].as_str(), A, "192.0.2.1"),
        ];
        let f = inventory(
            &Fake::new(&recs).nx(&["gone.b.test"]),
            "gone.b.test",
            "b.test",
            true,
        )
        .unwrap();
        let k = keys(&f);
        for want in [
            "caa-missing",
            "ns-single",
            "wildcard:b.test",
            "nxdomain:gone.b.test",
        ] {
            assert!(k.contains(&want), "{want} not in {k:?}");
        }
    }

    #[test]
    fn resolver_outage_is_an_error_not_an_empty_result() {
        let down = Fake {
            down: true,
            ..Default::default()
        };
        assert!(inventory(&down, "a.test", "a.test", true).is_err());
    }

    #[test]
    fn dnssec_states() {
        let ans = |f: &Fake| f.query("a.test", DNSKEY).unwrap();
        let good = Fake::new(&[("a.test", DNSKEY, "257 3 13 AAAA")]);
        let ds = vec!["2371 13 2 abcd".to_string()];
        assert_eq!(
            keys(&dnssec(&ds, &ans(&good), "a.test")),
            ["record:a.test:DS"]
        );
        assert_eq!(
            keys(&dnssec(&[], &ans(&good), "a.test")),
            ["dnssec-unsigned"]
        );
        let broken = Fake::new(&[]);
        assert!(keys(&dnssec(&ds, &ans(&broken), "a.test")).contains(&"dnssec-broken"));
        let failing = Fake::new(&[]).servfail(&["a.test"]);
        assert!(keys(&dnssec(&ds, &ans(&failing), "a.test")).contains(&"dnssec-broken"));
        let weak = Fake::new(&[("a.test", DNSKEY, "257 3 5 AAAA")]);
        let f = dnssec(&["1 5 1 abcd".to_string()], &ans(&weak), "a.test");
        let w = f.iter().find(|f| f.key == "dnssec-weak-algo").unwrap();
        assert_eq!(w.evidence["algorithms"], serde_json::json!([5]));
        // the DS inventory must not contain key tags or digests (they change on key rollover)
        assert!(!f[0].evidence["values"].to_string().contains("abcd"));
        let _ = DS;
    }

    #[test]
    fn axfr_classification() {
        use std::io::{Error, ErrorKind};
        let open = dnsq::WireReply {
            rcode: 0,
            answers: vec![("a.test".into(), SOA, String::new())],
            ..Default::default()
        };
        assert_eq!(axfr_state(Ok(open)), Axfr::Open);
        let refused = dnsq::WireReply {
            rcode: 5,
            ..Default::default()
        };
        assert_eq!(axfr_state(Ok(refused)), Axfr::Closed);
        assert_eq!(
            axfr_state(Err(Error::from(ErrorKind::ConnectionRefused))),
            Axfr::Closed
        );
        assert_eq!(
            axfr_state(Err(Error::from(ErrorKind::UnexpectedEof))),
            Axfr::Closed
        );
        assert_eq!(
            axfr_state(Err(Error::from(ErrorKind::TimedOut))),
            Axfr::Unknown
        );
        // an unknown probe carries the previous finding instead of resolving it
        let prev = vec![axfr_finding("ns1.dns.test").seal("dns", "t")];
        assert_eq!(dnsq::carry(&prev, "axfr:ns1.dns.test").len(), 1);
        assert!(dnsq::carry(&prev, "axfr:ns2.dns.test").is_empty());
    }
}
