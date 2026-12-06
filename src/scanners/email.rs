//! Email spoofing posture of the target's registrable domain, from DNS only (plus one GET for the
//! MTA-STS policy): SPF, DMARC, DKIM on common selectors, MTA-STS, TLS-RPT. See docs/scanners/dns.md.
use super::dnsq::{self, clean, Doh, Lookup, Status};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use std::collections::BTreeSet;

pub struct Email;

/// Selectors used by the large mail providers. Bounded on purpose: this is discovery, not brute force.
const SELECTORS: &[&str] = &[
    "default",
    "dkim",
    "fm1",
    "fm2",
    "fm3",
    "google",
    "k1",
    "k2",
    "k3",
    "krs",
    "mail",
    "mandrill",
    "mailjet",
    "mg",
    "mxvault",
    "pic",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "s1",
    "s2",
    "selector1",
    "selector2",
    "sig1",
    "smtp",
    "zmail",
    "zoho",
];
const MAX_SPF_FETCHES: usize = 20;

impl Scanner for Email {
    fn name(&self) -> &'static str {
        "email"
    }
    fn description(&self) -> &'static str {
        "email spoofing posture: SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = dnsq::target_domain(ctx, target) else {
            return Ok(Vec::new());
        };
        let dns = Doh { ctx };
        let mut out = spf(&dns, &domain)?;
        out.extend(dmarc(
            &dns.query(&format!("_dmarc.{domain}"), dnsq::TXT)?
                .values(dnsq::TXT),
        ));

        let mut selectors = ctx.opt_list("email", target, "dkim_selectors");
        if selectors.is_empty() {
            selectors = SELECTORS.iter().map(|s| s.to_string()).collect();
        }
        selectors.retain(|s| dnsq::valid_host(&format!("{s}.x")));
        selectors.sort();
        selectors.dedup();
        selectors.truncate(40);
        // A wildcard under _domainkey answers every selector: report it once instead of per selector.
        let wild = dkim_record(&dns.query(
            &format!("q-no-such-selector._domainkey.{domain}"),
            dnsq::TXT,
        )?);
        if wild.is_some() {
            out.push(Finding::new(
                "dkim-wildcard",
                Severity::Info,
                "wildcard DKIM record: every selector returns the same key record",
            ));
        }
        for r in dnsq::par_map(&selectors, |s| dkim(&dns, s, &domain, wild.as_deref())) {
            out.extend(r?);
        }

        let mx = mx_hosts(&dns.query(&domain, dnsq::MX)?.values(dnsq::MX));
        if !mx.is_empty() {
            let has_txt = dns
                .query(&format!("_mta-sts.{domain}"), dnsq::TXT)?
                .values(dnsq::TXT)
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=stsv1"));
            let policy = if has_txt {
                let r = ctx.fetch(&format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"));
                (r.status != 0).then(|| (r.status, r.text()))
            } else {
                Some((0, String::new()))
            };
            match policy {
                Some((status, body)) => out.extend(mta_sts(has_txt, status, &body, &mx)),
                // policy host did not answer this run: keep what was known instead of guessing
                None => out.extend(dnsq::carry(
                    &dnsq::previous(ctx, "email", &target.name),
                    "mta-sts",
                )),
            }
            let rpt = dns.query(&format!("_smtp._tls.{domain}"), dnsq::TXT)?;
            if !rpt
                .values(dnsq::TXT)
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=tlsrptv1"))
            {
                out.push(Finding::new(
                    "tlsrpt-missing",
                    Severity::Info,
                    "no SMTP TLS reporting (TLS-RPT) record",
                ));
            }
        }
        Ok(out)
    }
}

/// MX hostnames, without the null MX (`0 .`, "this domain receives no mail").
pub fn mx_hosts(mx: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = mx
        .iter()
        .filter_map(|m| m.split_whitespace().nth(1))
        .filter(|h| *h != "." && dnsq::valid_host(h))
        .map(str::to_string)
        .collect();
    set.into_iter().collect()
}

fn spf_records(txt: &[String]) -> Vec<String> {
    txt.iter()
        .filter(|t| {
            let l = t.to_ascii_lowercase();
            l == "v=spf1" || l.starts_with("v=spf1 ")
        })
        .cloned()
        .collect()
}

/// (mechanism, value) pairs of one SPF record, lower-cased, qualifier kept on the mechanism.
fn spf_terms(record: &str) -> Vec<(String, String)> {
    record
        .split_whitespace()
        .skip(1)
        .map(|t| {
            let t = t.to_ascii_lowercase();
            match t.split_once([':', '=']) {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (t, String::new()),
            }
        })
        .collect()
}

pub fn spf(dns: &dyn Lookup, domain: &str) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let recs = spf_records(&dns.query(domain, dnsq::TXT)?.values(dnsq::TXT));
    if recs.is_empty() {
        out.push(Finding::new(
            "spf-missing",
            Severity::Medium,
            "no SPF record: any server may send mail as this domain",
        ));
        return Ok(out);
    }
    if recs.len() > 1 {
        out.push(
            Finding::new(
                "spf-multiple",
                Severity::Medium,
                "more than one SPF record: receivers treat SPF as failed (permerror)",
            )
            .with("count", recs.len()),
        );
    }
    let record = &recs[0];
    out.push(Finding::new("spf", Severity::Info, "SPF record").with("record", clean(record, 220)));
    let terms = spf_terms(record);
    let all = terms
        .iter()
        .find(|(k, _)| k.trim_start_matches(['+', '-', '~', '?']) == "all");
    let has_redirect = terms.iter().any(|(k, _)| k == "redirect");
    match all.map(|(k, _)| k.as_str()) {
        Some("all") | Some("+all") => out.push(Finding::new(
            "spf-permissive",
            Severity::High,
            "SPF ends in +all: every server is authorised to send as this domain",
        )),
        Some("?all") => out.push(Finding::new(
            "spf-neutral",
            Severity::Medium,
            "SPF ends in ?all: unauthorised senders are not rejected",
        )),
        None if !has_redirect => out.push(Finding::new(
            "spf-no-all",
            Severity::Low,
            "SPF has no all mechanism or redirect: unauthorised senders get a neutral result",
        )),
        _ => {}
    }
    if terms
        .iter()
        .any(|(k, _)| k.trim_start_matches(['+', '-', '~', '?']) == "ptr")
    {
        out.push(Finding::new(
            "spf-ptr",
            Severity::Low,
            "SPF uses the deprecated ptr mechanism",
        ));
    }

    // Count DNS-querying terms across includes (RFC 7208 limit: 10) and look for includes that no longer exist.
    let (mut lookups, mut fetched, mut seen) = (0usize, 0usize, BTreeSet::new());
    let mut queue = vec![(domain.to_string(), record.clone())];
    while let Some((_, rec)) = queue.pop() {
        for (k, v) in spf_terms(&rec) {
            let mech = k.trim_start_matches(['+', '-', '~', '?']);
            if matches!(mech, "include" | "a" | "mx" | "ptr" | "exists" | "redirect") {
                lookups += 1;
            }
            if !matches!(mech, "include" | "redirect") || !dnsq::valid_host(&v) {
                continue; // macros and malformed names are not followed
            }
            if !seen.insert(v.clone()) || fetched >= MAX_SPF_FETCHES {
                continue;
            }
            fetched += 1;
            let a = dns.query(&v, dnsq::TXT)?;
            if a.status == Status::NxDomain {
                let free = dnsq::unregistered(dns, &v)?;
                out.push(
                    Finding::new(
                        format!("spf-include-dangling:{v}"),
                        if free {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        format!("SPF includes {v}, which does not exist"),
                    )
                    .with("unregistered_domain", free),
                );
            }
            if let Some(next) = spf_records(&a.values(dnsq::TXT)).into_iter().next() {
                queue.push((v, next));
            }
        }
    }
    if lookups > 10 {
        out.push(
            Finding::new(
                "spf-lookups",
                Severity::Medium,
                "SPF needs more than 10 DNS lookups: receivers treat it as failed (permerror)",
            )
            .with("lookups", if lookups > 20 { ">20" } else { "11-20" }),
        );
    }
    Ok(out)
}

fn tags(record: &str) -> Vec<(String, String)> {
    record
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

fn tag<'a>(t: &'a [(String, String)], name: &str) -> Option<&'a str> {
    t.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// `txt` = TXT values at `_dmarc.<domain>`.
pub fn dmarc(txt: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let recs: Vec<&String> = txt
        .iter()
        .filter(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();
    let Some(record) = recs.first() else {
        out.push(Finding::new(
            "dmarc-missing",
            Severity::Medium,
            "no DMARC record: spoofed mail from this domain is not rejected",
        ));
        return out;
    };
    if recs.len() > 1 {
        out.push(Finding::new(
            "dmarc-multiple",
            Severity::Medium,
            "more than one DMARC record: receivers ignore DMARC for this domain",
        ));
    }
    out.push(
        Finding::new("dmarc", Severity::Info, "DMARC record").with("record", clean(record, 220)),
    );
    let t = tags(record);
    let policy = tag(&t, "p").unwrap_or("").to_ascii_lowercase();
    if policy != "quarantine" && policy != "reject" {
        out.push(Finding::new(
            "dmarc-none",
            Severity::Medium,
            "DMARC policy is none: spoofed mail is reported but still delivered",
        ));
    } else {
        if tag(&t, "pct")
            .and_then(|p| p.parse::<u32>().ok())
            .is_some_and(|p| p < 100)
        {
            out.push(Finding::new(
                "dmarc-pct",
                Severity::Low,
                "DMARC policy applies to only part of the mail (pct below 100)",
            ));
        }
        if tag(&t, "sp").is_some_and(|s| s.eq_ignore_ascii_case("none")) {
            out.push(Finding::new(
                "dmarc-sp-none",
                Severity::Low,
                "DMARC subdomain policy is none: subdomains can be spoofed",
            ));
        }
    }
    if tag(&t, "rua").is_none_or(str::is_empty) {
        out.push(Finding::new(
            "dmarc-no-rua",
            Severity::Low,
            "DMARC has no aggregate report address (rua): spoofing attempts go unseen",
        ));
    }
    out
}

fn b64(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// DER element at `pos`: (tag, content start, content length).
fn tlv(d: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let (tag, first) = (*d.get(pos)?, *d.get(pos + 1)? as usize);
    if first < 0x80 {
        return Some((tag, pos + 2, first));
    }
    let n = first & 0x7f;
    let mut len = 0usize;
    for b in d.get(pos + 2..pos + 2 + n)? {
        len = (len << 8) | *b as usize;
    }
    Some((tag, pos + 2 + n, len))
}

/// Modulus size of an RSA SubjectPublicKeyInfo, in bits.
pub fn rsa_bits(der: &[u8]) -> Option<usize> {
    let (_, spki, _) = tlv(der, 0)?;
    let (_, alg, alg_len) = tlv(der, spki)?;
    let (tag, bitstr, _) = tlv(der, alg + alg_len)?;
    if tag != 0x03 {
        return None;
    }
    let (_, seq, _) = tlv(der, bitstr + 1)?;
    let (tag, modulus, len) = tlv(der, seq)?;
    if tag != 0x02 {
        return None;
    }
    let zeros = der
        .get(modulus..modulus + len)?
        .iter()
        .take_while(|b| **b == 0)
        .count();
    Some((len - zeros) * 8)
}

/// The DKIM key record in a TXT answer. Wildcard zones answer every name, so only a record carrying a key counts.
fn dkim_record(a: &dnsq::Answer) -> Option<String> {
    a.values(dnsq::TXT).into_iter().find(|t| {
        let l = t.to_ascii_lowercase();
        l.contains("p=") && (l.contains("v=dkim1") || l.contains("k=") || l.starts_with("p="))
    })
}

/// `wildcard` = the record a nonexistent selector returns, if any; selectors returning it are skipped.
pub fn dkim(
    dns: &dyn Lookup,
    selector: &str,
    domain: &str,
    wildcard: Option<&str>,
) -> Result<Vec<Finding>> {
    let name = format!("{selector}._domainkey.{domain}");
    let a = dns.query(&name, dnsq::TXT)?;
    let mut out = Vec::new();
    let aliased = a.recs.iter().any(|r| r.rtype == dnsq::CNAME);
    if a.status == Status::NxDomain && aliased {
        out.push(Finding::new(
            format!("dkim-dangling:{selector}"),
            Severity::Medium,
            format!("DKIM selector {selector} is a CNAME to a name that does not exist"),
        ));
        return Ok(out);
    }
    let Some(rec) = dkim_record(&a).filter(|r| Some(r.as_str()) != wildcard) else {
        return Ok(out);
    };
    let t = tags(&rec);
    let p = tag(&t, "p").unwrap_or("");
    let ktype = tag(&t, "k").unwrap_or("rsa").to_ascii_lowercase();
    let bits = (ktype == "rsa").then(|| rsa_bits(&b64(p))).flatten();
    let key = if p.is_empty() {
        "revoked".to_string()
    } else {
        match bits {
            Some(b) => format!("rsa-{b}"),
            None => clean(&ktype, 20),
        }
    };
    out.push(
        Finding::new(
            format!("dkim:{selector}"),
            Severity::Info,
            format!("DKIM key published at selector {selector}"),
        )
        .with("key", key),
    );
    if let Some(b) = bits.filter(|b| *b < 2048) {
        out.push(
            Finding::new(
                format!("dkim-weak:{selector}"),
                if b < 1024 {
                    Severity::High
                } else {
                    Severity::Low
                },
                format!("DKIM selector {selector} uses a {b}-bit RSA key"),
            )
            .with("bits", b),
        );
    }
    Ok(out)
}

fn mx_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host.split_once('.').is_some_and(|(_, rest)| rest == suffix),
        None => pattern == host,
    }
}

/// `status`/`body` = the policy fetch from `https://mta-sts.<domain>/.well-known/mta-sts.txt`
/// (ignored when `has_txt` is false); `mx` = the domain's MX hosts.
pub fn mta_sts(has_txt: bool, status: u16, body: &str, mx: &[String]) -> Vec<Finding> {
    if !has_txt {
        return vec![Finding::new(
            "mta-sts-missing",
            Severity::Low,
            "no MTA-STS policy: inbound mail can be downgraded to plaintext or redirected",
        )];
    }
    let fields: Vec<(String, String)> = body
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
        .collect();
    let mode = tag(&fields, "mode").unwrap_or("");
    if status != 200 || !matches!(mode, "enforce" | "testing" | "none") {
        return vec![Finding::new(
            "mta-sts-policy-unreachable",
            Severity::Medium,
            "MTA-STS record exists but the policy file is missing or invalid",
        )];
    }
    let mut patterns: Vec<String> = fields
        .iter()
        .filter(|(k, _)| k == "mx")
        .map(|(_, v)| clean(v, 80))
        .collect();
    patterns.sort();
    patterns.dedup();
    let mut out = vec![Finding::new("mta-sts", Severity::Info, "MTA-STS policy")
        .with("mode", mode)
        .with("mx", patterns.iter().take(8).cloned().collect::<Vec<_>>())];
    if mode != "enforce" {
        out.push(
            Finding::new(
                "mta-sts-not-enforced",
                Severity::Low,
                "MTA-STS policy is not in enforce mode",
            )
            .with("mode", mode),
        );
    }
    let stray: Vec<String> = mx
        .iter()
        .filter(|h| !patterns.iter().any(|p| mx_matches(p, h)))
        .map(|h| clean(h, 80))
        .take(5)
        .collect();
    if mode != "none" && !stray.is_empty() {
        out.push(
            Finding::new(
                "mta-sts-mx-mismatch",
                Severity::Medium,
                "MX hosts not covered by the MTA-STS policy: enforcing senders will refuse to deliver to them",
            )
            .with("mx", stray),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::dnsq::testing::Fake;
    use super::dnsq::{CNAME, TXT};
    use super::*;

    fn keys(fs: &[Finding]) -> Vec<String> {
        fs.iter().map(|f| f.key.clone()).collect()
    }
    fn spf_of(recs: &[(&str, u16, &str)], nx: &[&str]) -> Vec<String> {
        keys(&spf(&Fake::new(recs).nx(nx), "a.test").unwrap())
    }

    #[test]
    fn spf_states() {
        assert_eq!(spf_of(&[], &[]), ["spf-missing"]);
        assert_eq!(spf_of(&[("a.test", TXT, "v=spf1 mx -all")], &[]), ["spf"]);
        assert_eq!(spf_of(&[("a.test", TXT, "v=spf1 mx ~all")], &[]), ["spf"]);
        assert!(spf_of(&[("a.test", TXT, "v=spf1 +all")], &[]).contains(&"spf-permissive".into()));
        assert!(spf_of(&[("a.test", TXT, "v=spf1 a ?all")], &[]).contains(&"spf-neutral".into()));
        assert!(spf_of(&[("a.test", TXT, "v=spf1 a ptr")], &[]).contains(&"spf-no-all".into()));
        assert!(spf_of(&[("a.test", TXT, "v=spf1 ptr -all")], &[]).contains(&"spf-ptr".into()));
        let two = [
            ("a.test", TXT, "v=spf1 -all"),
            ("a.test", TXT, "v=spf1 mx -all"),
        ];
        assert!(spf_of(&two, &[]).contains(&"spf-multiple".into()));
        // v=spf10 is not an SPF record
        assert_eq!(
            spf_of(&[("a.test", TXT, "v=spf10 -all")], &[]),
            ["spf-missing"]
        );
    }

    #[test]
    fn spf_lookup_limit_and_dangling_include() {
        let nested = [
            (
                "a.test",
                TXT,
                "v=spf1 include:one.test include:two.test mx a -all",
            ),
            (
                "one.test",
                TXT,
                "v=spf1 a mx exists:x.test include:three.test -all",
            ),
            ("two.test", TXT, "v=spf1 a mx ptr -all"),
            ("three.test", TXT, "v=spf1 a mx -all"),
        ];
        assert!(spf_of(&nested, &[]).contains(&"spf-lookups".into()));
        let rec = [("a.test", TXT, "v=spf1 include:gone.vendor.test -all")];
        let f = spf(&Fake::new(&rec).nx(&["gone.vendor.test"]), "a.test").unwrap();
        let d = f
            .iter()
            .find(|f| f.key == "spf-include-dangling:gone.vendor.test")
            .unwrap();
        assert_eq!(d.severity, Severity::High);
        let f = spf(
            &Fake::new(&rec).nx(&["gone.vendor.test", "vendor.test"]),
            "a.test",
        )
        .unwrap();
        assert_eq!(f.last().unwrap().severity, Severity::Critical);
        // macros are never resolved
        assert_eq!(
            spf_of(&[("a.test", TXT, "v=spf1 include:%{d}.x.test -all")], &[]),
            ["spf"]
        );
    }

    #[test]
    fn dmarc_states() {
        let k = |r: &[&str]| keys(&dmarc(&r.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
        assert_eq!(k(&[]), ["dmarc-missing"]);
        assert_eq!(k(&["some other txt"]), ["dmarc-missing"]);
        assert_eq!(k(&["v=DMARC1; p=reject; rua=mailto:d@a.test"]), ["dmarc"]);
        assert_eq!(
            k(&["v=DMARC1; p=none; rua=mailto:d@a.test"]),
            ["dmarc", "dmarc-none"]
        );
        assert_eq!(
            k(&["v=DMARC1; p=quarantine; pct=50; sp=none"]),
            ["dmarc", "dmarc-pct", "dmarc-sp-none", "dmarc-no-rua"]
        );
        assert!(k(&[
            "v=DMARC1; p=reject; rua=mailto:d@a.test",
            "v=DMARC1; p=none"
        ])
        .contains(&"dmarc-multiple".into()));
    }

    fn rsa_spki(bits: usize) -> String {
        // minimal SubjectPublicKeyInfo with a `bits`-bit modulus, base64-encoded
        let n = bits / 8;
        let len = |l: usize| vec![0x82, (l >> 8) as u8, l as u8];
        let mut modulus = vec![0x02];
        modulus.extend(len(n + 1));
        modulus.push(0);
        modulus.extend(vec![0xab; n]);
        modulus.extend([0x02, 0x03, 1, 0, 1]);
        let mut rsa = vec![0x30];
        rsa.extend(len(modulus.len()));
        rsa.extend(modulus);
        let mut bitstr = vec![0x03];
        bitstr.extend(len(rsa.len() + 1));
        bitstr.push(0);
        bitstr.extend(rsa);
        let mut body = vec![
            0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0,
        ];
        body.extend(bitstr);
        let mut der = vec![0x30];
        der.extend(len(body.len()));
        der.extend(body);
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        der.chunks(3)
            .flat_map(|c| {
                let v = (c[0] as u32) << 16
                    | (*c.get(1).unwrap_or(&0) as u32) << 8
                    | *c.get(2).unwrap_or(&0) as u32;
                (0..4).map(move |i| {
                    if i <= c.len() {
                        T[(v >> (18 - 6 * i) & 63) as usize] as char
                    } else {
                        '='
                    }
                })
            })
            .collect()
    }

    #[test]
    fn dkim_key_strength_and_dangling_selector() {
        assert_eq!(rsa_bits(&b64(&rsa_spki(2048))), Some(2048));
        let weak = format!("v=DKIM1; k=rsa; p={}", rsa_spki(1024));
        let strong = format!("v=DKIM1; p={}", rsa_spki(2048));
        let f = Fake::new(&[
            ("s1._domainkey.a.test", TXT, weak.as_str()),
            ("s2._domainkey.a.test", TXT, strong.as_str()),
            ("ed._domainkey.a.test", TXT, "v=DKIM1; k=ed25519; p=AAAA"),
            ("gone._domainkey.a.test", TXT, "v=DKIM1; p="),
            ("wild._domainkey.a.test", TXT, "v=spf1 -all"),
            ("old._domainkey.a.test", CNAME, "old.vendor.test"),
        ])
        .nx(&["old.vendor.test"]);
        let k = |s: &str| keys(&dkim(&f, s, "a.test", None).unwrap());
        assert_eq!(k("s1"), ["dkim:s1", "dkim-weak:s1"]);
        assert_eq!(k("s2"), ["dkim:s2"]);
        assert_eq!(k("ed"), ["dkim:ed"]);
        assert_eq!(
            dkim(&f, "gone", "a.test", None).unwrap()[0].evidence["key"],
            "revoked"
        );
        // a selector that only echoes the wildcard record is not a finding
        assert!(dkim(&f, "gone", "a.test", Some("v=DKIM1; p="))
            .unwrap()
            .is_empty());
        assert!(k("wild").is_empty() && k("absent").is_empty());
        assert_eq!(k("old"), ["dkim-dangling:old"]);
    }

    #[test]
    fn mta_sts_states() {
        let mx = vec!["mx1.mail.test".to_string()];
        let k = |has, status, body: &str| keys(&mta_sts(has, status, body, &mx));
        assert_eq!(k(false, 0, ""), ["mta-sts-missing"]);
        assert_eq!(k(true, 404, "not found"), ["mta-sts-policy-unreachable"]);
        assert_eq!(
            k(true, 200, "<html>login</html>"),
            ["mta-sts-policy-unreachable"]
        );
        let policy = "version: STSv1\r\nmode: enforce\r\nmx: *.mail.test\r\nmax_age: 604800\r\n";
        assert_eq!(k(true, 200, policy), ["mta-sts"]);
        assert_eq!(
            k(true, 200, "version: STSv1\nmode: testing\nmx: other.test\n"),
            ["mta-sts", "mta-sts-not-enforced", "mta-sts-mx-mismatch"]
        );
        assert_eq!(
            mx_hosts(&["0 .".to_string(), "10 mx1.mail.test".to_string()]),
            mx
        );
    }
}
