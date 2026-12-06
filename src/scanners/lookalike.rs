//! Lookalike / typosquat domains of the target's domain that are registered, and whether they
//! serve web or mail. DNS resolution only: nothing is ever fetched from a lookalike.
use super::domutil::{
    domain_for, registrable, valid_name, Resolver, A, AAAA, MX, NOERROR, NS, NXDOMAIN, SERVFAIL,
};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{bail, Result};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub struct Lookalike;

const NAME: &str = "lookalike";

const KEYBOARD: &[(char, &str)] = &[
    ('q', "wa"),
    ('w', "qes"),
    ('e', "wrd"),
    ('r', "etf"),
    ('t', "ryg"),
    ('y', "tuh"),
    ('u', "yij"),
    ('i', "uok"),
    ('o', "ipl"),
    ('p', "o"),
    ('a', "qsz"),
    ('s', "awdx"),
    ('d', "sefc"),
    ('f', "drgv"),
    ('g', "fthb"),
    ('h', "gyjn"),
    ('j', "hukm"),
    ('k', "jil"),
    ('l', "ko"),
    ('z', "ax"),
    ('x', "zsc"),
    ('c', "xdv"),
    ('v', "cfb"),
    ('b', "vgn"),
    ('n', "bhm"),
    ('m', "nj"),
];
/// ASCII look-alikes only; IDN homoglyphs are out of scope (no punycode encoder is bundled).
const GLYPHS: &[(&str, &str)] = &[
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("1", "l"),
    ("i", "1"),
    ("i", "l"),
    ("l", "i"),
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("vv", "w"),
    ("d", "cl"),
    ("cl", "d"),
    ("e", "3"),
    ("s", "5"),
    ("g", "q"),
    ("q", "g"),
    ("u", "v"),
    ("v", "u"),
    ("b", "d"),
    ("n", "m"),
];
const TLDS: &[&str] = &[
    "com", "net", "org", "co", "io", "app", "dev", "info", "biz", "xyz", "top", "shop", "online",
    "site", "cc", "cm", "ai",
];
const WORDS: &[&str] = &[
    "login", "secure", "support", "account", "app", "mail", "online", "pay", "portal", "verify",
];

/// Candidate lookalikes as name -> technique, capped at `max`. Techniques are interleaved before
/// the cap so every technique keeps a share, and the result is a pure function of the input.
pub fn permutations(domain: &str, max: usize) -> BTreeMap<String, &'static str> {
    let Some((label, suffix)) = domain.split_once('.') else {
        return BTreeMap::new();
    };
    let c: Vec<char> = label.chars().collect();
    let n = c.len();
    let join = |v: &[char]| v.iter().collect::<String>();
    let mut groups: Vec<(&'static str, Vec<String>)> = Vec::new();

    let mut g = Vec::new();
    for i in 0..n {
        g.push(join(&[&c[..i], &c[i + 1..]].concat()));
    }
    groups.push(("omission", g));

    let mut g = Vec::new();
    for i in 0..n.saturating_sub(1) {
        let mut v = c.clone();
        v.swap(i, i + 1);
        g.push(join(&v));
    }
    groups.push(("transposition", g));

    let mut g = Vec::new();
    for (from, to) in GLYPHS {
        for (i, _) in label.match_indices(from) {
            g.push(format!("{}{to}{}", &label[..i], &label[i + from.len()..]));
        }
    }
    groups.push(("homoglyph", g));

    let mut g = Vec::new();
    for i in 0..n {
        g.push(join(&[&c[..=i], &c[i..]].concat()));
    }
    groups.push(("repetition", g));

    let mut g = Vec::new();
    for i in 0..n {
        for (_, near) in KEYBOARD.iter().filter(|(k, _)| *k == c[i]) {
            for r in near.chars() {
                let mut v = c.clone();
                v[i] = r;
                g.push(join(&v));
            }
        }
    }
    groups.push(("replacement", g));

    let mut g = Vec::new();
    for i in 1..n {
        g.push(join(&[&c[..i], &['-'][..], &c[i..]].concat()));
    }
    groups.push(("hyphenation", g));

    let mut g = Vec::new();
    for i in 0..n {
        if "aeiou".contains(c[i]) {
            for r in "aeiou".chars().filter(|r| *r != c[i]) {
                let mut v = c.clone();
                v[i] = r;
                g.push(join(&v));
            }
        }
    }
    groups.push(("vowel-swap", g));

    let mut g = Vec::new();
    for i in 0..n {
        for bit in 0..7 {
            let b = (c[i] as u32 ^ (1 << bit)) as u8 as char;
            if c[i].is_ascii() && (b.is_ascii_lowercase() || b.is_ascii_digit()) {
                let mut v = c.clone();
                v[i] = b;
                g.push(join(&v));
            }
        }
    }
    groups.push(("bitsquatting", g));

    let mut g = vec![
        format!("{label}s"),
        format!("www{label}"),
        format!("www-{label}"),
    ];
    for w in WORDS {
        g.extend([
            format!("{label}-{w}"),
            format!("{label}{w}"),
            format!("{w}-{label}"),
        ]);
    }
    groups.push(("addition", g));

    let mut full: Vec<(&'static str, Vec<String>)> = groups
        .into_iter()
        .map(|(k, g)| (k, g.into_iter().map(|l| format!("{l}.{suffix}")).collect()))
        .collect();
    full.push((
        "tld-swap",
        TLDS.iter()
            .filter(|t| **t != suffix)
            .map(|t| format!("{label}.{t}"))
            .collect(),
    ));

    let mut out = BTreeMap::new();
    let longest = full.iter().map(|g| g.1.len()).max().unwrap_or(0);
    'fill: for i in 0..longest {
        for (kind, g) in &full {
            let Some(name) = g.get(i) else { continue };
            let first = name.split('.').next().unwrap_or("");
            if name == domain
                || !valid_name(name)
                || first.starts_with('-')
                || first.ends_with('-')
                || first.contains('_')
                || out.contains_key(name)
            {
                continue;
            }
            if out.len() >= max {
                break 'fill;
            }
            out.insert(name.clone(), *kind);
        }
    }
    out
}

/// What DNS says about one candidate.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Probe {
    pub ns: Vec<String>,
    pub web: bool,
    pub mail: bool,
    /// Delegated, but its nameservers do not answer.
    pub broken: bool,
}

fn probe(r: &Resolver, name: &str, rounds: usize) -> Result<Option<Probe>> {
    let ns = r.lookup_rounds(name, NS, rounds)?;
    if ns.rcode == SERVFAIL {
        return Ok(Some(Probe {
            broken: true,
            ..Default::default()
        }));
    }
    if ns.rcode == NXDOMAIN || ns.of(NS).is_empty() {
        return Ok(None);
    }
    let has = |t: u16| -> Result<bool> {
        let a = r.lookup_rounds(name, t, rounds)?;
        Ok(a.rcode == NOERROR && a.of(t).iter().any(|v| !v.ends_with(' ') && *v != "0.0.0.0"))
    };
    Ok(Some(Probe {
        ns: ns.of(NS).iter().map(|s| s.to_string()).collect(),
        web: has(A)? || has(AAAA)?,
        mail: has(MX)?, // a null MX ("0 .") parses as "0 " and does not count
        broken: false,
    }))
}

pub fn finding(name: &str, kind: &str, p: &Probe) -> Finding {
    let (sev, what) = match (p.mail, p.web) {
        (true, true) => (Severity::Medium, "registered, serves web and mail"),
        (true, false) => (Severity::Medium, "registered, accepts mail"),
        (false, true) => (Severity::Low, "registered, serves web"),
        (false, false) if p.broken => (Severity::Info, "registered, nameservers not answering"),
        (false, false) => (Severity::Info, "registered, no web or mail"),
    };
    // NS operators rather than hosts: parking providers rotate host names, not their domain.
    let mut ns: Vec<String> =
        p.ns.iter()
            .map(|h| registrable(h).unwrap_or_else(|| "invalid".into()))
            .collect();
    ns.sort();
    ns.dedup();
    ns.truncate(3);
    Finding::new(
        format!("domain:{name}"),
        sev,
        format!("lookalike {name}: {what}"),
    )
    .with("technique", kind)
    .with("web", p.web)
    .with("mail", p.mail)
    .with("ns", ns)
}

impl Scanner for Lookalike {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "typosquat/lookalike domains that are registered or serve web/mail (DNS only)"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let Some(domain) = domain_for(ctx, NAME, target) else {
            return Ok(Vec::new());
        };
        let max = ctx
            .opt_int(NAME, target, "max_candidates", 300)
            .clamp(0, 2000) as usize;
        let ignore = ctx.opt_list(NAME, target, "ignore");
        let mut cands = permutations(&domain, max);
        for extra in ctx.opt_list(NAME, target, "extra") {
            let extra = extra.to_ascii_lowercase();
            if valid_name(&extra) && extra != domain {
                cands.entry(extra).or_insert("configured");
            }
        }
        cands.retain(|n, _| !ignore.iter().any(|i| i.eq_ignore_ascii_case(n)));

        let resolver = Resolver::for_scanner(ctx, NAME, target);
        // Control: a resolver that cannot see the real domain would report every lookalike as gone.
        let own = resolver.lookup(&domain, NS)?;
        if own.of(NS).is_empty() {
            bail!(
                "resolver returned no NS for {domain} itself (rcode {}); not trusting it",
                own.rcode
            );
        }

        let workers = ctx.opt_int(NAME, target, "workers", 16).clamp(1, 64) as usize;
        let names: Vec<&String> = cands.keys().collect();
        let (mut found, slow) = probe_all(&resolver, &names, &cands, workers, 2);
        if !slow.is_empty() {
            // No answer at all. Either the resolver is down (fail the scan: skipping a candidate
            // would make a known lookalike look resolved) or the name is delegated to dead
            // nameservers, which is a stable fact worth reporting. Retry patiently, then decide.
            if slow.len() > (cands.len() / 10).max(5) {
                bail!(
                    "{} of {} DNS lookups got no answer; resolver unreliable",
                    slow.len(),
                    cands.len()
                );
            }
            let patient = Resolver {
                servers: resolver.servers.clone(),
                timeout: resolver.timeout * 2,
            };
            let (more, dead) = probe_all(&patient, &slow, &cands, workers, 1);
            found.extend(more);
            if !dead.is_empty() && patient.lookup(&domain, NS).is_err() {
                bail!("resolver stopped answering during the scan");
            }
            let broken = Probe {
                broken: true,
                ..Default::default()
            };
            found.extend(dead.iter().map(|n| finding(n, cands[*n], &broken)));
        }
        found.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(found)
    }
}

/// Probe candidates in parallel: (findings for registered names, names that got no answer).
fn probe_all<'a>(
    resolver: &Resolver,
    names: &[&'a String],
    kinds: &BTreeMap<String, &'static str>,
    workers: usize,
    rounds: usize,
) -> (Vec<Finding>, Vec<&'a String>) {
    let queue = Mutex::new(names.iter());
    let results = Mutex::new((Vec::new(), Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let Some(name) = queue.lock().unwrap().next().copied() else {
                    break;
                };
                let res = probe(resolver, name, rounds);
                let mut r = results.lock().unwrap();
                match res {
                    Ok(Some(p)) => r.0.push(finding(name, kinds[name], &p)),
                    Ok(None) => {}
                    Err(_) => r.1.push(name),
                }
            });
        }
    });
    results.into_inner().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permutations_cover_techniques_and_are_bounded() {
        let p = permutations("example.com", 2000);
        for (name, kind) in [
            ("exmple.com", "omission"),
            ("exmaple.com", "transposition"),
            ("examp1e.com", "homoglyph"),
            ("exxample.com", "repetition"),
            ("ezample.com", "replacement"),
            ("ex-ample.com", "hyphenation"),
            ("exemple.com", "vowel-swap"),
            ("example-login.com", "addition"),
            ("example.net", "tld-swap"),
        ] {
            assert_eq!(p.get(name), Some(&kind), "{name}");
        }
        assert!(p.values().any(|k| *k == "bitsquatting"));
        assert!(!p.contains_key("example.com"));
        assert!(p.keys().all(|n| valid_name(n) && !n.starts_with('-')));
        assert!(p.len() < 400, "{}", p.len());

        let small = permutations("example.com", 40);
        assert_eq!(small.len(), 40);
        assert_eq!(small, permutations("example.com", 40));
        let kinds: std::collections::BTreeSet<_> = small.values().collect();
        assert!(
            kinds.len() >= 8,
            "cap keeps a share per technique: {kinds:?}"
        );
        assert!(permutations("localhost", 10).is_empty());
        assert!(permutations("example.co.uk", 500).contains_key("exmple.co.uk"));
    }

    #[test]
    fn severity_follows_what_the_lookalike_serves() {
        let mut p = Probe {
            ns: vec!["ns2.parking.example".into(), "ns1.parking.example".into()],
            ..Default::default()
        };
        let f = finding("exmple.com", "omission", &p);
        assert_eq!(
            (f.key.as_str(), f.severity),
            ("domain:exmple.com", Severity::Info)
        );
        assert_eq!(f.evidence["ns"], serde_json::json!(["parking.example"]));
        p.web = true;
        assert_eq!(
            finding("exmple.com", "omission", &p).severity,
            Severity::Low
        );
        p.mail = true;
        assert_eq!(
            finding("exmple.com", "omission", &p).severity,
            Severity::Medium
        );
        // Evidence carries no addresses or other rotating values.
        assert!(!serde_json::to_string(&f).unwrap().contains("ns1."));
    }
}
