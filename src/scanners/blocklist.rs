//! Is the owner's own domain blocked by public threat-filtering DNS resolvers?
//! A listing usually means the site was compromised or reported for phishing/malware.
use super::domutil::{domain_for, Answer, Resolver, A, NOERROR, NXDOMAIN};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{Context as _, Result};
use std::collections::BTreeSet;

pub struct Blocklist;

const NAME: &str = "blocklist";

struct Provider {
    id: &'static str,
    label: &'static str,
    filtered: &'static [&'static str],
    /// The same operator's unfiltered service: the control for "does the name resolve at all".
    control: &'static [&'static str],
}

const PROVIDERS: &[Provider] = &[
    Provider {
        id: "quad9",
        label: "Quad9 threat blocking",
        filtered: &["9.9.9.9", "149.112.112.112"],
        control: &["9.9.9.10", "149.112.112.10"],
    },
    Provider {
        id: "cloudflare",
        label: "Cloudflare 1.1.1.2 malware blocking",
        filtered: &["1.1.1.2", "1.0.0.2"],
        control: &["1.1.1.1", "1.0.0.1"],
    },
];

impl Scanner for Blocklist {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "own domain blocked by threat-filtering DNS resolvers (Quad9, Cloudflare 1.1.1.2)"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let mut names = BTreeSet::new();
        if let Some(d) = domain_for(ctx, NAME, target) {
            names.insert(target.host().to_ascii_lowercase());
            names.insert(d);
        }
        let mut out = Vec::new();
        for p in PROVIDERS {
            let filtered = Resolver::public(p.filtered, ctx.config.timeout_secs);
            let control = Resolver::public(p.control, ctx.config.timeout_secs);
            for name in &names {
                let c = control
                    .lookup(name, A)
                    .with_context(|| format!("{} control resolver", p.id))?;
                let f = filtered
                    .lookup(name, A)
                    .with_context(|| format!("{} filtering resolver", p.id))?;
                out.extend(analyze(p.id, p.label, name, &c, &f));
            }
        }
        Ok(out)
    }
}

/// Blocked = the control resolver returns addresses while the filtering one returns NXDOMAIN
/// (Quad9) or the unspecified address (Cloudflare).
pub fn analyze(
    id: &str,
    label: &str,
    name: &str,
    control: &Answer,
    filtered: &Answer,
) -> Option<Finding> {
    let real = |a: &Answer| a.of(A).iter().any(|ip| *ip != "0.0.0.0");
    if control.rcode != NOERROR || !real(control) {
        return None; // not resolving anywhere: nothing to compare
    }
    let blocked = filtered.rcode == NXDOMAIN
        || (filtered.rcode == NOERROR && filtered.of(A).contains(&"0.0.0.0"));
    blocked.then(|| {
        Finding::new(
            format!("blocked:{id}:{name}"),
            Severity::High,
            format!("{name} is blocked by {label}"),
        )
        .with("resolver", id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ans(rcode: u8, ips: &[&str]) -> Answer {
        Answer {
            rcode,
            records: ips.iter().map(|i| (A, i.to_string())).collect(),
        }
    }

    #[test]
    fn detects_both_blocking_styles_only() {
        let ok = ans(NOERROR, &["192.0.2.1"]);
        assert!(analyze("quad9", "Q", "a.test", &ok, &ok).is_none());
        let f = analyze("quad9", "Q", "a.test", &ok, &ans(NXDOMAIN, &[])).unwrap();
        assert_eq!(
            (f.key.as_str(), f.severity),
            ("blocked:quad9:a.test", Severity::High)
        );
        assert!(analyze(
            "cloudflare",
            "C",
            "a.test",
            &ok,
            &ans(NOERROR, &["0.0.0.0"])
        )
        .is_some());
        // Name that does not resolve on the control resolver is not "blocked".
        assert!(analyze(
            "quad9",
            "Q",
            "a.test",
            &ans(NXDOMAIN, &[]),
            &ans(NXDOMAIN, &[])
        )
        .is_none());
        assert!(analyze(
            "quad9",
            "Q",
            "a.test",
            &ans(NOERROR, &[]),
            &ans(NXDOMAIN, &[])
        )
        .is_none());
    }
}
