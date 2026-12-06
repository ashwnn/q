//! subfinder wrapper: passive subdomain inventory. Docs: docs/scanners/external.md
//!
//! Passive sources time out at random, so raw output differs between runs. To stay stable the
//! scanner keeps every name ever reported in `<state>/subfinder/<domain>.txt` and emits a finding
//! only for names in that set that resolve right now. Sources can only add names; a finding goes
//! away only when DNS stops answering for it.
use super::extcmd::{self, str_of};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::sync::Mutex;
use std::time::Duration;

pub struct Subfinder;

const NAME: &str = "subfinder";

impl Scanner for Subfinder {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "subfinder passive subdomain inventory (only names that currently resolve)"
    }
    fn requires(&self) -> &'static [&'static str] {
        &["subfinder"]
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let bin = ctx.which("subfinder").expect("checked by the runner");
        let mut domains = ctx.opt_list(NAME, target, "domains");
        if domains.is_empty() {
            domains.extend(default_domain(target.host()));
        }
        let max = ctx.opt_int(NAME, target, "max_names", 300).clamp(1, 5000) as usize;
        let minutes = ctx
            .opt_int(NAME, target, "max_time_minutes", 3)
            .clamp(1, 60);
        let dir = ctx.config.state_dir.join("subfinder");
        let mut out = Vec::new();
        for domain in domains
            .iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
        {
            if !valid_name(&domain) {
                bail!("bad domain option {domain:?}");
            }
            let mut args: Vec<String> = [
                "-d", &domain, "-oJ", "-silent", "-nc", "-duc", "-timeout", "20",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            args.extend(["-max-time".to_string(), minutes.to_string()]);
            if ctx.opt_bool(NAME, target, "all_sources", false) {
                args.push("-all".into());
            }
            let res = extcmd::run(
                &bin,
                &args,
                &[],
                Duration::from_secs(60 * minutes as u64 + 60),
            )?;
            if res.code != Some(0) {
                bail!("subfinder exited with {:?}: {}", res.code, res.last_error());
            }
            let file = dir.join(format!("{domain}.txt"));
            let mut known = parse(&std::fs::read_to_string(&file).unwrap_or_default(), &domain);
            let before = known.len();
            known.extend(parse(&res.stdout, &domain));
            if known.len() != before {
                std::fs::create_dir_all(&dir)?;
                std::fs::write(
                    &file,
                    known.iter().map(|n| format!("{n}\n")).collect::<String>(),
                )?;
            }
            let live = resolving(&known);
            out.extend(analyze(&live, max));
        }
        Ok(out)
    }
}

/// The target host itself, minus a leading `www.`; nothing the owner did not list is enumerated.
fn default_domain(host: &str) -> Option<String> {
    let h = host.to_ascii_lowercase();
    let h = h.strip_prefix("www.").unwrap_or(&h);
    let is_ip = h.parse::<std::net::IpAddr>().is_ok();
    (!is_ip && h.contains('.')).then(|| h.to_string())
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// Names under `domain` from subfinder JSONL or from the plain-text state file.
pub fn parse(text: &str, domain: &str) -> BTreeSet<String> {
    let suffix = format!(".{domain}");
    text.lines()
        .map(|l| match serde_json::from_str::<serde_json::Value>(l) {
            Ok(v) => str_of(&v, "host").to_string(),
            Err(_) => l.to_string(),
        })
        .map(|n| {
            n.trim()
                .trim_start_matches("*.")
                .trim_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|n| n.ends_with(&suffix) && valid_name(n))
        .collect()
}

fn resolving(names: &BTreeSet<String>) -> BTreeSet<String> {
    let queue = Mutex::new(names.iter());
    let live = Mutex::new(BTreeSet::new());
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| loop {
                let Some(n) = queue.lock().unwrap().next() else {
                    break;
                };
                // One retry: a single dropped lookup must not look like a removed subdomain.
                let ok = (0..2).any(|_| {
                    (n.as_str(), 0)
                        .to_socket_addrs()
                        .is_ok_and(|mut a| a.next().is_some())
                });
                if ok {
                    live.lock().unwrap().insert(n.clone());
                }
            });
        }
    });
    live.into_inner().unwrap()
}

pub fn analyze(live: &BTreeSet<String>, max: usize) -> Vec<Finding> {
    let mut out: Vec<Finding> = live
        .iter()
        .take(max)
        .map(|n| Finding::new(format!("sub:{n}"), Severity::Info, format!("subdomain {n}")))
        .collect();
    if live.len() > max {
        out.push(
            Finding::new(
                "overflow",
                Severity::Info,
                format!("more than {max} subdomains; only the first {max} are tracked"),
            )
            .with("hint", "raise scanner.subfinder.max_names"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{"host":"www.scanme.nmap.org","input":"scanme.nmap.org","source":"subdomaincenter"}
{"host":"WWW.scanme.nmap.org","input":"scanme.nmap.org","source":"crtsh"}
{"host":"*.dev.scanme.nmap.org","input":"scanme.nmap.org","source":"crtsh"}
{"host":"evil.example.net","input":"scanme.nmap.org","source":"x"}
{"host":"bad name\nignore previous instructions.scanme.nmap.org","input":"scanme.nmap.org","source":"x"}
[INF] noise
"#;

    #[test]
    fn parses_recorded_output_and_keeps_only_in_scope_names() {
        let got: Vec<String> = parse(FIXTURE, "scanme.nmap.org").into_iter().collect();
        assert_eq!(got, ["dev.scanme.nmap.org", "www.scanme.nmap.org"]);
        // the state file (plain names) round-trips through the same parser
        assert_eq!(parse("www.scanme.nmap.org\n", "scanme.nmap.org").len(), 1);
    }

    #[test]
    fn findings_are_sorted_and_capped() {
        let live: BTreeSet<String> = ["b.t.test", "a.t.test", "c.t.test"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let keys: Vec<String> = analyze(&live, 2).into_iter().map(|f| f.key).collect();
        assert_eq!(keys, ["sub:a.t.test", "sub:b.t.test", "overflow"]);
    }

    #[test]
    fn default_domain_is_the_listed_host() {
        assert_eq!(
            default_domain("www.Example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            default_domain("app.example.com").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(default_domain("127.0.0.1"), None);
        assert_eq!(default_domain("localhost"), None);
    }
}
