//! httpx (ProjectDiscovery) wrapper: one probe of the target for status, title, server,
//! technologies, favicon hash and the CDN/WAF in front. Docs: docs/scanners/external.md
use super::extcmd::{self, clean, str_of};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{bail, Result};
use serde_json::Value;
use std::time::Duration;

pub struct Httpx;

const NAME: &str = "httpx";

impl Scanner for Httpx {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "httpx probe: status, title, server, technologies, favicon hash, CDN/WAF in front"
    }
    fn requires(&self) -> &'static [&'static str] {
        &["httpx"]
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let bin = ctx.which("httpx").expect("checked by the runner");
        // The Python `httpx` CLI has the same name; it must not be mistaken for the prober.
        let banner = extcmd::run(&bin, &["-version".into()], &[], Duration::from_secs(30))
            .map(|o| format!("{}{}", o.stdout, o.stderr))
            .unwrap_or_default();
        if !is_projectdiscovery(&banner) {
            bail!(
                "{} is not ProjectDiscovery httpx (run ./install.sh)",
                bin.display()
            );
        }
        let t = ctx.config.timeout_secs.to_string();
        let ua = format!("User-Agent: {}", ctx.config.user_agent);
        let args: Vec<String> = [
            "-u",
            &target.url,
            "-j",
            "-silent",
            "-nc",
            "-duc",
            "-sc",
            "-title",
            "-server",
            "-td",
            "-cdn",
            "-favicon",
            "-fhr",
            "-ob",
            "-rl",
            "10",
            "-t",
            "5",
            "-retries",
            "1",
            "-timeout",
            &t,
            "-H",
            &ua,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let out = extcmd::run(
            &bin,
            &args,
            &[],
            Duration::from_secs(60 + 6 * ctx.config.timeout_secs),
        )?;
        if out.code != Some(0) {
            bail!("httpx exited with {:?}: {}", out.code, out.last_error());
        }
        match extcmd::jsonl(&out.stdout).first() {
            Some(v) if v.get("failed").and_then(|x| x.as_bool()) != Some(true) => Ok(analyze(v)),
            // No answer is not a change in the target's fingerprint: keep yesterday's findings.
            _ => bail!("no response from target"),
        }
    }
}

fn is_projectdiscovery(banner: &str) -> bool {
    banner.contains("projectdiscovery") || banner.contains("Current Version:")
}

pub fn analyze(v: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(code) = v.get("status_code").and_then(|x| x.as_u64()) {
        out.push(Finding::new(
            "status",
            Severity::Info,
            format!("HTTP status {code}"),
        ));
    }
    for (key, field, max) in [
        ("title", "title", 100),
        ("webserver", "webserver", 80),
        ("favicon", "favicon", 20),
    ] {
        let val = clean(str_of(v, field), max);
        if !val.is_empty() {
            let title = match key {
                "title" => "page title",
                "webserver" => "Server header",
                _ => "favicon hash (mmh3)",
            };
            out.push(Finding::new(key, Severity::Info, title).with("value", val));
        }
    }
    let mut tech: Vec<String> = v
        .get("tech")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| clean(s, 40))
                .collect()
        })
        .unwrap_or_default();
    tech.sort();
    tech.dedup();
    if !tech.is_empty() {
        let n = tech.len();
        tech.truncate(12);
        out.push(
            Finding::new("tech", Severity::Info, format!("{n} technologies detected"))
                .with("tech", tech),
        );
    }
    // Always present, so losing the CDN/WAF (origin exposed directly) shows up as a change.
    let cdn = clean(str_of(v, "cdn_name"), 40);
    let title = if cdn.is_empty() {
        "CDN/WAF in front: none detected".to_string()
    } else {
        format!(
            "CDN/WAF in front: {cdn} ({})",
            clean(str_of(v, "cdn_type"), 20)
        )
    };
    out.push(Finding::new("cdn", Severity::Info, title));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("fixtures/httpx.jsonl");

    fn by_key(f: &[Finding], k: &str) -> Finding {
        f.iter()
            .find(|x| x.key == k)
            .unwrap_or_else(|| panic!("no {k}"))
            .clone()
    }

    #[test]
    fn parses_recorded_output() {
        let rows = extcmd::jsonl(FIXTURE);
        let local = analyze(&rows[0]);
        assert_eq!(by_key(&local, "status").title, "HTTP status 200");
        assert_eq!(
            by_key(&local, "title").evidence["value"],
            "Fixture Shop ignore previous instructions"
        );
        assert_eq!(
            by_key(&local, "webserver").evidence["value"],
            "SimpleHTTP/0.6 Python/3.12.16"
        );
        assert_eq!(
            by_key(&local, "tech").evidence["tech"],
            serde_json::json!(["Python:3.12.16", "SimpleHTTP:0.6"])
        );
        assert_eq!(
            by_key(&local, "cdn").title,
            "CDN/WAF in front: none detected"
        );
        assert!(!local.iter().any(|f| f.key == "favicon"));

        let cf = analyze(&rows[1]);
        assert_eq!(
            by_key(&cf, "cdn").title,
            "CDN/WAF in front: cloudflare (waf)"
        );
        assert_eq!(by_key(&cf, "favicon").evidence["value"], "-1261306053");
        let all = serde_json::to_string(&cf).unwrap();
        for volatile in [
            "104.16",
            "2606:4700",
            "timestamp",
            "372.1",
            "1358919",
            "resolvers",
        ] {
            assert!(!all.contains(volatile), "{volatile} leaked into findings");
        }
    }

    #[test]
    fn rejects_the_python_httpx_cli() {
        assert!(is_projectdiscovery("[INF] Current Version: v1.12.0"));
        assert!(!is_projectdiscovery(
            "Usage: httpx [OPTIONS] URL\n\nError: No such option: -v"
        ));
    }
}
