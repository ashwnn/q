//! nuclei wrapper: community templates for exposures, misconfigurations, takeovers and CVEs.
//! Docs: docs/scanners/external.md
use super::extcmd::{self, clean, str_of};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::{bail, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

pub struct Nuclei;

const NAME: &str = "nuclei";
/// Template directories for unauthenticated external monitoring.
const DIRS: &[&str] = &[
    "http/exposures",
    "http/misconfiguration",
    "http/takeovers",
    "http/cves",
    "http/vulnerabilities",
    "dns",
    "ssl",
];
/// Never run unattended: payload-heavy, state-changing or credential-guessing templates.
const EXCLUDE_TAGS: &[&str] = &[
    "dos",
    "fuzz",
    "fuzzing",
    "bruteforce",
    "brute-force",
    "intrusive",
    "local",
];
const LEVELS: &[&str] = &["info", "low", "medium", "high", "critical"];

impl Scanner for Nuclei {
    fn name(&self) -> &'static str {
        NAME
    }
    fn description(&self) -> &'static str {
        "nuclei templates: exposures, misconfiguration, takeovers, CVEs (no fuzzing, DoS or logins)"
    }
    fn requires(&self) -> &'static [&'static str] {
        &["nuclei"]
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let bin = ctx.which("nuclei").expect("checked by the runner");
        let root = std::path::absolute(&ctx.config.root)?;
        let dir = match ctx.opt_str(NAME, target, "templates_dir", "").as_str() {
            "" => root.join("bin/nuclei-templates"),
            d => std::path::absolute(d)?,
        };
        if !dir.join("http").is_dir() {
            bail!(
                "nuclei templates not found in {} (run ./install.sh)",
                dir.display()
            );
        }
        let templates = std::fs::read_to_string(dir.join(".q-version")).unwrap_or_default();
        let logins = ctx.opt_bool(NAME, target, "default_logins", false);
        let mut args: Vec<String> = [
            "-u",
            &target.url,
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-or",
            "-ot",
            "-dut",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut push = |flag: &str, val: String| args.extend([flag.to_string(), val]);
        if !ctx.opt_bool(NAME, target, "interactsh", false) {
            push("-ni", String::new());
        }
        let extra = ctx.opt_list(NAME, target, "templates");
        for d in DIRS
            .iter()
            .copied()
            .chain(logins.then_some("http/default-logins"))
        {
            push("-t", dir.join(d).to_string_lossy().into_owned());
        }
        for t in &extra {
            push("-t", dir.join(t).to_string_lossy().into_owned()); // join keeps absolute paths as is
        }
        let mut etags: Vec<String> = EXCLUDE_TAGS.iter().map(|s| s.to_string()).collect();
        if !logins {
            etags.push("default-login".into());
        }
        etags.extend(ctx.opt_list(NAME, target, "exclude_tags"));
        push("-etags", etags.join(","));
        let tags = ctx.opt_list(NAME, target, "tags");
        if !tags.is_empty() {
            push("-tags", tags.join(","));
        }
        let floor = ctx
            .opt_str(NAME, target, "severity", "low")
            .to_ascii_lowercase();
        let Some(i) = LEVELS.iter().position(|l| *l == floor) else {
            bail!("bad severity option {floor:?}")
        };
        push("-s", format!("{},unknown", LEVELS[i..].join(",")));
        push(
            "-rl",
            ctx.opt_int(NAME, target, "rate_limit", 30)
                .clamp(1, 500)
                .to_string(),
        );
        push(
            "-c",
            ctx.opt_int(NAME, target, "concurrency", 10)
                .clamp(1, 100)
                .to_string(),
        );
        push("-timeout", ctx.config.timeout_secs.to_string());
        push("-retries", "1".into());
        push("-H", format!("User-Agent: {}", ctx.config.user_agent));
        args.retain(|a| !a.is_empty());

        // Keep nuclei's own config out of ~/.config so a user's settings cannot change the results.
        let envs = [(
            "NUCLEI_CONFIG_DIR",
            root.join("bin/.nuclei-config")
                .to_string_lossy()
                .into_owned(),
        )];
        let limit = Duration::from_secs(
            60 * ctx
                .opt_int(NAME, target, "timeout_minutes", 60)
                .clamp(1, 1440) as u64,
        );
        let out = extcmd::run(&bin, &args, &envs, limit)?;
        if out.code != Some(0) {
            bail!("nuclei exited with {:?}: {}", out.code, out.last_error());
        }
        let engine = extcmd::run(&bin, &["-version".into()], &envs, Duration::from_secs(30))
            .map(|o| engine_version(&format!("{}\n{}", o.stdout, o.stderr)))
            .unwrap_or_default();
        Ok(analyze(&out.stdout, &target.url, templates.trim(), &engine))
    }
}

fn engine_version(banner: &str) -> String {
    banner
        .lines()
        .find_map(|l| l.split("Engine Version:").nth(1))
        .map(|v| clean(v, 20))
        .unwrap_or_default()
}

/// Location relative to the target, so the key survives a hostname or port change in q.toml.
fn locator(matched_at: &str, base: &str) -> String {
    let rel = matched_at.strip_prefix(base).unwrap_or(matched_at);
    clean(if rel.is_empty() { "/" } else { rel }, 120)
}

pub fn analyze(jsonl: &str, base: &str, templates: &str, engine: &str) -> Vec<Finding> {
    let or_unknown = |s: &str| {
        if s.is_empty() {
            "unknown".to_string()
        } else {
            s.to_string()
        }
    };
    // A template update is the usual cause of a "new" finding on an unchanged target; this line
    // changes in the same diff and explains it.
    let version = Finding::new(
        "templates-version",
        Severity::Info,
        format!("nuclei templates {}", or_unknown(templates)),
    )
    .with("templates", or_unknown(templates))
    .with("nuclei", or_unknown(engine));
    let mut out = BTreeMap::from([(version.key.clone(), version)]);
    for v in extcmd::jsonl(jsonl) {
        let id = clean(str_of(&v, "template-id"), 80);
        if id.is_empty() {
            continue;
        }
        let info = v.get("info").cloned().unwrap_or(Value::Null);
        let matcher = clean(str_of(&v, "matcher-name"), 60);
        let at = locator(str_of(&v, "matched-at"), base);
        let mut key = format!("{id}:{at}");
        if !matcher.is_empty() {
            key = format!("{id}:{matcher}:{at}");
        }
        let severity = Severity::parse(str_of(&info, "severity")).unwrap_or(Severity::Info);
        let name = clean(str_of(&info, "name"), 90);
        let mut f = Finding::new(
            key.clone(),
            severity,
            if name.is_empty() { id.clone() } else { name },
        )
        .with("template", id)
        .with("at", at);
        if !matcher.is_empty() {
            f = f.with("matcher", matcher);
        }
        let mut extracted: Vec<String> = v
            .get("extracted-results")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| clean(s, 60))
                    .collect()
            })
            .unwrap_or_default();
        extracted.sort();
        extracted.dedup();
        extracted.truncate(4);
        if !extracted.is_empty() {
            f = f.with("extracted", extracted);
        }
        let cve = info.pointer("/classification/cve-id");
        let cves: Vec<String> = match cve {
            Some(Value::String(s)) => vec![clean(s, 20)],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str())
                .map(|s| clean(s, 20))
                .take(3)
                .collect(),
            _ => vec![],
        };
        if !cves.is_empty() {
            f = f.with("cve", cves);
        }
        out.insert(key, f);
    }
    out.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("fixtures/nuclei.jsonl");

    #[test]
    fn parses_recorded_output_into_stable_findings() {
        let f = analyze(FIXTURE, "http://127.0.0.1:8731", "v10.5.4", "v3.11.1");
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "codeigniter-env:/.env",
                "generic-env:/.env",
                "git-config:/.git/config",
                "laravel-env:/.env",
                "templates-version"
            ]
        );
        let git = &f[2];
        assert_eq!(git.severity, Severity::Medium);
        assert_eq!(git.evidence["at"], "/.git/config");
        let all = serde_json::to_string(&f).unwrap();
        for volatile in [
            "timestamp",
            "curl",
            "2026-12-06",
            "127.0.0.1",
            "template-path",
        ] {
            assert!(!all.contains(volatile), "{volatile} leaked into findings");
        }
        assert_eq!(f[4].evidence["templates"], "v10.5.4");
    }

    #[test]
    fn matcher_extracted_results_cve_and_unknown_severity() {
        let line = r#"{"template-id":"CVE-2021-1234","info":{"name":"Thing\n`x`","severity":"unknown","classification":{"cve-id":["cve-2021-1234"]}},"matcher-name":"v2","matched-at":"https://t.test/a?b=1","extracted-results":["b","a","b"],"timestamp":"2026-01-01T00:00:00Z"}"#;
        let a = analyze(line, "https://t.test", "", "");
        let f = &a[0];
        assert_eq!(f.key, "CVE-2021-1234:v2:/a?b=1");
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.title, "Thing 'x'");
        assert_eq!(f.evidence["extracted"], serde_json::json!(["a", "b"]));
        assert_eq!(f.evidence["cve"], serde_json::json!(["cve-2021-1234"]));
        assert_eq!(a[1].evidence["templates"], "unknown");
        // same input with a different timestamp is the same finding
        let b = analyze(
            &line.replace("2026-01-01", "2027-02-02"),
            "https://t.test",
            "",
            "",
        );
        assert_eq!(a, b);
    }

    #[test]
    fn engine_version_from_banner() {
        assert_eq!(
            engine_version("[\u{1b}[34mINF\u{1b}[0m] Nuclei Engine Version: v3.11.1\n"),
            "v3.11.1"
        );
    }
}
