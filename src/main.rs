//! q: one command scans, agents read only the diff.
// Parts of the shared API (http, config, finding helpers) are only used by some scanners.
#![allow(dead_code)]
mod config;
mod diff;
mod finding;
mod http;
mod runner;
mod scanners;
mod store;

use anyhow::{bail, Result};
use config::Config;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const EXIT_CHANGES: u8 = 10;

const USAGE: &str = "q: web attack-surface monitor. One command scans; only the diff is printed.

usage: q [-c q.toml] [command] [flags]

commands:
  scan (default)   run all scanners, save state, print what changed (exit 10 if anything did)
      --only a,b           run only these scanners
      --target NAME        run only this target (repeatable)
      --min-severity SEV   info|low|medium|high|critical
      --json               machine-readable diff
      --no-save            do not update the baseline
      --keep N             runs to retain (default 30)
  diff             reprint the last diff
  show [ID]        full record of one finding (id prefix), or all current findings
  list             scanners and whether their external tools are installed
  version
";

#[derive(Default)]
struct Args {
    config: Option<PathBuf>,
    cmd: String,
    only: Option<BTreeSet<String>>,
    targets: BTreeSet<String>,
    min_severity: Option<finding::Severity>,
    json: bool,
    no_save: bool,
    keep: usize,
    id: Option<String>,
    help: bool,
}

fn parse_args(argv: impl Iterator<Item = String>) -> Result<Args> {
    let mut a = Args {
        keep: 30,
        ..Default::default()
    };
    let mut it = argv;
    let val = |it: &mut dyn Iterator<Item = String>, flag: &str| -> Result<String> {
        it.next()
            .ok_or_else(|| anyhow::anyhow!("{flag} needs a value"))
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => a.help = true,
            "-c" | "--config" => a.config = Some(PathBuf::from(val(&mut it, &arg)?)),
            "--only" => {
                a.only = Some(
                    val(&mut it, &arg)?
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .collect(),
                )
            }
            "--target" => {
                a.targets.insert(val(&mut it, &arg)?);
            }
            "--min-severity" => {
                let v = val(&mut it, &arg)?;
                a.min_severity = Some(
                    finding::Severity::parse(&v)
                        .ok_or_else(|| anyhow::anyhow!("bad severity {v:?}"))?,
                );
            }
            "--json" => a.json = true,
            "--no-save" => a.no_save = true,
            "--keep" => a.keep = val(&mut it, &arg)?.parse()?,
            s if s.starts_with('-') => bail!("unknown flag {s}\n\n{USAGE}"),
            s if a.cmd.is_empty() => a.cmd = s.to_string(),
            s if a.cmd == "show" && a.id.is_none() => a.id = Some(s.to_string()),
            s => bail!("unexpected argument {s}\n\n{USAGE}"),
        }
    }
    if a.cmd.is_empty() {
        a.cmd = "scan".into();
    }
    Ok(a)
}

/// q.toml in the working directory, else next to the executable's repo root.
fn config_path(a: &Args) -> PathBuf {
    if let Some(p) = &a.config {
        return p.clone();
    }
    std::env::var_os("Q_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("q.toml"))
}

/// UTC timestamp like 20260101T120000Z without a date dependency.
fn stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn prune(dir: &Path, keep: usize) -> Result<()> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    files.sort();
    let excess = files.len().saturating_sub(keep);
    for f in &files[..excess] {
        let _ = std::fs::remove_file(f);
    }
    Ok(())
}

fn cmd_scan(a: &Args, cfg: &Config) -> Result<u8> {
    let latest = cfg.state_dir.join("latest.jsonl");
    let first = !latest.exists();
    let old = store::read(&latest)?;
    let targets = (!a.targets.is_empty()).then_some(&a.targets);
    let mut out = runner::run(cfg, a.only.as_ref(), targets);
    for (id, f) in &old {
        // carry findings of scanners that did not run or failed
        if out.skipped.contains(&(f.scanner.clone(), f.target.clone())) {
            out.findings.entry(id.clone()).or_insert_with(|| f.clone());
        }
    }
    let full = diff::compute(&old, &out.findings, &out.skipped);
    let full_json = diff::to_json(&full, &out.errors);
    let floor = a.min_severity.unwrap_or(cfg.min_severity);
    let shown = full.filter(|f| {
        f.severity >= floor
            && !cfg.ignore.contains(&f.id)
            && !cfg.ignore.contains(&format!("{}:{}", f.scanner, f.key))
    });
    let md = diff::render_md(&shown, &out.errors, first);
    if !a.no_save {
        let stamp = stamp();
        store::write(&latest, &out.findings)?;
        store::write(
            &cfg.state_dir.join("runs").join(format!("{stamp}.jsonl")),
            &out.findings,
        )?;
        let dd = cfg.state_dir.join("diffs");
        std::fs::create_dir_all(&dd)?;
        std::fs::write(dd.join(format!("{stamp}.md")), &md)?;
        std::fs::write(
            dd.join(format!("{stamp}.json")),
            serde_json::to_string_pretty(&full_json)?,
        )?;
        std::fs::write(cfg.state_dir.join("last-diff.md"), &md)?;
        prune(&cfg.state_dir.join("runs"), a.keep)?;
        prune(&dd, a.keep * 2)?;
    }
    if a.json {
        println!("{}", diff::to_json(&shown, &out.errors));
    } else {
        print!("{md}");
    }
    Ok(if shown.is_empty() { 0 } else { EXIT_CHANGES })
}

fn cmd_show(a: &Args, cfg: &Config) -> Result<u8> {
    let cur = store::read(&cfg.state_dir.join("latest.jsonl"))?;
    let mut hits: Vec<_> = cur
        .values()
        .filter(|f| a.id.as_ref().is_none_or(|id| f.id.starts_with(id.as_str())))
        .collect();
    if hits.is_empty() && a.id.is_some() {
        bail!("no finding {}", a.id.as_deref().unwrap_or(""));
    }
    hits.sort_by(|x, y| (&x.target, &x.scanner, &x.key).cmp(&(&y.target, &y.scanner, &y.key)));
    for f in hits {
        if a.id.is_some() {
            println!("{}", serde_json::to_string_pretty(f)?);
        } else {
            println!("{}", serde_json::to_string(f)?);
        }
    }
    Ok(0)
}

fn cmd_list(cfg: Option<&Config>) -> u8 {
    for s in scanners::all() {
        let missing: Vec<&str> = s
            .requires()
            .iter()
            .copied()
            .filter(|b| match cfg {
                Some(c) => scanners::which(c, b).is_none(),
                None => true,
            })
            .collect();
        let state = if missing.is_empty() {
            "ok".to_string()
        } else {
            format!("MISSING {}", missing.join(","))
        };
        println!("{:<14} {:<22} {}", s.name(), state, s.description());
    }
    0
}

fn real_main() -> Result<u8> {
    let a = parse_args(std::env::args().skip(1))?;
    if a.help {
        print!("{USAGE}");
        return Ok(0);
    }
    let path = config_path(&a);
    match a.cmd.as_str() {
        "version" => {
            println!("q {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "list" => Ok(cmd_list(Config::load(&path).ok().as_ref())),
        "scan" => cmd_scan(&a, &Config::load(&path)?),
        "show" => cmd_show(&a, &Config::load(&path)?),
        "diff" => {
            let p = Config::load(&path)?.state_dir.join("last-diff.md");
            print!(
                "{}",
                std::fs::read_to_string(p).unwrap_or_else(|_| "q: no runs yet\n".into())
            );
            Ok(0)
        }
        other => bail!("unknown command {other}\n\n{USAGE}"),
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("q: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_command_is_scan() {
        let a = parse_args(["--only", "a,b", "--json"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.cmd, "scan");
        assert!(a.json && a.only.unwrap().contains("b"));
    }

    #[test]
    fn stamp_shape() {
        let s = stamp();
        assert_eq!(s.len(), 16);
        assert!(s.starts_with("20") && s.ends_with('Z'));
    }
}
