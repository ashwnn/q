//! Run every scanner against every target in parallel, isolating failures.
use crate::config::Config;
use crate::scanners::{self, Context, Scanner};
use crate::store::Set;
use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

pub struct Outcome {
    pub findings: Set,
    /// (scanner, target) pairs that did not produce a trustworthy result this run.
    pub skipped: BTreeSet<(String, String)>,
    pub errors: Vec<String>,
}

pub fn run(
    cfg: &Config,
    only: Option<&BTreeSet<String>>,
    target_filter: Option<&BTreeSet<String>>,
) -> Outcome {
    run_with(cfg, &scanners::all(), only, target_filter)
}

pub fn run_with(
    cfg: &Config,
    all: &[Box<dyn Scanner>],
    only: Option<&BTreeSet<String>>,
    target_filter: Option<&BTreeSet<String>>,
) -> Outcome {
    let ctx = Context::new(cfg.clone());
    let mut skipped = BTreeSet::new();
    let mut errors = BTreeSet::new();
    let mut jobs = Vec::new();
    for t in &cfg.targets {
        let filtered = target_filter.is_some_and(|f| !f.contains(&t.name) && !f.contains(&t.url));
        for s in all {
            let name = s.name();
            let wanted = match &t.scanners {
                Some(list) => list.contains(name),
                None => !cfg.disabled.contains(name),
            };
            if !wanted {
                continue; // turned off in config: its old findings resolve
            }
            if filtered || only.is_some_and(|o| !o.contains(name)) {
                skipped.insert((name.to_string(), t.name.clone()));
                continue;
            }
            let missing: Vec<&str> = s
                .requires()
                .iter()
                .copied()
                .filter(|b| scanners::which(cfg, b).is_none())
                .collect();
            if !missing.is_empty() {
                skipped.insert((name.to_string(), t.name.clone()));
                errors.insert(format!(
                    "{name}: skipped, missing {} (run ./install.sh)",
                    missing.join(", ")
                ));
                continue;
            }
            jobs.push((s, t));
        }
    }

    let queue = Mutex::new(jobs.into_iter());
    let results = Mutex::new((Set::new(), skipped, errors));
    std::thread::scope(|scope| {
        for _ in 0..cfg.concurrency {
            scope.spawn(|| loop {
                let Some((s, t)) = queue.lock().unwrap().next() else {
                    break;
                };
                let res = catch_unwind(AssertUnwindSafe(|| s.scan(t, &ctx)));
                let mut r = results.lock().unwrap();
                let err = match res {
                    Ok(Ok(found)) => {
                        for f in found {
                            let f = f.seal(s.name(), &t.name);
                            r.0.insert(f.id.clone(), f);
                        }
                        continue;
                    }
                    Ok(Err(e)) => format!("{e:#}"),
                    Err(_) => "panicked".to_string(),
                };
                r.1.insert((s.name().to_string(), t.name.clone()));
                r.2.insert(format!("{} on {}: {err}", s.name(), t.name));
            });
        }
    });
    let (findings, skipped, errors) = results.into_inner().unwrap();
    Outcome {
        findings,
        skipped,
        errors: errors.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Target;
    use crate::finding::{Finding, Severity};
    use std::path::PathBuf;

    struct Good;
    impl Scanner for Good {
        fn name(&self) -> &'static str {
            "good"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn scan(&self, _: &Target, _: &Context) -> anyhow::Result<Vec<Finding>> {
            Ok(vec![Finding::new("k", Severity::Low, "t")])
        }
    }
    struct Bad;
    impl Scanner for Bad {
        fn name(&self) -> &'static str {
            "bad"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn scan(&self, _: &Target, _: &Context) -> anyhow::Result<Vec<Finding>> {
            anyhow::bail!("boom")
        }
    }
    struct NeedsTool;
    impl Scanner for NeedsTool {
        fn name(&self) -> &'static str {
            "tool"
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn requires(&self) -> &'static [&'static str] {
            &["q-no-such-binary"]
        }
        fn scan(&self, _: &Target, _: &Context) -> anyhow::Result<Vec<Finding>> {
            unreachable!()
        }
    }

    #[test]
    fn failures_are_isolated_and_marked_skipped() {
        let cfg = Config::parse("[[targets]]\nurl = \"t.test\"\n", PathBuf::from(".")).unwrap();
        let all: Vec<Box<dyn Scanner>> = vec![Box::new(Good), Box::new(Bad), Box::new(NeedsTool)];
        let o = run_with(&cfg, &all, None, None);
        assert_eq!(o.findings.len(), 1);
        assert_eq!(o.findings.values().next().unwrap().scanner, "good");
        assert!(o.skipped.contains(&("bad".into(), "t.test".into())));
        assert!(o.skipped.contains(&("tool".into(), "t.test".into())));
        assert_eq!(o.errors.len(), 2);
    }
}
