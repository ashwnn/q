//! q.toml loading.
use crate::finding::Severity;
use anyhow::{bail, Context as _, Result};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Target {
    /// Normalized: scheme added if missing, no trailing slash.
    pub url: String,
    pub name: String,
    /// `None` = every enabled scanner.
    pub scanners: Option<BTreeSet<String>>,
    /// `[targets.options.<scanner>]`
    pub options: toml::Table,
}

impl Target {
    pub fn new(url: &str, name: Option<&str>) -> Target {
        let mut url = url.trim().to_string();
        if !url.contains("://") {
            url = format!("https://{url}");
        }
        let url = url.trim_end_matches('/').to_string();
        let mut t = Target {
            url,
            name: String::new(),
            scanners: None,
            options: toml::Table::new(),
        };
        t.name = name
            .map(str::to_string)
            .unwrap_or_else(|| t.host().to_string());
        t
    }

    /// Hostname without port, userinfo or brackets.
    pub fn host(&self) -> &str {
        let rest = self.url.split_once("://").map(|x| x.1).unwrap_or(&self.url);
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        let auth = auth.rsplit_once('@').map(|x| x.1).unwrap_or(auth);
        if let Some(v6) = auth.strip_prefix('[') {
            return v6.split(']').next().unwrap_or("");
        }
        auth.split(':').next().unwrap_or("")
    }

    pub fn is_https(&self) -> bool {
        self.url.starts_with("https://")
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub targets: Vec<Target>,
    pub state_dir: PathBuf,
    /// Directory holding q.toml; `./bin` under it is searched for external tools.
    pub root: PathBuf,
    pub disabled: BTreeSet<String>,
    pub ignore: BTreeSet<String>,
    pub timeout_secs: u64,
    pub concurrency: usize,
    pub user_agent: String,
    pub min_severity: Severity,
    /// `[scanner.<name>]`
    pub scanner_options: toml::Table,
}

fn str_set(t: &toml::Table, key: &str) -> BTreeSet<String> {
    t.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "{} not found. Copy q.example.toml to q.toml and set your targets.",
                path.display()
            )
        })?;
        let root = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_path_buf();
        Config::parse(&text, root)
    }

    pub fn parse(text: &str, root: PathBuf) -> Result<Config> {
        let doc: toml::Table = text.parse().context("q.toml is not valid TOML")?;
        let empty = toml::Table::new();
        let s = doc
            .get("settings")
            .and_then(|v| v.as_table())
            .unwrap_or(&empty);
        let mut targets = Vec::new();
        for t in doc
            .get("targets")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let Some(tt) = t.as_table() else { continue };
            let Some(url) = tt.get("url").and_then(|v| v.as_str()) else {
                bail!("a [[targets]] entry has no url")
            };
            let mut target = Target::new(url, tt.get("name").and_then(|v| v.as_str()));
            if tt.contains_key("scanners") {
                target.scanners = Some(str_set(tt, "scanners"));
            }
            if let Some(o) = tt.get("options").and_then(|v| v.as_table()) {
                target.options = o.clone();
            }
            targets.push(target);
        }
        if targets.is_empty() {
            bail!("no [[targets]] defined in q.toml");
        }
        let state = std::env::var("Q_STATE_DIR")
            .ok()
            .or_else(|| {
                s.get("state_dir")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "state".into());
        let state_dir = if Path::new(&state).is_absolute() {
            PathBuf::from(state)
        } else {
            root.join(state)
        };
        let min = s
            .get("min_severity")
            .and_then(|v| v.as_str())
            .unwrap_or("info");
        Ok(Config {
            targets,
            state_dir,
            root,
            disabled: str_set(s, "disabled"),
            ignore: str_set(s, "ignore"),
            timeout_secs: s
                .get("timeout")
                .and_then(|v| v.as_integer())
                .unwrap_or(15)
                .max(1) as u64,
            concurrency: s
                .get("concurrency")
                .and_then(|v| v.as_integer())
                .unwrap_or(8)
                .max(1) as usize,
            user_agent: s
                .get("user_agent")
                .and_then(|v| v.as_str())
                .unwrap_or("q-monitor/1 (+authorized security monitoring)")
                .to_string(),
            min_severity: Severity::parse(min)
                .with_context(|| format!("bad min_severity {min:?}"))?,
            scanner_options: doc
                .get("scanner")
                .and_then(|v| v.as_table())
                .cloned()
                .unwrap_or_default(),
        })
    }

    /// Option lookup: `[targets.options.<scanner>]` wins over `[scanner.<scanner>]`.
    pub fn opt<'a>(
        &'a self,
        scanner: &str,
        target: &'a Target,
        name: &str,
    ) -> Option<&'a toml::Value> {
        target
            .options
            .get(scanner)
            .and_then(|v| v.as_table())
            .and_then(|t| t.get(name))
            .or_else(|| {
                self.scanner_options
                    .get(scanner)
                    .and_then(|v| v.as_table())
                    .and_then(|t| t.get(name))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_normalization() {
        let t = Target::new("example.com/", None);
        assert_eq!(
            (t.url.as_str(), t.host(), t.name.as_str()),
            ("https://example.com", "example.com", "example.com")
        );
        assert_eq!(
            Target::new("http://u@h.test:8080/x", Some("n")).host(),
            "h.test"
        );
    }

    #[test]
    fn options_target_overrides_global() {
        let c = Config::parse(
            "[scanner.x]\na = 1\nb = 2\n[[targets]]\nurl = \"t.test\"\n[targets.options.x]\na = 9\n",
            PathBuf::from("."),
        )
        .unwrap();
        let t = &c.targets[0];
        assert_eq!(c.opt("x", t, "a").unwrap().as_integer(), Some(9));
        assert_eq!(c.opt("x", t, "b").unwrap().as_integer(), Some(2));
        assert!(c.opt("x", t, "c").is_none());
    }
}
