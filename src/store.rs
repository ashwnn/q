//! State on disk: state/latest.jsonl (baseline), state/runs/<stamp>.jsonl, state/diffs/.
use crate::finding::Finding;
use anyhow::{Context as _, Result};
use std::collections::BTreeMap;
use std::path::Path;

/// Findings by id.
pub type Set = BTreeMap<String, Finding>;

pub fn read(path: &Path) -> Result<Set> {
    let mut out = Set::new();
    if !path.exists() {
        return Ok(out);
    }
    for (n, line) in std::fs::read_to_string(path)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Finding = serde_json::from_str(line)
            .with_context(|| format!("{}:{} is corrupt", path.display(), n + 1))?;
        let f = f.clone().seal(&f.scanner, &f.target);
        out.insert(f.id.clone(), f);
    }
    Ok(out)
}

/// Sorted and atomic, so an unchanged target yields a byte-identical file.
pub fn write(path: &Path, set: &Set) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut rows: Vec<&Finding> = set.values().collect();
    rows.sort_by(|a, b| (&a.target, &a.scanner, &a.key).cmp(&(&b.target, &b.scanner, &b.key)));
    let mut text = String::new();
    for f in rows {
        text.push_str(&serde_json::to_string(f)?);
        text.push('\n');
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
