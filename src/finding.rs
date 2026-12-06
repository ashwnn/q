//! Finding: the single normalized record every scanner emits.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        Some(match s.to_ascii_lowercase().as_str() {
            "info" | "informational" | "unknown" => Severity::Info,
            "low" => Severity::Low,
            "medium" | "moderate" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Derived from scanner+target+key; filled by `Finding::new` and on load.
    pub id: String,
    pub scanner: String,
    pub target: String,
    /// Stable identity within scanner+target. Never put volatile data here.
    pub key: String,
    pub severity: Severity,
    pub title: String,
    /// Stable facts only: no timestamps, nonces, sizes or unordered lists.
    #[serde(default)]
    pub evidence: Map<String, Value>,
}

fn short_hash(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

impl Finding {
    /// The runner overwrites `scanner` and `target`, so scanners only need `key`, `severity`, `title`.
    pub fn new(key: impl Into<String>, severity: Severity, title: impl Into<String>) -> Finding {
        Finding {
            id: String::new(),
            scanner: String::new(),
            target: String::new(),
            key: key.into(),
            severity,
            title: title.into(),
            evidence: Map::new(),
        }
    }

    /// Attach one evidence field. Keep the whole evidence object under ~300 characters.
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Finding {
        self.evidence.insert(name.to_string(), value.into());
        self
    }

    pub fn seal(mut self, scanner: &str, target: &str) -> Finding {
        self.scanner = scanner.to_string();
        self.target = target.to_string();
        self.id = short_hash(&format!("{}\0{}\0{}", self.scanner, self.target, self.key));
        self
    }

    /// Hash of everything that, when changed, should surface as a "changed" finding.
    pub fn digest(&self) -> String {
        let v = serde_json::json!([self.severity.as_str(), self.title, self.evidence]);
        short_hash(&v.to_string())
    }
}

/// Redact a secret for evidence: short preview plus sha256 prefix, never the full value.
pub fn redact(secret: &str) -> String {
    let head: String = secret.chars().take(4).collect();
    format!(
        "{head}…[{} chars, sha256:{}]",
        secret.chars().count(),
        short_hash(secret)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_digest_tracks_evidence() {
        let a = Finding::new("k", Severity::Low, "t")
            .with("v", 1)
            .seal("s", "x");
        let b = Finding::new("k", Severity::Low, "t")
            .with("v", 2)
            .seal("s", "x");
        assert_eq!(a.id, b.id);
        assert_ne!(a.digest(), b.digest());
        assert_eq!(a.id.len(), 12);
    }

    #[test]
    fn redact_hides_value() {
        let r = redact("AKIAABCDEFGHIJKLMNOP");
        assert!(r.starts_with("AKIA…") && !r.contains("ABCDEFGH"));
    }
}
