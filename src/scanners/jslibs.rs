//! JavaScript library versions and known-vulnerable versions, detected offline from bundle banners and
//! CDN script URLs with a small built-in signature table (retire.js style; snapshot of 2026-12).
//! Detection inside tree-shaken bundles is partial: "no finding" is weak evidence. Keys carry the
//! library name, not the version, so an upgrade that is still vulnerable is one changed finding.
use super::jscollect::{collected, path, Collected, Origin};
use super::{Context, Scanner};
use crate::config::Target;
use crate::finding::{Finding, Severity};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub struct JsLibs;

impl Scanner for JsLibs {
    fn name(&self) -> &'static str {
        "jslibs"
    }
    fn description(&self) -> &'static str {
        "JavaScript library versions and known-vulnerable versions (offline signatures)"
    }
    fn scan(&self, target: &Target, ctx: &Context) -> Result<Vec<Finding>> {
        let c = collected(target, ctx)?;
        Ok(analyze(&c))
    }
}

type Version = (u32, u32, u32);

/// `x.y.z` at the start of `s` (a pre-release suffix is ignored).
fn version(s: &str) -> Option<Version> {
    let mut it = s.splitn(3, '.');
    let num = |p: Option<&str>| -> Option<u32> {
        let p = p?;
        let d: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        if d.is_empty() || d.len() > 4 {
            None
        } else {
            d.parse().ok()
        }
    };
    let (a, b) = (num(it.next())?, it.next()?);
    if !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((a, b.parse().ok()?, num(it.next())?))
}

fn show(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// Content signatures: a literal immediately followed by the version.
const BANNERS: &[(&str, &str)] = &[
    ("jquery", "jQuery v"),
    ("jquery", "jQuery JavaScript Library v"),
    ("jquery-ui", "jQuery UI - v"),
    ("jquery-ui", "jQuery UI Core "),
    ("jquery-migrate", "jQuery Migrate - v"),
    ("jquery-migrate", "jQuery Migrate v"),
    ("angularjs", "AngularJS v"),
    ("bootstrap", "Bootstrap v"),
    ("moment", "//! version : "),
    ("handlebars", "handlebars v"),
    ("dompurify", "DOMPurify "),
    ("axios", "axios v"),
    ("vue", "Vue.js v"),
    ("underscore", "Underscore.js "),
    ("knockout", "Knockout JavaScript library v"),
    ("pdfjs", "pdfjsVersion = \""),
    ("pdfjs", "pdfjsVersion=\""),
    ("lodash", "lodash "),
    ("lodash", "Lodash "),
];

/// Package names as they appear in CDN URLs and filenames -> library id.
const URL_NAMES: &[(&str, &str)] = &[
    ("jquery", "jquery"),
    ("jquery-ui", "jquery-ui"),
    ("jqueryui", "jquery-ui"),
    ("jquery-migrate", "jquery-migrate"),
    ("angular.js", "angularjs"),
    ("angularjs", "angularjs"),
    ("bootstrap", "bootstrap"),
    ("twitter-bootstrap", "bootstrap"),
    ("moment", "moment"),
    ("moment.js", "moment"),
    ("handlebars", "handlebars"),
    ("handlebars.js", "handlebars"),
    ("dompurify", "dompurify"),
    ("axios", "axios"),
    ("vue", "vue"),
    ("underscore", "underscore"),
    ("underscore.js", "underscore"),
    ("knockout", "knockout"),
    ("lodash", "lodash"),
    ("lodash.js", "lodash"),
    ("pdfjs-dist", "pdfjs"),
    ("pdf.js", "pdfjs"),
    ("react", "react"),
    ("react-dom", "react"),
];

/// Versions named in a text by banner comments.
pub fn from_text(text: &str) -> BTreeSet<(&'static str, Version)> {
    let mut out = BTreeSet::new();
    for (lib, marker) in BANNERS {
        for (i, _) in text.match_indices(marker) {
            let rest = &text[i + marker.len()..];
            let Some(v) = version(&rest[..rest.len().min(16)]) else {
                continue;
            };
            let before = &text[i
                .saturating_sub(120)
                .max(text[..i].rfind('\n').map(|x| x + 1).unwrap_or(0))
                ..i];
            // lodash's banner quotes the Underscore version it is based on.
            if *lib == "underscore" && before.to_ascii_lowercase().contains("lodash") {
                continue;
            }
            if *lib == "lodash"
                && !(before.contains("license")
                    || before.contains("@license")
                    || before.ends_with("* "))
            {
                continue;
            }
            out.insert((*lib, v));
        }
    }
    out
}

/// Version from a CDN-style script URL: `/name/1.2.3/`, `name@1.2.3`, `name-1.2.3.min.js`.
pub fn from_url(url: &str) -> Option<(&'static str, Version)> {
    let p = path(url).to_ascii_lowercase();
    let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    let lib = |n: &str| URL_NAMES.iter().find(|(k, _)| *k == n).map(|x| x.1);
    for (i, s) in segs.iter().enumerate() {
        if let Some((n, v)) = s.rsplit_once('@') {
            if let (Some(l), Some(v)) = (lib(n), version(v)) {
                return Some((l, v));
            }
        }
        if let (Some(l), Some(v)) = (lib(s), segs.get(i + 1).and_then(|v| version(v))) {
            return Some((l, v));
        }
    }
    let file = segs.last()?;
    let (n, v) = file
        .split_once(|c: char| c.is_ascii_digit())
        .map(|(n, _)| (n, &file[n.len()..]))?;
    let n = n.trim_end_matches(['-', '.', '_']);
    Some((lib(n)?, version(v)?))
}

struct Vuln {
    lib: &'static str,
    /// Affected when `from <= version < below`.
    from: Version,
    below: Version,
    severity: Severity,
    ids: &'static [&'static str],
}

use Severity::{High, Medium};

const Z: Version = (0, 0, 0);

#[rustfmt::skip]
const VULNS: &[Vuln] = &[
    Vuln { lib: "jquery", from: Z, below: (1, 9, 0), severity: Medium, ids: &["CVE-2012-6708"] },
    Vuln { lib: "jquery", from: Z, below: (3, 0, 0), severity: Medium, ids: &["CVE-2015-9251"] },
    Vuln { lib: "jquery", from: Z, below: (3, 4, 0), severity: Medium, ids: &["CVE-2019-11358"] },
    Vuln { lib: "jquery", from: Z, below: (3, 5, 0), severity: Medium, ids: &["CVE-2020-11022", "CVE-2020-11023"] },
    Vuln { lib: "jquery-ui", from: Z, below: (1, 12, 0), severity: Medium, ids: &["CVE-2016-7103"] },
    Vuln { lib: "jquery-ui", from: Z, below: (1, 13, 0), severity: Medium, ids: &["CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"] },
    Vuln { lib: "jquery-ui", from: Z, below: (1, 13, 2), severity: Medium, ids: &["CVE-2022-31160"] },
    Vuln { lib: "lodash", from: Z, below: (4, 17, 5), severity: Medium, ids: &["CVE-2018-3721"] },
    Vuln { lib: "lodash", from: Z, below: (4, 17, 11), severity: Medium, ids: &["CVE-2018-16487"] },
    Vuln { lib: "lodash", from: Z, below: (4, 17, 12), severity: High, ids: &["CVE-2019-10744"] },
    Vuln { lib: "lodash", from: Z, below: (4, 17, 19), severity: High, ids: &["CVE-2020-8203"] },
    Vuln { lib: "lodash", from: Z, below: (4, 17, 21), severity: High, ids: &["CVE-2020-28500", "CVE-2021-23337"] },
    Vuln { lib: "underscore", from: (1, 3, 2), below: (1, 12, 1), severity: High, ids: &["CVE-2021-23358"] },
    Vuln { lib: "angularjs", from: Z, below: (1, 8, 0), severity: Medium, ids: &["CVE-2020-7676"] },
    Vuln { lib: "angularjs", from: Z, below: (2, 0, 0), severity: Medium, ids: &["end-of-life"] },
    Vuln { lib: "bootstrap", from: Z, below: (3, 4, 0), severity: Medium, ids: &["CVE-2018-14040", "CVE-2018-14042"] },
    Vuln { lib: "bootstrap", from: Z, below: (3, 4, 1), severity: Medium, ids: &["CVE-2019-8331"] },
    Vuln { lib: "bootstrap", from: (4, 0, 0), below: (4, 1, 2), severity: Medium, ids: &["CVE-2018-14040", "CVE-2018-14042"] },
    Vuln { lib: "bootstrap", from: (4, 0, 0), below: (4, 3, 1), severity: Medium, ids: &["CVE-2019-8331"] },
    Vuln { lib: "moment", from: Z, below: (2, 19, 3), severity: Medium, ids: &["CVE-2017-18214"] },
    Vuln { lib: "moment", from: Z, below: (2, 29, 2), severity: Medium, ids: &["CVE-2022-24785"] },
    Vuln { lib: "moment", from: (2, 18, 0), below: (2, 29, 4), severity: Medium, ids: &["CVE-2022-31129"] },
    Vuln { lib: "handlebars", from: Z, below: (4, 3, 0), severity: High, ids: &["CVE-2019-19919"] },
    Vuln { lib: "handlebars", from: Z, below: (4, 7, 7), severity: High, ids: &["CVE-2021-23369", "CVE-2021-23383"] },
    Vuln { lib: "dompurify", from: Z, below: (2, 0, 17), severity: Medium, ids: &["CVE-2020-26870"] },
    Vuln { lib: "dompurify", from: Z, below: (2, 5, 4), severity: High, ids: &["CVE-2024-45801"] },
    Vuln { lib: "dompurify", from: (3, 0, 0), below: (3, 1, 3), severity: High, ids: &["CVE-2024-45801"] },
    Vuln { lib: "dompurify", from: (3, 0, 0), below: (3, 2, 4), severity: Medium, ids: &["CVE-2025-26791"] },
    Vuln { lib: "axios", from: Z, below: (0, 21, 1), severity: Medium, ids: &["CVE-2020-28168"] },
    Vuln { lib: "axios", from: Z, below: (0, 21, 2), severity: High, ids: &["CVE-2021-3749"] },
    Vuln { lib: "axios", from: (0, 8, 1), below: (0, 28, 0), severity: Medium, ids: &["CVE-2023-45857"] },
    Vuln { lib: "axios", from: (1, 0, 0), below: (1, 6, 0), severity: Medium, ids: &["CVE-2023-45857"] },
    Vuln { lib: "knockout", from: Z, below: (3, 5, 0), severity: Medium, ids: &["CVE-2019-14862"] },
    Vuln { lib: "pdfjs", from: Z, below: (4, 2, 67), severity: High, ids: &["CVE-2024-4367"] },
];

/// Pure: library/version pairs -> inventory and vulnerability findings.
pub fn findings(libs: &BTreeSet<(&'static str, Version)>) -> Vec<Finding> {
    let mut out = Vec::new();
    if libs.is_empty() {
        return out;
    }
    let list: Vec<String> = libs
        .iter()
        .map(|(l, v)| format!("{l}@{}", show(*v)))
        .collect();
    out.push(
        Finding::new(
            "libraries",
            Severity::Info,
            "JavaScript libraries identified by version",
        )
        .with("libs", list.into_iter().take(20).collect::<Vec<_>>()),
    );
    // Judge the lowest version of each library present.
    let mut lowest: BTreeMap<&str, Version> = BTreeMap::new();
    for (l, v) in libs {
        lowest.entry(l).or_insert(*v);
    }
    for (lib, v) in lowest {
        let hit: Vec<&Vuln> = VULNS
            .iter()
            .filter(|x| x.lib == lib && x.from <= v && v < x.below)
            .collect();
        let Some(sev) = hit.iter().map(|x| x.severity).max() else {
            continue;
        };
        let ids: BTreeSet<&str> = hit.iter().flat_map(|x| x.ids.iter().copied()).collect();
        let fixed = hit
            .iter()
            .filter(|x| x.ids != ["end-of-life"])
            .map(|x| x.below)
            .max();
        let mut f = Finding::new(
            format!("vuln:{lib}"),
            sev,
            format!("{lib} version has known vulnerabilities"),
        )
        .with("version", show(v))
        .with("advisories", ids.into_iter().take(6).collect::<Vec<_>>());
        if let Some(fx) = fixed {
            f = f.with("fixed_in", show(fx));
        }
        out.push(f);
    }
    out
}

pub fn analyze(c: &Collected) -> Vec<Finding> {
    let mut libs = BTreeSet::new();
    for s in c.sources.iter().filter(|s| s.origin != Origin::Map) {
        libs.extend(from_text(&s.text));
    }
    libs.extend(
        c.scripts
            .iter()
            .filter(|s| s.declared)
            .filter_map(|s| from_url(&s.url)),
    );
    findings(&libs)
}

#[cfg(test)]
mod tests {
    use super::super::jscollect::fixture;
    use super::*;

    #[test]
    fn banners_and_urls() {
        let t = "/*! jQuery v3.4.1 | (c) */\n/**\n * @license\n * Lodash <https://lodash.com/>\n */\n/** @license lodash 4.17.15 | Underscore.js 1.8.3 underscorejs.org */\n * Bootstrap v4.1.0 (https://getbootstrap.com/)\n//! moment.js\n//! version : 2.29.4\nI love lodash 4.17.1 a lot";
        let got: Vec<_> = from_text(t)
            .into_iter()
            .map(|(l, v)| format!("{l}@{}", show(v)))
            .collect();
        assert_eq!(
            got,
            [
                "bootstrap@4.1.0",
                "jquery@3.4.1",
                "lodash@4.17.15",
                "moment@2.29.4"
            ]
        );
        for (u, want) in [
            (
                "https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js",
                Some(("jquery", (3, 4, 1))),
            ),
            (
                "https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js",
                Some(("lodash", (4, 17, 21))),
            ),
            (
                "https://code.jquery.com/jquery-1.12.4.min.js",
                Some(("jquery", (1, 12, 4))),
            ),
            ("https://code.jquery.com/ui/1.12.1/jquery-ui.js", None),
            ("https://t.test/static/js/main.3f9a1c2b.js", None),
            ("https://unpkg.com/vue@2/dist/vue.js", None),
        ] {
            assert_eq!(from_url(u), want, "{u}");
        }
    }

    #[test]
    fn vulnerability_ranges() {
        let libs: BTreeSet<_> = [
            ("jquery", (3, 4, 1)),
            ("jquery", (3, 7, 1)),
            ("lodash", (4, 17, 21)),
            ("axios", (0, 27, 2)),
            ("dompurify", (3, 1, 2)),
        ]
        .into_iter()
        .collect();
        let f = findings(&libs);
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(
            keys,
            ["libraries", "vuln:axios", "vuln:dompurify", "vuln:jquery"]
        );
        let jq = &f[3];
        assert_eq!(
            jq.evidence["advisories"],
            serde_json::json!(["CVE-2020-11022", "CVE-2020-11023"])
        );
        assert_eq!(
            (
                jq.evidence["version"].as_str(),
                jq.evidence["fixed_in"].as_str()
            ),
            (Some("3.4.1"), Some("3.5.0"))
        );
        assert_eq!(f[2].severity, Severity::High);
    }

    #[test]
    fn fixture_libraries() {
        let f = analyze(&fixture::deploy_a());
        assert_eq!(
            f[0].evidence["libs"],
            serde_json::json!(["jquery@3.4.1", "lodash@4.17.21"])
        );
        assert_eq!(f.len(), 2);
        assert_eq!(f, analyze(&fixture::deploy_b()));
    }
}
